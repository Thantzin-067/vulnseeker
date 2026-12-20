import csv
import html
import io
import ipaddress
import json
import re
import sqlite3
import time
from datetime import datetime
from flask import Flask, Response, jsonify, render_template, request
from core.engine import ScannerEngine

app = Flask(__name__)
engine = ScannerEngine()
DB_PATH = "scan_history.db"

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

last_scan_data = {
    "target": "10.10.10.7",
    "scan_mode": "non-auth",
    "findings": [],
    "accepted_findings": [],
    "scan_diff": None,
    "audit_meta": {},
}


def _is_valid_target(token: str) -> bool:
    if not token or any(ch.isspace() for ch in token):
        return False
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        pass
    if token.replace(".", "").isdigit():
        return False
    if "." not in token:
        return False
    labels = token.split(".")
    if any(len(lbl) == 1 for lbl in labels):
        return False
    return bool(HOSTNAME_RE.match(token))


def parse_targets_and_validate(raw_target: str):
    parts = [t.strip() for t in raw_target.replace("\n", ",").split(",")]
    raw_items = [t for t in parts if t]

    if not raw_items:
        return ["10.10.10.7"], []

    valid_targets = []
    invalid_targets = []
    for item in raw_items:
        if _is_valid_target(item):
            if item not in valid_targets:
                valid_targets.append(item)
        else:
            invalid_targets.append(item)

    return valid_targets, invalid_targets


def init_history_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                target TEXT NOT NULL,
                scan_mode TEXT NOT NULL,
                total_findings INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                info_count INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                security_grade TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                meta_json TEXT DEFAULT '{}'
            )
            """
        )
        cols = [r[1]
                for r in conn.execute("PRAGMA table_info(scans)").fetchall()]
        if "meta_json" not in cols:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN meta_json TEXT DEFAULT '{}'")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS accepted_risks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                target TEXT NOT NULL,
                plugin TEXT NOT NULL,
                title TEXT NOT NULL,
                reason TEXT NOT NULL,
                owner TEXT DEFAULT 'SOC-Lab',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _finding_fingerprint(finding: dict) -> str:
    target = str((finding or {}).get("target") or "").strip().lower()
    plugin = str((finding or {}).get("plugin") or "").strip().lower()
    title = str((finding or {}).get("title") or "").strip().lower()
    return f"{target}|{plugin}|{title}"


def get_accepted_risks_map() -> dict:
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM accepted_risks ORDER BY id DESC").fetchall()
    return {r["fingerprint"]: dict(r) for r in rows}


def apply_risk_suppression(findings: list[dict]):
    accepted_map = get_accepted_risks_map()
    active = []
    accepted = []
    for f in findings or []:
        fp = _finding_fingerprint(f)
        if fp in accepted_map:
            item = dict(f)
            item["suppression"] = {
                "status": "accepted_risk",
                "reason": accepted_map[fp]["reason"],
                "owner": accepted_map[fp]["owner"],
                "fingerprint": fp,
            }
            accepted.append(item)
        else:
            active.append(f)
    return active, accepted


def save_scan_history(target, scan_mode, stats, findings, audit_meta=None):
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (
                created_at, target, scan_mode, total_findings,
                high_count, medium_count, low_count, info_count,
                risk_score, security_grade, findings_json, meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                target,
                scan_mode,
                stats["total"],
                stats["high"],
                stats["medium"],
                stats["low"],
                stats["info"],
                stats["risk_score"],
                stats["security_grade"],
                json.dumps(findings),
                json.dumps(audit_meta or {}),
            ),
        )
        conn.commit()


def get_recent_scans(limit=10):
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT id, created_at, target, scan_mode, total_findings,
                   high_count, medium_count, low_count, info_count,
                   risk_score, security_grade
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan_by_id(scan_id):
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scans WHERE id = ?",
                           (scan_id,)).fetchone()
        return dict(row) if row else None


def build_risk_label(risk_score):
    if risk_score == 0:
        return "A", "Low Risk"
    if risk_score <= 25:
        return "B", "Moderate Risk"
    if risk_score <= 60:
        return "C", "Elevated Risk"
    return "D", "High Risk"


def compute_stats(findings: list[dict]) -> dict:
    stats = {
        "total": len(findings),
        "high": sum(1 for f in findings if f.get("severity") == "High"),
        "medium": sum(1 for f in findings if f.get("severity") == "Medium"),
        "low": sum(1 for f in findings if f.get("severity") == "Low"),
        "info": sum(1 for f in findings if f.get("severity") == "Info"),
    }
    risk_score = min(
        100,
        stats["high"] * 30
        + stats["medium"] * 15
        + stats["low"] * 5
        + stats["info"] * 2,
    )
    grade, risk_label = build_risk_label(risk_score)
    stats["risk_score"] = risk_score
    stats["security_grade"] = grade
    stats["risk_label"] = risk_label
    return stats


def compute_scan_diff(
    target: str,
    current_findings: list[dict],
    scan_mode: str | None = None,
    selected_plugins: list[str] | None = None,
    exclude_scan_id: int | None = None,
) -> dict:
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        mode_norm = (scan_mode or "").strip().lower()
        params = [target]
        clauses = ["target = ?"]
        if mode_norm:
            clauses.append("LOWER(scan_mode) = ?")
            params.append(mode_norm)
        if exclude_scan_id is not None:
            clauses.append("id < ?")
            params.append(exclude_scan_id)

        row = conn.execute(
            f"""
            SELECT id, created_at, risk_score, security_grade, findings_json
            FROM scans
            WHERE {" AND ".join(clauses)}
            ORDER BY id DESC
            LIMIT 1
            """,
            params,
        ).fetchone()

        if not row and mode_norm:
            fallback_params = [target]
            fallback_clauses = ["target = ?"]
            if exclude_scan_id is not None:
                fallback_clauses.append("id < ?")
                fallback_params.append(exclude_scan_id)
            row = conn.execute(
                f"""
                SELECT id, created_at, risk_score, security_grade, findings_json
                FROM scans
                WHERE {" AND ".join(fallback_clauses)}
                ORDER BY id DESC
                LIMIT 1
                """,
                fallback_params,
            ).fetchone()

    if not row:
        return {
            "has_previous": False,
            "previous_scan_id": None,
            "previous_created_at": None,
            "previous_risk_score": None,
            "new_count": len(current_findings or []),
            "resolved_count": 0,
            "unchanged_count": 0,
        }

    try:
        prev_findings = json.loads(row["findings_json"] or "[]")
    except Exception:
        prev_findings = []

    active_plugins = {
        str(p or "").strip().lower()
        for p in (selected_plugins or [])
        if str(p or "").strip()
    }
    if not active_plugins:
        active_plugins = {
            str((f or {}).get("plugin") or "").strip().lower()
            for f in (current_findings or [])
            if (f or {}).get("plugin")
        }

    curr_scoped = current_findings or []
    prev_scoped = prev_findings
    if active_plugins:
        curr_scoped = [
            f for f in curr_scoped
            if str((f or {}).get("plugin") or "").strip().lower() in active_plugins
        ]
        prev_scoped = [
            f for f in prev_scoped
            if str((f or {}).get("plugin") or "").strip().lower() in active_plugins
        ]

    curr_keys = {_finding_fingerprint(f) for f in curr_scoped}
    prev_keys = {_finding_fingerprint(f) for f in prev_scoped}

    return {
        "has_previous": True,
        "previous_scan_id": row["id"],
        "previous_created_at": row["created_at"],
        "previous_risk_score": int(row["risk_score"]),
        "new_count": len(curr_keys - prev_keys),
        "resolved_count": len(prev_keys - curr_keys),
        "unchanged_count": len(curr_keys & prev_keys),
    }


def _get_priority_rank(finding: dict) -> int:
    sev = str((finding or {}).get("severity") or "Info").strip().lower()
    auth_mode = str((finding or {}).get("auth_mode") or "").strip().lower()
    title = str((finding or {}).get("title") or "").upper()
    evidence = str((finding or {}).get("evidence") or "").upper()
    combined = f"{title} {evidence}"

    negative_markers = (
        "NO COMMON DATABASE PORTS EXPOSED",
        "NO DATABASE PORTS",
        "NOT EXPOSED",
        "NO VULNERABILITIES",
        "0 OPEN",
        "CLOSED",
    )
    if sev == "info" or any(m in combined for m in negative_markers):
        return 3

    p1_tokens = (
        "OUTDATED", "VULNERABLE", "EXPLOIT",
        "IS REACHABLE", "PORT 21", "PORT 23", "PORT 445",
        ":21/TCP", ":23/TCP", ":445/TCP", ":3306/TCP", ":5432/TCP",
    )
    if sev == "high" or any(tok in combined for tok in p1_tokens):
        return 1

    p2_tokens = ("INACTIVE", "FAILED", "MISSING",
                 "UNENCRYPTED", "NO AUTH", "WEAK", "WEAKNESSES")
    if (auth_mode == "auth" and sev in ("medium", "low") and any(tok in combined for tok in p2_tokens)) or (
        sev == "medium" and any(tok in combined for tok in p2_tokens)
    ):
        return 2

    return 3


def _normalize_audit_meta(audit_meta: dict | None, findings: list[dict]) -> dict:
    meta = dict(audit_meta or {})
    plugins = [str(p).strip()
               for p in (meta.get("plugins") or []) if str(p).strip()]
    if not plugins:
        for f in findings or []:
            p = str((f or {}).get("plugin") or "").strip()
            if p and p not in plugins:
                plugins.append(p)
    meta["plugins"] = plugins

    raw_dur = meta.get("duration_sec")
    try:
        dur_val = float(raw_dur)
        meta["duration_display"] = f"{dur_val:.2f}s"
    except (TypeError, ValueError):
        meta["duration_display"] = "N/A"

    unreachable = [str(t).strip() for t in (
        meta.get("unreachable_targets") or []) if str(t).strip()]
    meta["unreachable_display"] = ", ".join(
        unreachable) if unreachable else "None"
    return meta


def build_executive_summary_html(
    target: str,
    scan_mode: str,
    risk_score: int,
    grade: str,
    risk_label: str,
    findings: list[dict],
    accepted_count: int = 0,
    scan_diff: dict | None = None,
) -> str:
    items = findings or []
    ranked = sorted(
        items,
        key=lambda f: (_get_priority_rank(f), str(
            (f or {}).get("title") or "")),
    )

    p1_count = sum(1 for f in ranked if _get_priority_rank(f) == 1)
    p2_count = sum(1 for f in ranked if _get_priority_rank(f) == 2)

    if p1_count > 0 or int(risk_score or 0) >= 61:
        accent = "#dc2626"
        badge_bg, badge_fg = "#fee2e2", "#991b1b"
        verdict = "Immediate remediation required"
        posture_note = "Exploitable/exposed services နှင့် high-priority findings များကို ဦးစားပေး ပြင်ဆင်ပါ။"
    elif p2_count > 0 or int(risk_score or 0) > 0:
        accent = "#d97706"
        badge_bg, badge_fg = "#fef3c7", "#92400e"
        verdict = "Hardening & patching recommended"
        posture_note = "Configuration နှင့် update လိုအပ်ချက်များကို ဆက်လက် ပြင်ဆင်ပါ။"
    else:
        accent = "#16a34a"
        badge_bg, badge_fg = "#dcfce7", "#166534"
        verdict = "Baseline healthy"
        posture_note = "ချက်ချင်း ပြင်ဆင်ရန် လိုအပ်သော ပြဿနာ မတွေ့ရှိပါ။"

    diff_line = ""
    if scan_diff and scan_diff.get("has_previous"):
        diff_line = (
            f"<div style='font-size:12px;color:#475569;margin-top:8px;'>"
            f"vs #{scan_diff['previous_scan_id']} ({html.escape(str(scan_diff['previous_created_at']))}) &middot; "
            f"<span style='color:#b91c1c;font-weight:600;'>+{scan_diff['new_count']} new</span> &middot; "
            f"<span style='color:#15803d;font-weight:600;'>-{scan_diff['resolved_count']} resolved</span> &middot; "
            f"{scan_diff['unchanged_count']} unchanged"
            f"</div>"
        )

    top_actions = [f for f in ranked if _get_priority_rank(f) in (1, 2)][:3]
    if top_actions:
        chips_html = "".join(
            "<div style='display:flex;gap:8px;align-items:baseline;font-size:12.5px;padding:6px 0;"
            "border-top:1px solid #e2e8f0;min-width:0;'>"
            f"<span style='font-size:11px;font-weight:700;color:{accent};white-space:nowrap;'>P{_get_priority_rank(f)}</span>"
            f"<div style='overflow-wrap:anywhere;'><strong>{html.escape(str(f.get('title') or 'Finding'))}</strong> "
            f"<span style='color:#475569;'>&mdash; {html.escape(str(f.get('remediation') or ''))}</span></div>"
            "</div>"
            for f in top_actions
        )
    else:
        chips_html = "<div style='font-size:12.5px;color:#475569;padding-top:6px;'>No immediate action items.</div>"

    return f"""
    <section style="border:1px solid #e2e8f0;border-left:4px solid {accent};border-radius:6px;padding:12px 16px;margin-bottom:16px;background:#ffffff;box-sizing:border-box;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;min-width:0;">
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px;min-width:0;">
          <span style="font-size:14px;font-weight:700;color:#0f172a;">Executive Verdict</span>
          <span style="font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:999px;background:{badge_bg};color:{badge_fg};">{html.escape(verdict)}</span>
        </div>
        <div style="font-size:12px;color:#64748b;overflow-wrap:anywhere;">Grade {html.escape(str(grade))} &middot; {html.escape(str(risk_label))} &middot; {accepted_count} Accepted Risk</div>
      </div>
      <div style="font-size:13px;color:#334155;margin-top:6px;overflow-wrap:anywhere;">{posture_note}</div>
      {diff_line}
      <div style="margin-top:8px;">{chips_html}</div>
    </section>
    """


def _severity_badge_html(sev_raw: str) -> str:
    sev = (sev_raw or "Info").strip()
    key = sev.lower()
    style_map = {
        "high": "background:#fee2e2;color:#991b1b;border:1px solid #fca5a5;",
        "medium": "background:#fef3c7;color:#92400e;border:1px solid #fcd34d;",
        "low": "background:#e0f2fe;color:#075985;border:1px solid #7dd3fc;",
    }
    css = style_map.get(
        key, "background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;")
    return (
        f"<span style='display:inline-block;padding:2px 8px;border-radius:999px;"
        f"font-size:11px;font-weight:700;text-transform:uppercase;{css}'>"
        f"{html.escape(sev)}</span>"
    )


def _build_exec_actions_html(findings: list[dict]) -> str:
    ranked = sorted(
        findings or [],
        key=lambda f: (_get_priority_rank(f), str(
            (f or {}).get("title") or "")),
    )
    actionable = [f for f in ranked if _get_priority_rank(f) in (1, 2)]
    if not actionable:
        return (
            "<section style='border:1px solid #cbd5e1;border-radius:8px;padding:14px 16px;background:#f8fafc;'>"
            "<strong>Management Takeaway:</strong> No P1/P2 remediation required at this time."
            "</section>"
        )

    items_html = "".join(
        "<li style='margin-bottom:8px;'>"
        f"<span style='font-weight:700;color:#b45309;'>[P{_get_priority_rank(f)}]</span> "
        f"<strong>{html.escape(str(f.get('title') or 'Finding'))}</strong> "
        f"<span style='color:#475569;'>({html.escape(str(f.get('target') or ''))})</span><br>"
        f"<span style='font-size:13px;color:#334155;'>Action: {html.escape(str(f.get('remediation') or 'Review and harden.'))}</span>"
        "</li>"
        for f in actionable
    )
    return (
        "<section style='border:1px solid #cbd5e1;border-radius:8px;padding:14px 16px;background:#f8fafc;'>"
        "<h2 style='margin:0 0 8px 0;font-size:15px;color:#0f172a;'>Recommended Management Actions</h2>"
        f"<ul style='margin:0;padding-left:18px;'>{items_html}</ul>"
        "</section>"
    )


@app.route("/", methods=["GET", "POST"])
def index():
    initial_target = request.args.get(
        "target", "").strip() if request.method == "GET" else ""
    config = {
        "target": initial_target or "10.10.10.7",
        "scan_mode": "non-auth",
        "ssh_user": "labadmin",
        "ssh_port": 22,
        "plugins": ["port_banner", "web_headers"],
    }

    findings = []
    accepted_findings = []
    validation_errors = []
    scan_diff = None
    audit_meta = {}

    if request.method == "POST":
        t0 = time.perf_counter()
        config["target"] = request.form.get("target", "10.10.10.7").strip()
        config["scan_mode"] = request.form.get("scan_mode", "non-auth")
        config["ssh_user"] = request.form.get("ssh_user", "").strip()
        try:
            config["ssh_port"] = int(request.form.get("ssh_port") or 22)
        except ValueError:
            config["ssh_port"] = 22
            validation_errors.append("Invalid SSH port; defaulted to 22.")

        selected_plugins = request.form.getlist("plugins")
        config["plugins"] = selected_plugins
        ssh_pass = request.form.get("ssh_pass", "")

        context = {
            "timeout": 1.2,
            "auth": {
                "username": config["ssh_user"],
                "password": ssh_pass,
                "port": config["ssh_port"],
            },
        }

        targets, invalid_targets = parse_targets_and_validate(config["target"])
        if invalid_targets:
            validation_errors.append(
                "Invalid target skipped: " + ", ".join(invalid_targets))

        is_multi = len(targets) > 1
        all_findings = []
        unreachable_targets = []

        for single_target in targets:
            target_findings = engine.execute(
                target=single_target,
                scan_mode=config["scan_mode"],
                selected_keys=selected_plugins,
                context=context,
            )
            if not target_findings:
                unreachable_targets.append(single_target)
            for item in target_findings:
                item_copy = dict(item)
                item_copy["target"] = single_target
                if is_multi and not item_copy.get("title", "").startswith(f"[{single_target}]"):
                    item_copy["title"] = f"[{single_target}] {item_copy.get('title', '')}"
                all_findings.append(item_copy)

        active_findings, accepted_findings = apply_risk_suppression(
            all_findings)
        findings = active_findings
        normalized_target = ", ".join(targets) if targets else config["target"]

        audit_meta = {
            "plugins": selected_plugins,
            "targets_valid": targets,
            "targets_invalid": invalid_targets,
            "unreachable_targets": unreachable_targets,
            "duration_sec": round(time.perf_counter() - t0, 2),
            "accepted_risk_count": len(accepted_findings),
        }

        stats = compute_stats(findings)
        scan_diff = compute_scan_diff(
            normalized_target,
            all_findings,
            scan_mode=config["scan_mode"],
            selected_plugins=selected_plugins,
        )

        last_scan_data.update({
            "target": normalized_target,
            "scan_mode": config["scan_mode"],
            "findings": findings,
            "accepted_findings": accepted_findings,
            "scan_diff": scan_diff,
            "audit_meta": audit_meta,
        })

        if all_findings:
            save_scan_history(
                normalized_target, config["scan_mode"], stats, all_findings, audit_meta=audit_meta)
    else:
        stats = compute_stats([])

    history_list = get_recent_scans(limit=10)
    return render_template(
        "index.html",
        config=config,
        findings=findings,
        accepted_findings=accepted_findings,
        stats=stats,
        scan_diff=scan_diff,
        audit_meta=audit_meta,
        history_list=history_list,
        active_history_id=None,
        validation_errors=validation_errors,
    )


@app.route("/api/history")
def api_history():
    limit = request.args.get("limit", default=20, type=int)
    limit = max(1, min(limit or 20, 100))
    return jsonify({"scans": get_recent_scans(limit=limit)})


@app.route("/api/risk-exceptions", methods=["GET", "POST", "DELETE"])
def api_risk_exceptions():
    init_history_db()
    if request.method == "GET":
        return jsonify({"exceptions": list(get_accepted_risks_map().values())})

    data = request.get_json(silent=True) or {}
    if request.method == "POST":
        fp = str(data.get("fingerprint") or "").strip(
        ).lower() or _finding_fingerprint(data)
        reason = str(data.get("reason") or "Accepted lab exception").strip()
        owner = str(data.get("owner") or "SOC-Lab").strip()
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                """
                INSERT INTO accepted_risks (fingerprint, target, plugin, title, reason, owner, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET reason=excluded.reason, owner=excluded.owner
                """,
                (
                    fp,
                    str(data.get("target") or ""),
                    str(data.get("plugin") or ""),
                    str(data.get("title") or ""),
                    reason,
                    owner,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            conn.commit()
        return jsonify({"ok": True, "fingerprint": fp})

    fp = str(request.args.get("fingerprint") or data.get(
        "fingerprint") or "").strip().lower()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM accepted_risks WHERE fingerprint = ?", (fp,))
        conn.commit()
    return jsonify({"ok": True, "deleted": fp})


@app.route("/history/<int:scan_id>")
def view_history(scan_id):
    row = get_scan_by_id(scan_id)
    if not row:
        return "Scan history record not found.", 404

    try:
        all_findings = json.loads(row["findings_json"] or "[]")
    except Exception:
        all_findings = []

    try:
        audit_meta = json.loads(row.get("meta_json") or "{}")
    except Exception:
        audit_meta = {}

    active_findings, accepted_findings = apply_risk_suppression(all_findings)

    used_plugins = []
    for f in all_findings:
        p_key = (f.get("plugin") or "").strip()
        if p_key and p_key not in used_plugins:
            used_plugins.append(p_key)

    if not audit_meta.get("plugins"):
        audit_meta["plugins"] = used_plugins

    config = {
        "target": row["target"],
        "scan_mode": row["scan_mode"],
        "ssh_user": "labadmin",
        "ssh_port": 22,
        "plugins": used_plugins if used_plugins else ["port_banner", "web_headers"],
    }
    stats = compute_stats(active_findings)
    scan_diff = compute_scan_diff(
        row["target"],
        all_findings,
        scan_mode=row["scan_mode"],
        selected_plugins=used_plugins,
        exclude_scan_id=row["id"],
    )

    last_scan_data.update({
        "target": row["target"],
        "scan_mode": row["scan_mode"],
        "findings": active_findings,
        "accepted_findings": accepted_findings,
        "scan_diff": scan_diff,
        "audit_meta": audit_meta,
    })

    history_list = get_recent_scans(limit=10)
    return render_template(
        "index.html",
        config=config,
        findings=active_findings,
        accepted_findings=accepted_findings,
        stats=stats,
        scan_diff=scan_diff,
        audit_meta=audit_meta,
        history_list=history_list,
        active_history_id=row["id"],
        validation_errors=[],
    )


@app.route("/export/json")
def export_json():
    payload = {
        "target": last_scan_data["target"],
        "scan_mode": last_scan_data["scan_mode"],
        "scan_diff": last_scan_data.get("scan_diff"),
        "audit_meta": last_scan_data.get("audit_meta", {}),
        "total_findings": len(last_scan_data["findings"]),
        "accepted_risks_count": len(last_scan_data.get("accepted_findings", [])),
        "findings": last_scan_data["findings"],
        "accepted_findings": last_scan_data.get("accepted_findings", []),
    }
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={
            "Content-Disposition": "attachment; filename=vulnseeker_report.json"},
    )


@app.route("/export/csv")
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Status", "Target", "Title", "Plugin",
                    "Auth Mode", "Severity", "Evidence", "Remediation"])

    for f in last_scan_data["findings"]:
        writer.writerow([
            "ACTIVE",
            f.get("target", last_scan_data["target"]),
            f.get("title", ""),
            f.get("plugin", ""),
            f.get("auth_mode", ""),
            f.get("severity", ""),
            f.get("evidence", ""),
            f.get("remediation", ""),
        ])

    for f in last_scan_data.get("accepted_findings", []):
        writer.writerow([
            "ACCEPTED_RISK",
            f.get("target", last_scan_data["target"]),
            f.get("title", ""),
            f.get("plugin", ""),
            f.get("auth_mode", ""),
            f.get("severity", ""),
            f.get("evidence", ""),
            f.get("remediation", ""),
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnseeker_report.csv"},
    )


@app.route("/export/html")
def export_html():
    view = (request.args.get("view") or "tech").strip().lower()
    if view not in ("exec", "tech"):
        view = "tech"

    findings = last_scan_data.get("findings", [])
    accepted = last_scan_data.get("accepted_findings", [])
    audit_meta = _normalize_audit_meta(
        last_scan_data.get("audit_meta"), findings)
    stats = compute_stats(findings)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    esc = html.escape

    exec_summary_html = build_executive_summary_html(
        target=last_scan_data["target"],
        scan_mode=last_scan_data["scan_mode"],
        risk_score=stats["risk_score"],
        grade=stats["security_grade"],
        risk_label=stats["risk_label"],
        findings=findings,
        accepted_count=len(accepted),
        scan_diff=last_scan_data.get("scan_diff"),
    )

    if view == "exec":
        body_section = _build_exec_actions_html(findings)
    else:
        rows_html = [
            "<tr>"
            f"<td>{esc(str(f.get('target', last_scan_data['target'])))}</td>"
            f"<td><strong>{esc(str(f.get('title', '')))}</strong></td>"
            f"<td>{esc(str(f.get('plugin', '')))}</td>"
            f"<td>{_severity_badge_html(str(f.get('severity', '')))}</td>"
            f"<td><pre style='white-space:pre-wrap;margin:0;'>{esc(str(f.get('evidence', '')))}</pre></td>"
            f"<td>{esc(str(f.get('remediation', '')))}</td>"
            "</tr>"
            for f in findings
        ]
        body_rows = "\n".join(rows_html) if rows_html else (
            "<tr><td colspan='6' style='text-align:center;'>No findings available.</td></tr>"
        )
        body_section = f"""
        <table>
          <thead>
            <tr>
              <th>Target</th>
              <th>Finding</th>
              <th>Plugin</th>
              <th>Severity</th>
              <th>Evidence</th>
              <th>Remediation</th>
            </tr>
          </thead>
          <tbody>
            {body_rows}
          </tbody>
        </table>
        """

    plugins_text = ", ".join(
        audit_meta["plugins"]) if audit_meta["plugins"] else "N/A"
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VulnSeeker Security Report ({esc(view.upper())})</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #0f172a; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 16px; line-height: 1.6; }}
  .summary {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }}
  .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 14px; min-width: 120px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  @media print {{ .no-print {{ display: none; }} }}
</style>
</head>
<body>
  <div class="no-print" style="margin-bottom:12px;">
    <a href="/export/html?view=exec">Executive View</a> |
    <a href="/export/html?view=tech">Technical View</a> |
    <button onclick="window.print()">Print / Save as PDF</button>
  </div>
  <h1>VulnSeeker Assessment Report — {esc(view.upper())}</h1>
  <div class="meta">
    <strong>Target:</strong> {esc(str(last_scan_data["target"]))} |
    <strong>Mode:</strong> {esc(str(last_scan_data["scan_mode"]))} |
    <strong>Generated:</strong> {esc(generated_at)}<br>
    <strong>Plugins:</strong> {esc(plugins_text)} |
    <strong>Duration:</strong> {esc(audit_meta["duration_display"])} |
    <strong>Unreachable:</strong> {esc(audit_meta["unreachable_display"])}
  </div>
  {exec_summary_html}
  <div class="summary">
    <div class="card"><div>Risk Score</div><strong>{stats["risk_score"]}/100</strong></div>
    <div class="card"><div>Total Findings</div><strong>{stats["total"]}</strong></div>
    <div class="card"><div>High / Medium</div><strong>{stats["high"]} / {stats["medium"]}</strong></div>
    <div class="card"><div>Low / Info</div><strong>{stats["low"]} / {stats["info"]}</strong></div>
    <div class="card"><div>Accepted Risks</div><strong>{len(accepted)}</strong></div>
  </div>
  {body_section}
</body>
</html>"""

    return Response(
        html_doc,
        mimetype="text/html",
        headers={"Content-Disposition": "inline; filename=vulnseeker_report.html"},
    )


def _is_valid_host_token(host: str) -> bool:
    token = str(host or "").strip()
    if not token or "," in token:
        return False
    return _is_valid_target(token)


def _extract_open_ports(findings: list[dict]) -> list[int]:
    ports = []
    for f in findings or []:
        plugin = str((f or {}).get("plugin") or "").strip().lower()
        title = str((f or {}).get("title") or "")
        evidence = str((f or {}).get("evidence") or "")

        # Prioritized explicit TCP port patterns (avoids IP octets and version numbers)
        matches = re.findall(r":(\d{1,5})/tcp\b",
                             evidence, flags=re.IGNORECASE)
        if not matches and plugin in ("port_banner", "ports_audit"):
            matches = re.findall(
                r"\bport\s+(\d{1,5})\b", f"{title} {evidence}", flags=re.IGNORECASE)

        for m in matches:
            p = int(m)
            if 1 <= p <= 65535 and p not in ports:
                ports.append(p)
    return sorted(ports)


def _guess_os_hint(findings: list[dict]) -> str:
    blob = " ".join(
        f"{f.get('title', '')} {f.get('evidence', '')}" for f in (findings or [])
    ).lower()
    if "ubuntu" in blob:
        return "Ubuntu Linux"
    if "debian" in blob:
        return "Debian Linux"
    if "windows" in blob:
        return "Windows"
    if "openssh" in blob:
        return "Linux (SSH)"
    return "Unknown"


def _build_assets_payload():
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT id, created_at, target, scan_mode, total_findings,
                   high_count, medium_count, low_count, info_count,
                   risk_score, security_grade, findings_json
            FROM scans
            ORDER BY id DESC
            """
        ).fetchall()

    by_host = {}
    for r in rows:
        raw_targets = [t.strip()
                       for t in str(r["target"] or "").split(",") if t.strip()]
        if not raw_targets:
            continue
        try:
            all_findings = json.loads(r["findings_json"] or "[]")
        except Exception:
            all_findings = []

        for host in raw_targets:
            host_findings = [
                f for f in all_findings
                if str(f.get("target") or host).strip() == host
            ] or all_findings

            active_findings, _ = apply_risk_suppression(host_findings)
            stats = compute_stats(active_findings) if host_findings else {
                "risk_score": int(r["risk_score"] or 0),
                "security_grade": r["security_grade"] or "A",
            }
            mode_norm = str(r["scan_mode"] or "non-auth").strip().lower()
            ports = _extract_open_ports(active_findings)

            if host not in by_host:
                by_host[host] = {
                    "host": host,
                    "is_valid": _is_valid_host_token(host),
                    "os_hint": _guess_os_hint(active_findings),
                    "modes": set(),
                    "open_ports": set(),
                    "latest_scan_id": r["id"],
                    "last_seen": r["created_at"],
                    "risk_score": stats["risk_score"],
                    "grade": stats["security_grade"],
                    "latest_findings": active_findings,
                    "scan_records": [],
                }

            entry = by_host[host]
            entry["modes"].add(mode_norm)
            entry["open_ports"].update(ports)
            if entry["os_hint"] == "Unknown":
                guessed = _guess_os_hint(active_findings)
                if guessed != "Unknown":
                    entry["os_hint"] = guessed
            entry["scan_records"].append({
                "id": r["id"],
                "mode": mode_norm,
                "fingerprints": {_finding_fingerprint(f) for f in active_findings},
            })

    assets = []
    auth_covered = 0
    high_risk_hosts = 0
    hosts_with_regressions = 0
    invalid_hosts = 0

    for host, info in by_host.items():
        if not info["is_valid"]:
            invalid_hosts += 1
        if "auth" in info["modes"] or "all" in info["modes"]:
            auth_covered += 1
        if info["grade"] in ("C", "D"):
            high_risk_hosts += 1

        recs = info["scan_records"]
        if len(recs) >= 2:
            curr_fp = recs[0]["fingerprints"]
            prev_fp = recs[1]["fingerprints"]
            delta = {
                "has_previous": True,
                "new": len(curr_fp - prev_fp),
                "resolved": len(prev_fp - curr_fp),
                "unchanged": len(curr_fp & prev_fp),
            }
        else:
            delta = {
                "has_previous": False,
                "new": len(recs[0]["fingerprints"]) if recs else 0,
                "resolved": 0,
                "unchanged": 0,
            }

        if delta["new"] > 0:
            hosts_with_regressions += 1

        gaps = []
        if "auth" not in info["modes"] and "all" not in info["modes"]:
            gaps.append("No AUTH scan yet")
        if "non-auth" not in info["modes"] and "all" not in info["modes"]:
            gaps.append("No NON-AUTH scan yet")

        top_actions = []
        ranked = sorted(
            info["latest_findings"],
            key=lambda f: (_get_priority_rank(f), str(f.get("title") or "")),
        )
        for f in ranked:
            rank = _get_priority_rank(f)
            if rank in (1, 2):
                top_actions.append({
                    "prio": f"P{rank}",
                    "title": f.get("title") or "Finding",
                    "remediation": f.get("remediation") or "",
                })
            if len(top_actions) >= 3:
                break

        modes_sorted = sorted(info["modes"])
        coverage = "AUTH + NON-AUTH" if len(modes_sorted) > 1 else (
            modes_sorted[0].upper() if modes_sorted else "N/A")

        assets.append({
            "host": host,
            "is_valid": info["is_valid"],
            "os_hint": info["os_hint"],
            "modes": modes_sorted,
            "coverage": coverage,
            "open_ports": sorted(info["open_ports"]),
            "grade": info["grade"],
            "risk_score": info["risk_score"],
            "delta": delta,
            "last_seen": info["last_seen"],
            "latest_scan_id": info["latest_scan_id"],
            "gaps": gaps,
            "top_actions": top_actions,
        })

    assets.sort(key=lambda a: (not a["is_valid"], -a["risk_score"], a["host"]))

    summary = {
        "total_hosts": len(assets),
        "auth_covered": auth_covered,
        "high_risk_hosts": high_risk_hosts,
        "hosts_with_regressions": hosts_with_regressions,
        "invalid_hosts": invalid_hosts,
    }
    return summary, assets


@app.route("/assets")
def assets_page():
    summary, assets = _build_assets_payload()
    return render_template("assets.html", summary=summary, assets=assets)


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
