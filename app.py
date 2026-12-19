import csv
import html
import io
import ipaddress
import json
import re
import sqlite3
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
    "scan_diff": None,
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
                findings_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan_history(target, scan_mode, stats, findings):
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (
                created_at, target, scan_mode, total_findings,
                high_count, medium_count, low_count, info_count,
                risk_score, security_grade, findings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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


def _finding_fingerprint(finding: dict) -> str:
    target = str((finding or {}).get("target") or "").strip().lower()
    plugin = str((finding or {}).get("plugin") or "").strip().lower()
    title = str((finding or {}).get("title") or "").strip().lower()
    return f"{target}|{plugin}|{title}"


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

    # Healthy / negative checks must never become P1 or P2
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

    # P1: Direct/exploitable risk — cleartext remote services, exposed DBs, outdated/vulnerable banners
    p1_tokens = (
        "OUTDATED", "VULNERABLE", "EXPLOIT",
        "IS REACHABLE", "PORT 21", "PORT 23", "PORT 445",
        ":21/TCP", ":23/TCP", ":445/TCP", ":3306/TCP", ":5432/TCP",
    )
    if sev == "high" or any(tok in combined for tok in p1_tokens):
        return 1

    # P2: Conditional hardening — confirmed auth config/service weakness or medium exposure with missing controls
    p2_tokens = ("INACTIVE", "FAILED", "MISSING",
                 "UNENCRYPTED", "NO AUTH", "WEAK", "WEAKNESSES")
    if (auth_mode == "auth" and sev in ("medium", "low") and any(tok in combined for tok in p2_tokens)) or (
        sev == "medium" and any(tok in combined for tok in p2_tokens)
    ):
        return 2

    # P3: Baseline/informational — standard open ports without confirmed exploitability
    return 3


def build_executive_summary_html(
    target: str,
    scan_mode: str,
    risk_score: int,
    grade: str,
    risk_label: str,
    findings: list[dict],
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
            "border-top:1px solid #e2e8f0;'>"
            f"<span style='font-size:11px;font-weight:700;color:{accent};white-space:nowrap;'>P{_get_priority_rank(f)}</span>"
            f"<div><strong>{html.escape(str(f.get('title') or 'Finding'))}</strong> "
            f"<span style='color:#475569;'>&mdash; {html.escape(str(f.get('remediation') or ''))}</span></div>"
            "</div>"
            for f in top_actions
        )
    else:
        chips_html = "<div style='font-size:12.5px;color:#475569;padding-top:6px;'>No immediate action items.</div>"

    return f"""
    <section style="border:1px solid #e2e8f0;border-left:4px solid {accent};border-radius:6px;padding:12px 16px;margin-bottom:16px;background:#ffffff;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
        <div>
          <span style="font-size:14px;font-weight:700;color:#0f172a;">Executive Verdict</span>
          <span style="margin-left:8px;font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:999px;background:{badge_bg};color:{badge_fg};">{html.escape(verdict)}</span>
        </div>
        <div style="font-size:12px;color:#64748b;">Grade {html.escape(str(grade))} &middot; {html.escape(str(risk_label))}</div>
      </div>
      <div style="font-size:13px;color:#334155;margin-top:6px;">{posture_note}</div>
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


@app.route("/", methods=["GET", "POST"])
def index():
    config = {
        "target": "10.10.10.7",
        "scan_mode": "non-auth",
        "ssh_user": "labadmin",
        "ssh_port": 22,
        "plugins": ["port_banner", "web_headers"],
    }

    findings = []
    validation_errors = []
    scan_diff = None

    if request.method == "POST":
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
                "Invalid target skipped: " + ", ".join(invalid_targets)
            )

        is_multi = len(targets) > 1
        all_findings = []

        for single_target in targets:
            target_findings = engine.execute(
                target=single_target,
                scan_mode=config["scan_mode"],
                selected_keys=selected_plugins,
                context=context,
            )
            for item in target_findings:
                item_copy = dict(item)
                item_copy["target"] = single_target
                if is_multi and not item_copy.get("title", "").startswith(f"[{single_target}]"):
                    item_copy["title"] = f"[{single_target}] {item_copy.get('title', '')}"
                all_findings.append(item_copy)

        findings = all_findings
        normalized_target = ", ".join(targets) if targets else config["target"]
        last_scan_data["target"] = normalized_target
        last_scan_data["scan_mode"] = config["scan_mode"]
        last_scan_data["findings"] = findings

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
        security_grade, risk_label = build_risk_label(risk_score)
        stats["risk_score"] = risk_score
        stats["security_grade"] = security_grade
        stats["risk_label"] = risk_label

        scan_diff = compute_scan_diff(
            normalized_target,
            findings,
            scan_mode=config["scan_mode"],
            selected_plugins=selected_plugins,
        )
        last_scan_data["scan_diff"] = scan_diff

        if findings:
            save_scan_history(normalized_target,
                              config["scan_mode"], stats, findings)
    else:
        stats = {
            "total": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "risk_score": 0,
            "security_grade": "A",
            "risk_label": "Low Risk",
        }

    history_list = get_recent_scans(limit=10)
    return render_template(
        "index.html",
        config=config,
        findings=findings,
        stats=stats,
        scan_diff=scan_diff,
        history_list=history_list,
        active_history_id=None,
        validation_errors=validation_errors,
    )


@app.route("/api/history")
def api_history():
    limit = request.args.get("limit", default=20, type=int)
    limit = max(1, min(limit or 20, 100))
    return jsonify({"scans": get_recent_scans(limit=limit)})


@app.route("/history/<int:scan_id>")
def view_history(scan_id):
    row = get_scan_by_id(scan_id)
    if not row:
        return "Scan history record not found.", 404

    try:
        findings = json.loads(row["findings_json"] or "[]")
    except Exception:
        findings = []

    used_plugins = []
    for f in findings:
        p_key = (f.get("plugin") or "").strip()
        if p_key and p_key not in used_plugins:
            used_plugins.append(p_key)

    config = {
        "target": row["target"],
        "scan_mode": row["scan_mode"],
        "ssh_user": "labadmin",
        "ssh_port": 22,
        "plugins": used_plugins if used_plugins else ["port_banner", "web_headers"],
    }
    risk_score = int(row["risk_score"])
    grade, risk_label = build_risk_label(risk_score)
    stats = {
        "total": int(row["total_findings"]),
        "high": int(row["high_count"]),
        "medium": int(row["medium_count"]),
        "low": int(row["low_count"]),
        "info": int(row["info_count"]),
        "risk_score": risk_score,
        "security_grade": row["security_grade"] or grade,
        "risk_label": risk_label,
    }

    scan_diff = compute_scan_diff(
        row["target"],
        findings,
        scan_mode=row["scan_mode"],
        selected_plugins=used_plugins,
        exclude_scan_id=row["id"],
    )

    last_scan_data["target"] = row["target"]
    last_scan_data["scan_mode"] = row["scan_mode"]
    last_scan_data["findings"] = findings
    last_scan_data["scan_diff"] = scan_diff

    history_list = get_recent_scans(limit=10)
    return render_template(
        "index.html",
        config=config,
        findings=findings,
        stats=stats,
        scan_diff=scan_diff,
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
        "total_findings": len(last_scan_data["findings"]),
        "findings": last_scan_data["findings"],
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
    writer.writerow(["Target", "Title", "Plugin", "Auth Mode",
                    "Severity", "Evidence", "Remediation"])

    for f in last_scan_data["findings"]:
        writer.writerow([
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
    findings = last_scan_data.get("findings", [])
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
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    esc = html.escape

    exec_summary_html = build_executive_summary_html(
        target=last_scan_data["target"],
        scan_mode=last_scan_data["scan_mode"],
        risk_score=risk_score,
        grade=grade,
        risk_label=risk_label,
        findings=findings,
        scan_diff=last_scan_data.get("scan_diff"),
    )

    rows_html = []
    for f in findings:
        rows_html.append(
            "<tr>"
            f"<td>{esc(str(f.get('target', last_scan_data['target'])))}</td>"
            f"<td><strong>{esc(str(f.get('title', '')))}</strong></td>"
            f"<td>{esc(str(f.get('plugin', '')))}</td>"
            f"<td>{_severity_badge_html(str(f.get('severity', '')))}</td>"
            f"<td><pre style='white-space:pre-wrap;margin:0;'>{esc(str(f.get('evidence', '')))}</pre></td>"
            f"<td>{esc(str(f.get('remediation', '')))}</td>"
            "</tr>"
        )

    body_rows = "\n".join(rows_html) if rows_html else (
        "<tr><td colspan='6' style='text-align:center;'>No findings available.</td></tr>"
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VulnSeeker Security Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #0f172a; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 16px; }}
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
    <button onclick="window.print()">Print / Save as PDF</button>
  </div>
  <h1>VulnSeeker Assessment Report</h1>
  <div class="meta">
    <strong>Target:</strong> {esc(str(last_scan_data["target"]))} |
    <strong>Mode:</strong> {esc(str(last_scan_data["scan_mode"]))} |
    <strong>Generated:</strong> {esc(generated_at)}
  </div>
  {exec_summary_html}
  <div class="summary">
    <div class="card"><div>Risk Score</div><strong>{risk_score}/100</strong></div>
    <div class="card"><div>Total Findings</div><strong>{stats["total"]}</strong></div>
    <div class="card"><div>High / Medium</div><strong>{stats["high"]} / {stats["medium"]}</strong></div>
    <div class="card"><div>Low / Info</div><strong>{stats["low"]} / {stats["info"]}</strong></div>
  </div>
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
</body>
</html>"""

    return Response(
        html_doc,
        mimetype="text/html",
        headers={"Content-Disposition": "inline; filename=vulnseeker_report.html"},
    )


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
