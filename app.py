import csv
import html
import io
import ipaddress
import json
import re
import sqlite3
from datetime import datetime
from flask import Flask, Response, render_template, request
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
    # Reject repetitive dummy labels like E.E.E.E or aaa.bbb.ccc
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


def compute_scan_diff(target: str, current_findings: list[dict], exclude_scan_id: int | None = None) -> dict:
    init_history_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        if exclude_scan_id is not None:
            row = conn.execute(
                """
                SELECT id, created_at, risk_score, security_grade, findings_json
                FROM scans
                WHERE target = ? AND id < ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (target, exclude_scan_id),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT id, created_at, risk_score, security_grade, findings_json
                FROM scans
                WHERE target = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (target,),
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

    curr_keys = {_finding_fingerprint(f) for f in (current_findings or [])}
    prev_keys = {_finding_fingerprint(f) for f in prev_findings}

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
    combined = (
        str((finding or {}).get("title") or "")
        + " "
        + str((finding or {}).get("evidence") or "")
    ).upper()

    high_risk_exposure = any(
        token in combined
        for token in ("EXTERNAL", "0.0.0.0", "OPEN", "3306", "5432", "21", "23", "445")
    )
    if sev == "high" or (sev == "medium" and high_risk_exposure):
        return 1

    actionable_tokens = ("OUTDATED", "INACTIVE", "FAILED",
                         "MISSING", "WEAKNESSES")
    if sev in ("medium", "low") or any(tok in combined for tok in actionable_tokens):
        return 2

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
        posture_note = (
            "High-risk exposure သို့မဟုတ် အရေးကြီး ပြဿနာ တွေ့ရှိထားသဖြင့် "
            "exposed service/port နှင့် critical findings များကို ဦးစားပေး ပြင်ဆင်သင့်သည်။"
        )
    elif p2_count > 0 or int(risk_score or 0) > 0:
        posture_note = (
            "Host configuration၊ service status သို့မဟုတ် package update လိုအပ်ချက်များ ရှိနေသဖြင့် "
            "hardening နှင့် patching ကို ဆက်လက် လုပ်ဆောင်သင့်သည်။"
        )
    else:
        posture_note = (
            "ချက်ချင်း ပြင်ဆင်ရန် လိုအပ်သော ပြဿနာ မတွေ့ရှိဘဲ baseline အခြေအနေ ကောင်းမွန်သည်။"
        )

    diff_html = ""
    if scan_diff and scan_diff.get("has_previous"):
        diff_html = (
            f"<div style='font-size:13px; margin-bottom:8px;'>"
            f"<strong>Delta vs Previous Scan (#{scan_diff['previous_scan_id']} · {html.escape(str(scan_diff['previous_created_at']))}):</strong> "
            f"<span style='color:#b91c1c;'>New: {scan_diff['new_count']}</span> &nbsp;|&nbsp; "
            f"<span style='color:#15803d;'>Resolved: {scan_diff['resolved_count']}</span> &nbsp;|&nbsp; "
            f"<span>Unchanged: {scan_diff['unchanged_count']}</span>"
            f"</div>"
        )

    top_actions = [f for f in ranked if _get_priority_rank(f) in (1, 2)][:3]
    if top_actions:
        actions_html = "".join(
            f"<li><strong>[P{_get_priority_rank(f)}] {html.escape(str(f.get('title') or 'Finding'))}:</strong> "
            f"{html.escape(str(f.get('remediation') or 'Review finding and apply recommended fix.'))}</li>"
            for f in top_actions
        )
    else:
        actions_html = "<li>ချက်ချင်း လုပ်ဆောင်ရန် လိုအပ်သော action item မရှိပါ။</li>"

    return f"""
    <section style="border:1px solid #cbd5e1; border-radius:8px; padding:14px 16px; margin-bottom:18px; background:#f8fafc;">
      <h2 style="margin:0 0 8px 0; font-size:17px;">Executive Summary &amp; Posture Verdict</h2>
      <div style="font-size:13px; margin-bottom:8px;">
        <strong>Target:</strong> {html.escape(str(target or 'N/A'))} &nbsp;|&nbsp;
        <strong>Mode:</strong> {html.escape(str(scan_mode or 'N/A').upper())} &nbsp;|&nbsp;
        <strong>Risk Score:</strong> {html.escape(str(risk_score))}/100 (Grade {html.escape(str(grade))}) &mdash; {html.escape(str(risk_label))}
      </div>
      <div style="font-size:13px; margin-bottom:8px;">
        <strong>Overall Posture:</strong> {posture_note}
      </div>
      {diff_html}
      <div style="font-size:13px;">
        <strong>Top Action Items:</strong>
        <ul style="margin:4px 0 0 18px;">
          {actions_html}
        </ul>
      </div>
    </section>
    """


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

        scan_diff = compute_scan_diff(normalized_target, findings)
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
        row["target"], findings, exclude_scan_id=row["id"])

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
            f"<td>{esc(str(f.get('severity', '')))}</td>"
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
  body {{ font-family: Arial, sans-serif; margin: 24px; color: #0f172a; }}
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
    <div class="card"><div>Risk Score</div><strong>{risk_score}/100 (Grade {esc(grade)})</strong><div>{esc(risk_label)}</div></div>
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
