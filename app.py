import csv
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

    if request.method == "POST":
        config["target"] = request.form.get("target", "10.10.10.7").strip()
        config["scan_mode"] = request.form.get("scan_mode", "non-auth")
        config["ssh_user"] = request.form.get("ssh_user", "").strip()
        config["ssh_port"] = int(request.form.get("ssh_port") or 22)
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
        last_scan_data["target"] = ", ".join(
            targets) if targets else config["target"]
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

    if request.method == "POST" and findings:
        save_scan_history(config["target"],
                          config["scan_mode"], stats, findings)

    history_list = get_recent_scans(limit=10)
    return render_template(
        "index.html",
        config=config,
        findings=findings,
        stats=stats,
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

    config = {
        "target": row["target"],
        "scan_mode": row["scan_mode"],
        "ssh_user": "labadmin",
        "ssh_port": 22,
        "plugins": ["port_banner", "web_headers"],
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

    last_scan_data["target"] = row["target"]
    last_scan_data["scan_mode"] = row["scan_mode"]
    last_scan_data["findings"] = findings

    history_list = get_recent_scans(limit=10)
    return render_template(
        "index.html",
        config=config,
        findings=findings,
        stats=stats,
        history_list=history_list,
        active_history_id=row["id"],
        validation_errors=[],
    )


@app.route("/export/json")
def export_json():
    payload = {
        "target": last_scan_data["target"],
        "scan_mode": last_scan_data["scan_mode"],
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


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
