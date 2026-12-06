import csv
import io
import json
from flask import Flask, render_template, request
from core.engine import ScannerEngine
from flask import Flask, Response, render_template, request
from core.engine import ScannerEngine

app = Flask(__name__)
engine = ScannerEngine()
last_scan_data = {
    "target": "10.10.10.7",
    "scan_mode": "non-auth",
    "findings": [],
}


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

        findings = engine.execute(
            target=config["target"],
            scan_mode=config["scan_mode"],
            selected_keys=selected_plugins,
            context=context,
        )
        last_scan_data["target"] = config["target"]
        last_scan_data["scan_mode"] = config["scan_mode"]
        last_scan_data["findings"] = findings

    stats = {
        "total": len(findings),
        "high": sum(1 for f in findings if f["severity"] == "High"),
        "medium": sum(1 for f in findings if f["severity"] == "Medium"),
    }

    return render_template("index.html", config=config, findings=findings, stats=stats)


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
    writer.writerow(["Title", "Plugin", "Auth Mode",
                    "Severity", "Evidence", "Remediation"])

    for f in last_scan_data["findings"]:
        writer.writerow([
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
