from typing import Any, Dict, List
import paramiko
from plugins.base_plugin import BasePlugin


class SSHAuditPlugin(BasePlugin):
    key = "ssh_audit"
    name = "Ubuntu SSH & System Audit"
    category = "system"
    auth_required = True
    default_severity = "Medium"

    def run(self, target: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        auth = context.get("auth") or {}
        username = (auth.get("username") or "").strip()
        password = auth.get("password") or ""
        port = int(auth.get("port") or 22)
        timeout = float(context.get("timeout") or 4.0)

        if not username or not password:
            return [{
                "title": "SSH Credentials Missing for Auth Scan",
                "plugin": self.key,
                "auth_mode": "Auth",
                "severity": "Info",
                "evidence": "SSH username or password was not supplied for authenticated check.",
                "remediation": "Select Auth Scan or Full Scan and provide valid lab SSH credentials.",
            }]

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        findings: List[Dict[str, Any]] = []

        try:
            client.connect(
                hostname=target,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )

            _, out_os, _ = client.exec_command(
                "head -n 2 /etc/os-release", timeout=timeout)
            os_summary = out_os.read().decode(
                "utf-8", errors="ignore").strip().replace("\n", " | ")

            _, out_root, _ = client.exec_command(
                "grep -Ei '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null || true",
                timeout=timeout,
            )
            root_setting = out_root.read().decode(
                "utf-8", errors="ignore").strip() or "Not explicitly set (check distro default)"

            if "yes" in root_setting.lower():
                findings.append({
                    "title": "Root Login Permitted in SSH Daemon",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "High",
                    "evidence": f"[Auth SSH @ {target}:{port}] {os_summary} | {root_setting}",
                    "remediation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload the SSH service.",
                })
            else:
                findings.append({
                    "title": "SSH Root Login Check Completed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Low",
                    "evidence": f"[Auth SSH @ {target}:{port}] {os_summary} | {root_setting}",
                    "remediation": "Keep root SSH login disabled and use standard user accounts with sudo privilege control.",
                })

        except Exception as exc:
            findings.append({
                "title": "Authenticated SSH Audit Failed",
                "plugin": self.key,
                "auth_mode": "Auth",
                "severity": "Info",
                "evidence": f"Could not authenticate to {target}:{port} as '{username}': {exc}",
                "remediation": "Verify target IP, SSH service status, port number, and lab credentials.",
            })
        finally:
            client.close()

        return findings
