from typing import Any, Dict, List
import paramiko
from plugins.base_plugin import BasePlugin


class PortsAuditPlugin(BasePlugin):
    key: str = "ports_audit"
    name: str = "Listening Ports & Services Audit"
    category: str = "network"
    auth_required: bool = True
    default_severity: str = "Info"

    def run(self, target: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        auth = context.get("auth", {})
        username = (auth.get("username") or "").strip()
        password = auth.get("password") or ""
        port = int(auth.get("port") or 22)
        timeout = float(context.get("timeout") or 3.0)

        if not username:
            return [
                {
                    "title": "SSH Username Missing for Ports Audit",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": "No SSH username was provided.",
                    "remediation": "Provide a valid SSH username to audit listening ports.",
                }
            ]

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            client.connect(
                hostname=target,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                banner_timeout=timeout,
                auth_timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )

            _, stdout, stderr = client.exec_command(
                "ss -tulnp 2>&1 || ss -tuln 2>&1", timeout=timeout
            )
            output = stdout.read().decode("utf-8", errors="ignore").strip()
            err_out = stderr.read().decode("utf-8", errors="ignore").strip()
            combined = output or err_out

            if not combined:
                return [
                    {
                        "title": "Listening Ports Output Empty",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"[Auth SSH @ {target}:{port}] No socket output returned.",
                        "remediation": "Verify that ss or network socket utilities are available on the target host.",
                    }
                ]

            lines = [line.strip()
                     for line in combined.splitlines() if line.strip()]
            entries = [
                line for line in lines
                if not line.lower().startswith(("netid", "state"))
            ]

            risky_ports = {"23", "21", "445", "3389", "6379", "27017"}
            exposed_risky = []
            for entry in entries:
                for rp in risky_ports:
                    if f":{rp} " in entry or entry.endswith(f":{rp}"):
                        exposed_risky.append(rp)

            cleaned_entries = [" ".join(entry.split()) for entry in entries]
            formatted = (
                " | ".join(cleaned_entries[:6])
                if cleaned_entries
                else " ".join(combined.split())
            )

            if exposed_risky:
                ports_str = ", ".join(sorted(set(exposed_risky)))
                return [
                    {
                        "title": "Potentially Risky Listening Ports Detected",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Medium",
                        "evidence": f"[Auth SSH @ {target}:{port}] Risky ports ({ports_str}) | {formatted}",
                        "remediation": "Close unnecessary listening services or restrict access using firewall rules and SSH/VPN tunneling.",
                    }
                ]

            return [
                {
                    "title": "Listening Ports & Services Snapshot",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"[Auth SSH @ {target}:{port}] Active sockets ({len(entries)}): {formatted}",
                    "remediation": "Review listening ports regularly and disable unused daemons to reduce attack surface.",
                }
            ]

        except Exception as exc:
            return [
                {
                    "title": "Ports Audit Connection Failed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"SSH ports check failed on {target}:{port}: {exc}",
                    "remediation": "Check SSH credentials, network reachability, and service availability.",
                }
            ]
        finally:
            client.close()
