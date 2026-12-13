import re
import socket
from typing import Any, Dict, List
from plugins.base_plugin import BasePlugin


class DbAuditPlugin(BasePlugin):
    key = "db_audit"
    name = "Database Service & Exposure Check"
    category = "service"
    auth_required = False
    default_severity = "Info"

    DB_PORTS = {
        3306: "MySQL / MariaDB",
        5432: "PostgreSQL",
    }

    def _probe_db(self, target: str, port: int, timeout: float) -> str:
        try:
            with socket.create_connection((target, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                try:
                    raw = sock.recv(256)
                    if raw:
                        cleaned = "".join(
                            ch if (32 <= ord(ch) <= 126) else " "
                            for ch in raw.decode("latin-1", errors="ignore")
                        )
                        cleaned = " ".join(cleaned.split()).strip()
                        ver_match = re.search(
                            r"(\d+\.\d+\.\d+[A-Za-z0-9._-]*)", cleaned
                        )
                        if ver_match:
                            return f"Detected version/banner: {ver_match.group(1)}"
                        if cleaned:
                            return f"Banner info: {cleaned[:60]}"
                except socket.timeout:
                    pass
                return "Port open (no initial banner)"
        except Exception:
            return "Port open (no banner response)"

    def run(self, target: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        timeout = float(context.get("timeout", 1.2))
        findings: List[Dict[str, Any]] = []

        for port, label in self.DB_PORTS.items():
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    if sock.connect_ex((target, port)) == 0:
                        detail = self._probe_db(target, port, timeout)
                        findings.append({
                            "title": f"Exposed {label} Port ({port}/tcp) Detected",
                            "plugin": self.key,
                            "auth_mode": "Non-Auth",
                            "severity": "Medium",
                            "evidence": (
                                f"Target {target}:{port}/tcp ({label}) is reachable over the network "
                                f"| {detail}"
                            ),
                            "remediation": (
                                f"Restrict {label} (port {port}) to trusted hosts/localhost via firewall (e.g. UFW) "
                                "and verify bind-address / authentication settings."
                            ),
                        })
            except Exception:
                continue

        if not findings:
            findings.append({
                "title": "No Common Database Ports Exposed",
                "plugin": self.key,
                "auth_mode": "Non-Auth",
                "severity": "Info",
                "evidence": (
                    f"Checked ports 3306 (MySQL/MariaDB) and 5432 (PostgreSQL) on {target}; "
                    "no database ports are open over the network."
                ),
                "remediation": "Keep database ports closed or restricted to trusted hosts/localhost.",
            })

        return findings
