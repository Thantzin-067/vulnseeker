import socket
from typing import Any, Dict, List
from plugins.base_plugin import BasePlugin


class PortBannerPlugin(BasePlugin):
    key = "port_banner"
    name = "TCP Port & Banner Scanner"
    category = "network"
    auth_required = False
    default_severity = "Low"

    COMMON_PORTS = [21, 22, 23, 25, 53, 80,
                    110, 143, 443, 445, 3306, 8000, 8080]

    def _get_banner(self, target: str, port: int, timeout: float) -> str:
        try:
            with socket.create_connection((target, port), timeout=timeout) as conn:
                conn.settimeout(timeout)
                if port in (80, 8000, 8080):
                    conn.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
                raw = conn.recv(1024)
                if not raw:
                    return "No banner returned"
                first_line = raw.decode("utf-8", errors="ignore").splitlines()
                return first_line[0].strip() if first_line else "No banner returned"
        except Exception:
            return "No banner returned"

    def run(self, target: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        timeout = float(context.get("timeout", 0.8))
        findings: List[Dict[str, Any]] = []

        for port in self.COMMON_PORTS:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    if sock.connect_ex((target, port)) == 0:
                        banner = self._get_banner(target, port, timeout)
                        risky_cleartext = port in (21, 23, 445)
                        findings.append({
                            "title": f"Open TCP Port {port} Detected",
                            "plugin": self.key,
                            "auth_mode": "Non-Auth",
                            "severity": "Medium" if risky_cleartext else "Low",
                            "evidence": f"Target {target}:{port}/tcp is OPEN | Banner: {banner}",
                            "remediation": (
                                "Disable unencrypted/high-risk services (FTP/Telnet/SMB exposure) or restrict access via firewall."
                                if risky_cleartext
                                else "Verify this service is required and restrict exposure with firewall rules."
                            ),
                        })
            except Exception:
                continue

        if not findings:
            findings.append({
                "title": "No Common Open TCP Ports Found",
                "plugin": self.key,
                "auth_mode": "Non-Auth",
                "severity": "Info",
                "evidence": f"Checked common TCP ports on {target}; none responded as open within timeout.",
                "remediation": "Confirm target IP is reachable on the lab network and desired services are running.",
            })

        return findings
