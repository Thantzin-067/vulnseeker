import socket
from typing import Any, Dict, List, Tuple
from plugins.base_plugin import BasePlugin


class PortBannerPlugin(BasePlugin):
    key = "port_banner"
    name = "TCP Port & Banner Scanner"
    category = "network"
    auth_required = False
    default_severity = "Low"

    COMMON_PORTS = [21, 22, 23, 25, 53, 80,
                    110, 143, 443, 445, 3306, 8000, 8080]

    # (match_substrings_all_lower, service_label, detected_ver, severity, remediation)
    OUTDATED_RULES: List[Tuple[Tuple[str, ...], str, str, str, str]] = [
        (
            ("vsftpd", "2.3.4"),
            "FTP (vsFTPd)",
            "2.3.4",
            "High",
            "Upgrade vsFTPd to a supported version, disable anonymous/unencrypted FTP, and use SFTP/FTPS.",
        ),
        (
            ("openssh", "4.7p1"),
            "SSH (OpenSSH)",
            "4.7p1",
            "High",
            "Upgrade OpenSSH to a current supported release and disable legacy SSHv1 / weak key algorithms.",
        ),
        (
            ("apache", "2.2."),
            "HTTP (Apache)",
            "2.2.x",
            "Medium",
            "Upgrade Apache HTTP Server to a supported version and apply latest security patches.",
        ),
        (
            ("samba", "3.0."),
            "SMB (Samba)",
            "3.0.x",
            "High",
            "Upgrade Samba to a supported release, disable SMBv1, and restrict SMB ports via firewall.",
        ),
    ]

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

    def _check_outdated_banner(self, target: str, port: int, banner: str) -> Dict[str, Any] | None:
        if not banner or banner == "No banner returned":
            return None
        lower_banner = banner.lower()
        for tokens, service_label, ver_label, sev, rem in self.OUTDATED_RULES:
            if all(tok in lower_banner for tok in tokens):
                return {
                    "title": f"Outdated {service_label} Version Detected ({ver_label})",
                    "plugin": self.key,
                    "auth_mode": "Non-Auth",
                    "severity": sev,
                    "evidence": f"Target {target}:{port}/tcp banner indicates legacy/outdated version -> {banner}",
                    "remediation": rem,
                }
        return None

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

                        outdated_finding = self._check_outdated_banner(
                            target, port, banner)
                        if outdated_finding:
                            findings.append(outdated_finding)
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
