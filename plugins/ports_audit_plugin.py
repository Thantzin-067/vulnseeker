import re
from typing import Any, Dict, List, Optional
import paramiko
from plugins.base_plugin import BasePlugin


class PortsAuditPlugin(BasePlugin):
    key: str = "ports_audit"
    name: str = "Listening Ports & Services Audit"
    category: str = "network"
    auth_required: bool = True
    default_severity: str = "Info"

    PORT_SERVICES = {
        "21": "FTP",
        "22": "SSH",
        "23": "Telnet",
        "53": "DNS",
        "68": "DHCP",
        "80": "HTTP",
        "443": "HTTPS",
        "445": "SMB",
        "323": "NTP",
        "3306": "MySQL",
        "3389": "RDP",
        "6379": "Redis",
        "27017": "MongoDB",
    }

    def _is_localhost_socket(self, socket_line: str) -> bool:
        local_markers = ("127.0.0.", "[::1]", "localhost")
        return any(marker in socket_line for marker in local_markers)

    def _simplify_socket(self, line: str) -> Optional[str]:
        parts = line.split()
        if len(parts) < 5:
            return None

        proto = parts[0].upper()
        local_addr = parts[4]

        # Extract port from end of local_addr (e.g. 0.0.0.0:22, [::]:22, 127.0.0.53%lo:53, *:80)
        match = re.search(r":(\d+|\*)$", local_addr)
        port = match.group(1) if match else local_addr

        # Clean bind/host display
        host_part = re.sub(r":(\d+|\*)$", "", local_addr)
        # remove %ens33 or %lo to keep it clean
        host_part = host_part.split("%", 1)[0]

        svc = self.PORT_SERVICES.get(port, "")
        label = f"{proto} :{port}" + (f" ({svc})" if svc else "")
        if host_part and host_part not in ("0.0.0.0", "[::]", "*"):
            label += f" @{host_part}"
        return label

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
                " ".join(line.split())
                for line in lines
                if not line.lower().startswith(("netid", "state"))
            ]
            localhost_raw = [
                e for e in entries if self._is_localhost_socket(e)]
            external_raw = [
                e for e in entries if not self._is_localhost_socket(e)]

            # Deduplicate clean labels while preserving order
            ext_clean = list(dict.fromkeys(
                filter(None, (self._simplify_socket(e) for e in external_raw))
            ))
            loc_clean = list(dict.fromkeys(
                filter(None, (self._simplify_socket(e) for e in localhost_raw))
            ))

            risky_ports = {"21", "23", "445", "3389", "6379", "27017"}
            exposed_risky = []
            for entry in entries:
                for rp in risky_ports:
                    if f":{rp} " in entry or entry.endswith(f":{rp}"):
                        exposed_risky.append(rp)

            ext_text = ", ".join(ext_clean) if ext_clean else "None"
            loc_text = ", ".join(loc_clean) if loc_clean else "None"

            summary_parts = [
                f"[{target}:{port}] Total: {len(entries)}",
                f"External ({len(external_raw)}): {ext_text}",
                f"Localhost ({len(localhost_raw)}): {loc_text}",
            ]

            if exposed_risky:
                ports_str = ", ".join(sorted(set(exposed_risky)))
                return [
                    {
                        "title": "Potentially Risky Listening Ports Detected",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Medium",
                        "evidence": f"Risky ports ({ports_str}) | " + " | ".join(summary_parts),
                        "remediation": "Close unnecessary listening services or restrict access using firewall rules and SSH/VPN tunneling.",
                    }
                ]

            return [
                {
                    "title": "Listening Ports & Services Snapshot",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": " | ".join(summary_parts),
                    "remediation": "Review external listening ports regularly and disable unused daemons to reduce attack surface.",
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
