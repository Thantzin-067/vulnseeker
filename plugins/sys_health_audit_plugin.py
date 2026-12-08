import re
from typing import Any, Dict, List

import paramiko

from plugins.base_plugin import BasePlugin


class SysHealthAuditPlugin(BasePlugin):
    key: str = "sys_health_audit"
    name: str = "Disk Usage & System Health Audit"
    category: str = "system_health"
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
                    "title": "SSH Username Missing for System Health Audit",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": "No SSH username was provided.",
                    "remediation": "Provide a valid SSH username to inspect disk usage and service health.",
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

            cmd = (
                "echo '---DISK---'; "
                "df -hP / 2>/dev/null | awk 'NR==2 {print $2\"|\"$3\"|\"$4\"|\"$5\"|\"$6}'; "
                "echo '---SVC---'; "
                "for s in ssh ufw; do "
                "st=$(systemctl is-active \"$s\" 2>/dev/null || true); "
                "[ -n \"$st\" ] || st='unknown'; "
                "echo \"$s=$st\"; "
                "done; "
                "echo '---UPTIME---'; "
                "uptime -p 2>/dev/null || uptime"
            )
            _, stdout, stderr = client.exec_command(
                cmd, timeout=max(timeout, 5.0))
            out = stdout.read().decode("utf-8", errors="ignore").strip()
            err = stderr.read().decode("utf-8", errors="ignore").strip()

            section = ""
            disk_info = "unknown"
            disk_pct = 0
            services: List[str] = []
            inactive_svcs: List[str] = []
            uptime_info = "unknown"

            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                if line in ("---DISK---", "---SVC---", "---UPTIME---"):
                    section = line
                    continue

                if section == "---DISK---":
                    parts = line.split("|")
                    if len(parts) == 5:
                        size_h, used_h, avail_h, use_pct_str, mount_pt = parts
                        m = re.search(r"(\d+)", use_pct_str)
                        disk_pct = int(m.group(1)) if m else 0
                        disk_info = (
                            f"{mount_pt} ({used_h}/{size_h} used, {avail_h} free, {disk_pct}%)"
                        )
                elif section == "---SVC---":
                    services.append(line)
                    if "=" in line:
                        svc_name, svc_state = line.split("=", 1)
                        if svc_state.strip() not in ("active",):
                            inactive_svcs.append(
                                f"{svc_name.strip()} ({svc_state.strip()})")
                elif section == "---UPTIME---":
                    uptime_info = line

            if not out and err:
                return [{
                        "title": "System Health Check Failed",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"[Auth SSH @ {target}:{port}] {err}",
                        "remediation": "Verify SSH command execution permissions on the target host.",
                        }
                        ]

            if disk_pct >= 90:
                disk_sev = "High"
                disk_status = "CRITICAL DISK USAGE"
            elif disk_pct >= 80:
                disk_sev = "Medium"
                disk_status = "ELEVATED DISK USAGE"
            else:
                disk_sev = "Info"
                disk_status = "HEALTHY"

            if inactive_svcs:
                overall_sev = "Medium" if disk_sev == "Info" else disk_sev
                overall_status = f"{disk_status} | INACTIVE: {', '.join(inactive_svcs)}"
                remediation_msg = (
                    f"Check disk space if above 80% and inspect inactive services: {', '.join(inactive_svcs)}."
                )
            else:
                overall_sev = disk_sev
                overall_status = disk_status
                remediation_msg = (
                    "Disk usage and monitored core services are within normal bounds."
                    if disk_pct < 80
                    else "Free up disk space or expand root volume before usage reaches 90%+."
                )

            svc_text = ", ".join(services) if services else "none"

            return [
                {
                    "title": f"System Health & Disk Status | {overall_status}",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": overall_sev,
                    "evidence": (
                        f"[Auth SSH @ {target}:{port}] "
                        f"Status: {overall_status} | "
                        f"Root Disk: {disk_info} | "
                        f"Services: {svc_text} | "
                        f"Uptime: {uptime_info}"
                    ),
                    "remediation": remediation_msg,
                }
            ]

        except Exception as exc:
            return [
                {
                    "title": "System Health Check Connection Failed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"System health check failed on {target}:{port}: {exc}",
                    "remediation": "Check SSH credentials, port reachability, and target status.",
                }
            ]
        finally:
            client.close()
