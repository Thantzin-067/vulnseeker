import re

import paramiko

from plugins.base_plugin import BasePlugin


class AuthLogAuditPlugin(BasePlugin):
    key = "auth_log_audit"
    name = "SSH Authentication & Auth Log Audit"
    description = "Checks recent failed SSH logins, invalid users, and source IPs over authenticated SSH."
    auth_required = True

    def run(self, target, context):
        auth = context.get("auth", {})
        username = (auth.get("username") or "").strip()
        password = auth.get("password") or ""
        port = int(auth.get("port") or 22)
        timeout = float(context.get("timeout") or 3.0)

        if not username:
            return [
                {
                    "title": "SSH Username Missing for Auth Log Audit",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": "No SSH username was provided.",
                    "remediation": "Provide a valid SSH username to audit authentication logs.",
                }
            ]

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        cmd = (
            "if [ -r /var/log/auth.log ]; then "
            "grep -iE 'failed password|invalid user|authentication failure' /var/log/auth.log | tail -n 100; "
            "elif command -v journalctl >/dev/null 2>&1; then "
            "journalctl -u ssh -u sshd -n 100 --no-pager 2>/dev/null | grep -iE 'failed|invalid|authentication failure'; "
            "fi"
        )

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
                cmd, timeout=max(timeout, 5.0))
            output = stdout.read().decode("utf-8", errors="ignore").strip()
            err_out = stderr.read().decode("utf-8", errors="ignore").strip()
            raw_output = output or err_out

            lines = [line.strip()
                     for line in raw_output.splitlines() if line.strip()]
            failed_count = len(lines)

            invalid_users = set()
            source_ips = set()
            for line in lines:
                user_match = re.search(
                    r"invalid user\s+([^\s]+)", line, re.IGNORECASE)
                if user_match:
                    invalid_users.add(user_match.group(1))
                ip_match = re.search(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})", line)
                if ip_match:
                    source_ips.add(ip_match.group(1))

            if failed_count >= 10:
                severity = "Medium"
                title = "Elevated Failed SSH Authentication Attempts Detected"
                status_text = "ELEVATED FAILED LOGINS"
            elif failed_count > 0:
                severity = "Low"
                title = "Failed SSH Authentication Attempts Observed"
                status_text = "SOME FAILED LOGINS"
            else:
                severity = "Info"
                title = "No Recent Failed SSH Authentication Attempts"
                status_text = "CLEAN / NO FAILED LOGINS"

            users_str = ", ".join(sorted(invalid_users)
                                  ) if invalid_users else "None"
            ips_str = ", ".join(sorted(source_ips)) if source_ips else "None"

            evidence = (
                f"[Auth SSH @ {target}:{port}] Status: {status_text} | "
                f"Failed/Invalid Events: {failed_count} | "
                f"Source IPs: {ips_str} | "
                f"Invalid Users: {users_str}"
            )

            remediation = (
                "Review failed SSH attempts, enforce SSH key-based authentication, "
                "disable password/root login where appropriate, and consider fail2ban or firewall rate-limiting."
            )
            return [
                {
                    "title": title,
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": severity,
                    "evidence": evidence,
                    "remediation": remediation,
                }
            ]

        except Exception as exc:
            return [
                {
                    "title": "SSH Auth Log Audit Connection Failed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"SSH auth log check failed on {target}:{port}: {exc}",
                    "remediation": "Check SSH credentials, network reachability, and service availability.",
                }
            ]
        finally:
            client.close()
