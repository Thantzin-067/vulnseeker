from typing import Any, Dict, List
import paramiko
from plugins.base_plugin import BasePlugin


class AuthConfigPlugin(BasePlugin):
    key: str = "auth_config"
    name: str = "Password Policy & Account Audit"
    category: str = "host_hardening"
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
                    "title": "SSH Username Missing for Account Audit",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": "No SSH username was provided.",
                    "remediation": "Provide a valid SSH username to audit password policy and accounts.",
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
                "grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE)[[:space:]]+' /etc/login.defs 2>/dev/null; "
                "echo '---SHELLS---'; "
                "awk -F: '$7 ~ /(bash|sh|zsh|fish)$/ {print $1\":\"$3\":\"$7}' /etc/passwd 2>/dev/null"
            )
            _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="ignore").strip()
            err = stderr.read().decode("utf-8", errors="ignore").strip()

            if not out and err:
                return [
                    {
                        "title": "Account & Password Policy Audit Failed",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"[Auth SSH @ {target}:{port}] {err}",
                        "remediation": "Verify SSH access and read permissions on /etc/login.defs and /etc/passwd.",
                    }
                ]

            policy_part, _, shells_part = out.partition("---SHELLS---")
            policy_lines = [" ".join(line.split())
                            for line in policy_part.splitlines() if line.strip()]
            shell_users = [line.strip()
                           for line in shells_part.splitlines() if line.strip()]

            pass_max_days = None
            pass_min_len = None
            for p_line in policy_lines:
                parts = p_line.split()
                if len(parts) >= 2:
                    key_name, val_str = parts[0], parts[1]
                    if key_name == "PASS_MAX_DAYS" and val_str.isdigit():
                        pass_max_days = int(val_str)
                    elif key_name == "PASS_MIN_LEN" and val_str.isdigit():
                        pass_min_len = int(val_str)

            weak_reasons = []
            if pass_max_days is None or pass_max_days > 90 or pass_max_days == 99999:
                weak_reasons.append(
                    f"PASS_MAX_DAYS={pass_max_days if pass_max_days is not None else 'unset'}")
            if pass_min_len is None or pass_min_len < 8:
                weak_reasons.append(
                    f"PASS_MIN_LEN={pass_min_len if pass_min_len is not None else 'unset'}")

            policy_summary = " | ".join(
                policy_lines) if policy_lines else "No /etc/login.defs parameters found"
            users_summary = ", ".join(shell_users) if shell_users else "None"
            evidence_text = f"[Auth SSH @ {target}:{port}] Policy: {policy_summary} || Interactive shells: {users_summary}"
            if weak_reasons:
                return [
                    {
                        "title": "Weak Password Aging or Minimum Length Policy",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"{evidence_text} || Weaknesses: {', '.join(weak_reasons)}",
                        "remediation": "Configure reasonable password expiration (e.g., PASS_MAX_DAYS <= 90) and minimum length (e.g., PASS_MIN_LEN >= 8-12) in /etc/login.defs and PAM settings.",
                    }
                ]

            return [
                {
                    "title": "Password Policy & Interactive Accounts Snapshot",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": evidence_text,
                    "remediation": "Periodically review interactive shell accounts and remove unnecessary login access.",
                }
            ]

        except Exception as exc:
            return [
                {
                    "title": "Account Audit Connection Failed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"SSH account audit failed on {target}:{port}: {exc}",
                    "remediation": "Check SSH credentials, network reachability, and service availability.",
                }
            ]
        finally:
            client.close()
