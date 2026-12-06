import paramiko
from plugins.base_plugin import BasePlugin


class UfwAuditPlugin(BasePlugin):
    key = "ufw_audit"
    name = "Ubuntu UFW Firewall Audit"
    description = "Checks UFW firewall status and rules over authenticated SSH."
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
                    "title": "SSH Username Missing for UFW Audit",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": "No SSH username was provided.",
                    "remediation": "Provide a valid SSH username to audit UFW status.",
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
                "ufw status 2>&1", timeout=timeout)
            output = stdout.read().decode("utf-8", errors="ignore").strip()
            err_out = stderr.read().decode("utf-8", errors="ignore").strip()
            combined = output or err_out

            lowered = combined.lower()
            if "status: active" in lowered:
                return [
                    {
                        "title": "UFW Firewall Active",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Info",
                        "evidence": f"[Auth SSH @ {target}:{port}] {combined.replace(chr(10), ' | ')}",
                        "remediation": "Review active UFW rules periodically to ensure only required ports are allowed.",
                    }
                ]
            elif "status: inactive" in lowered:
                return [
                    {
                        "title": "UFW Firewall Inactive",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Medium",
                        "evidence": f"[Auth SSH @ {target}:{port}] UFW status is inactive.",
                        "remediation": "Enable and configure UFW (e.g., allow required SSH/service ports, then run 'sudo ufw enable') to reduce network exposure.",
                    }
                ]
            else:
                return [
                    {
                        "title": "UFW Audit Output",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"[Auth SSH @ {target}:{port}] {combined or 'No output returned'}",
                        "remediation": "Verify whether ufw is installed and accessible for the target user.",
                    }
                ]

        except Exception as exc:
            return [
                {
                    "title": "UFW Audit Connection Failed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"SSH UFW check failed on {target}:{port}: {exc}",
                    "remediation": "Check SSH credentials, network reachability, and service availability.",
                }
            ]
        finally:
            client.close()
