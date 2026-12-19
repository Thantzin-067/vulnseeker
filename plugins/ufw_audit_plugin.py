import paramiko
from plugins.base_plugin import BasePlugin


class UfwAuditPlugin(BasePlugin):
    key = "ufw_audit"
    name = "Ubuntu UFW Firewall Audit"
    description = "Checks UFW firewall status and rules over authenticated SSH, with iptables fallback."
    auth_required = True

    def _exec(self, client: paramiko.SSHClient, cmd: str, timeout: float) -> str:
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="ignore").strip()
        err = stderr.read().decode("utf-8", errors="ignore").strip()
        return out or err

    def _check_iptables_fallback(self, client: paramiko.SSHClient, timeout: float) -> str:
        cmd = (
            "(command -v iptables >/dev/null 2>&1 && "
            "(iptables -S 2>&1 || sudo -n iptables -S 2>&1)) || "
            "echo 'iptables_unavailable'"
        )
        res = self._exec(client, cmd, timeout=timeout)
        if (
            not res
            or "iptables_unavailable" in res
            or "permission denied" in res.lower()
            or "not permitted" in res.lower()
        ):
            return "iptables check unavailable without privileges"

        lines = [ln.strip() for ln in res.splitlines() if ln.strip()]
        policies = [ln for ln in lines if ln.startswith("-P ")]
        rules = [ln for ln in lines if ln.startswith("-A ")]
        policy_summary = ", ".join(policies[:3]) if policies else "default"
        return f"iptables policies: {policy_summary} | active rules: {len(rules)}"

    def _read_ufw_status(
        self, client: paramiko.SSHClient, password: str, timeout: float
    ) -> str:
        # 1. Try passwordless sudo (matches /etc/sudoers.d/vulnseeker-ufw)
        res = self._exec(client, "sudo -n ufw status 2>&1", timeout=timeout)
        lowered = res.lower()
        if "status: active" in lowered or "status: inactive" in lowered:
            return res

        # 2. Try sudo -S with SSH password if provided
        if password:
            quoted_cmd = "printf '%s\\n' " + \
                self._sh_quote(password) + " | sudo -S -p '' ufw status 2>&1"
            res_sudo = self._exec(client, quoted_cmd, timeout=timeout)
            low_sudo = res_sudo.lower()
            if "status: active" in low_sudo or "status: inactive" in low_sudo:
                return res_sudo

        # 3. Direct non-sudo check (for not-found / permission error reporting)
        direct = self._exec(client, "ufw status 2>&1", timeout=timeout)
        return direct or res

    @staticmethod
    def _sh_quote(value: str) -> str:
        return "'" + value.replace("'", "'\"'\"'") + "'"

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

            combined = self._read_ufw_status(
                client, password=password, timeout=timeout)
            lowered = combined.lower()

            if "status: active" in lowered:
                rules = []
                for line in combined.splitlines():
                    s = line.strip()
                    if not s or s.lower().startswith(("status:", "to", "--")):
                        continue
                    compact = " ".join(s.split())
                    if compact not in rules:
                        rules.append(compact)
                rules_summary = "; ".join(
                    rules[:6]) if rules else "no rules listed"
                return [
                    {
                        "title": "UFW Firewall Active",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Info",
                        "evidence": f"[{target}:{port}] UFW is active | Rules: {rules_summary}",
                        "remediation": "Review active UFW rules periodically to ensure only required ports are allowed.",
                    }
                ]

            if "status: inactive" in lowered:
                return [
                    {
                        "title": "UFW Firewall Inactive",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Medium",
                        "evidence": f"[{target}:{port}] UFW is installed but inactive.",
                        "remediation": "Enable and configure UFW (allow required SSH/service ports, then run 'sudo ufw enable') to reduce network exposure.",
                    }
                ]

            if "not found" in lowered or "no such file" in lowered:
                fallback_info = self._check_iptables_fallback(
                    client, timeout=timeout)
                return [
                    {
                        "title": "UFW Not Installed on Target",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"[{target}:{port}] UFW utility is not installed | Fallback ({fallback_info})",
                        "remediation": "Install/enable UFW or verify host firewall rules (iptables/nftables) to restrict unnecessary ports.",
                    }
                ]

            clean_err = " | ".join(
                line.strip() for line in combined.splitlines() if line.strip()
            )
            return [
                {
                    "title": "UFW Status Check Indeterminate",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Low",
                    "evidence": f"[{target}:{port}] {clean_err or 'No output returned'}",
                    "remediation": "Verify whether UFW is installed and accessible for the target user.",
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
