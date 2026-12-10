import re
from typing import Any, Dict, List, Tuple

import paramiko

from plugins.base_plugin import BasePlugin


# Product rules with minimum safe version baseline, past CVE references, and update command
PRODUCT_RULES: List[Dict[str, Any]] = [
    {
        "package": "openssh-server",
        "label": "OpenSSH Server",
        "min_safe": "10.0",
        "past_cves": ["CVE-2024-6387", "CVE-2025-26465", "CVE-2025-26466"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade openssh-server openssh-client",
    },
    {
        "package": "sudo",
        "label": "Sudo",
        "min_safe": "1.9.17p2",
        "past_cves": ["CVE-2025-32463", "CVE-2021-3156"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade sudo",
    },
    {
        "package": "curl",
        "label": "cURL",
        "min_safe": "8.12.1",
        "past_cves": ["CVE-2025-0167", "CVE-2023-38545"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade curl libcurl4",
    },
    {
        "package": "nginx",
        "label": "NGINX Web Server",
        "min_safe": "1.26.0",
        "past_cves": ["CVE-2024-7347", "CVE-2023-44487"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade nginx",
    },
    {
        "package": "apache2",
        "label": "Apache HTTP Server",
        "min_safe": "2.4.62",
        "past_cves": ["CVE-2024-38476", "CVE-2024-39884"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade apache2",
    },
    {
        "package": "openssl",
        "label": "OpenSSL",
        "min_safe": "3.0.15",
        "past_cves": ["CVE-2024-5535", "CVE-2024-2511"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade openssl libssl3t64",
    },
    {
        "package": "mysql-server",
        "label": "MySQL Server",
        "min_safe": "8.0.39",
        "past_cves": ["CVE-2024-21096", "CVE-2023-22084"],
        "update_cmd": "sudo apt update && sudo apt install --only-upgrade mysql-server",
    },
]


def _parse_version_tuple(ver: str) -> Tuple[int, ...]:
    # Strip epoch prefix like "1:" if present, then extract numeric segments
    no_epoch = re.sub(r"^\d+:", "", ver.strip())
    cleaned = re.split(r"[~+-]", no_epoch)[0]
    nums = [int(x) for x in re.findall(r"\d+", cleaned)]
    return tuple(nums) if nums else (0,)


class PkgAdvisoryPlugin(BasePlugin):
    key: str = "pkg_advisory"
    name: str = "Product Version & Update Status"
    category: str = "vulnerability_compliance"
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
                    "title": "SSH Username Missing for Version Check",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": "No SSH username was provided.",
                    "remediation": "Provide a valid SSH username to check installed product versions.",
                }
            ]

        pkg_names = [r["package"] for r in PRODUCT_RULES]
        pkg_list_str = " ".join(pkg_names)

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
                f"for p in {pkg_list_str}; do "
                f"cur=$(dpkg-query -W -f='${{Version}}' \"$p\" 2>/dev/null); "
                f"[ -n \"$cur\" ] || continue; "
                f"cand=$(apt-cache policy \"$p\" 2>/dev/null | awk '/Candidate:/ {{print $2}}'); "
                f"echo \"$p|$cur|${{cand:-unknown}}\"; "
                f"done"
            )
            _, stdout, stderr = client.exec_command(
                cmd, timeout=max(timeout, 5.0))
            out = stdout.read().decode("utf-8", errors="ignore").strip()
            err = stderr.read().decode("utf-8", errors="ignore").strip()

            pkg_info_map: Dict[str, Tuple[str, str]] = {}
            for line in out.splitlines():
                parts = line.split("|")
                if len(parts) == 3:
                    pkg_info_map[parts[0].strip()] = (
                        parts[1].strip(),
                        parts[2].strip(),
                    )

            if not pkg_info_map and err:
                return [
                    {
                        "title": "Product Version Check Failed",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": "Low",
                        "evidence": f"[Auth SSH @ {target}:{port}] {err}",
                        "remediation": "Verify SSH access and dpkg-query / apt-cache availability.",
                    }
                ]

            findings: List[Dict[str, Any]] = []
            for rule in PRODUCT_RULES:
                pkg = rule["package"]
                if pkg not in pkg_info_map:
                    continue

                current_ver, repo_cand = pkg_info_map[pkg]
                cves_text = ", ".join(
                    rule["past_cves"]) if rule["past_cves"] else "None"

                below_baseline = _parse_version_tuple(current_ver) < _parse_version_tuple(
                    rule["min_safe"]
                )
                has_repo_upgrade = (
                    repo_cand not in ("", "(none)", "unknown")
                    and repo_cand != current_ver
                    and _parse_version_tuple(repo_cand)
                    > _parse_version_tuple(current_ver)
                )

                is_outdated = below_baseline or has_repo_upgrade
                status_label = "OUTDATED (UPDATE NEEDED)" if is_outdated else "UP-TO-DATE (NO UPDATE NEEDED)"
                severity_val = (
                    "Medium"
                    if below_baseline
                    else ("Low" if has_repo_upgrade else "Info")
                )

                action_text = (
                    f"Outdated -> Run: {rule['update_cmd']}"
                    if is_outdated
                    else "Up-to-date -> No update needed right now."
                )

                findings.append(
                    {
                        "title": f"{rule['label']} ({pkg}) | {status_label}",
                        "plugin": self.key,
                        "auth_mode": "Auth",
                        "severity": severity_val,
                        "evidence": (
                            f"[Auth SSH @ {target}:{port}] "
                            f"Status: {status_label} | "
                            f"Current: {current_ver} | "
                            f"Candidate: {repo_cand} | "
                            f"CVEs: {cves_text}"
                        ),
                        "remediation": action_text,
                    }
                )

            if findings:
                return findings

            return [
                {
                    "title": "No Monitored Products Found",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"[Auth SSH @ {target}:{port}] None of the configured packages were found.",
                    "remediation": "Add target packages to PRODUCT_RULES as needed.",
                }
            ]

        except Exception as exc:
            return [
                {
                    "title": "Product Version Check Connection Failed",
                    "plugin": self.key,
                    "auth_mode": "Auth",
                    "severity": "Info",
                    "evidence": f"Version check failed on {target}:{port}: {exc}",
                    "remediation": "Check SSH credentials, port reachability, and target status.",
                }
            ]
        finally:
            client.close()
