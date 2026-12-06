from typing import Any, Dict, List
from urllib.error import URLError
from urllib.request import Request, urlopen
from plugins.base_plugin import BasePlugin


class WebHeadersPlugin(BasePlugin):
    key = "web_headers"
    name = "HTTP Security Headers Check"
    category = "web"
    auth_required = False
    default_severity = "Medium"

    SECURITY_HEADERS = [
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Content-Security-Policy",
        "Strict-Transport-Security",
    ]

    def run(self, target: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        timeout = float(context.get("timeout", 2.0))
        findings: List[Dict[str, Any]] = []
        url = target if target.startswith("http") else f"http://{target}/"

        try:
            req = Request(url, headers={"User-Agent": "VulnSeeker/1.0"})
            with urlopen(req, timeout=timeout) as resp:
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                missing = [h for h in self.SECURITY_HEADERS if h.lower()
                           not in headers_lower]

                if missing:
                    findings.append({
                        "title": "Missing HTTP Security Headers",
                        "plugin": self.key,
                        "auth_mode": "Non-Auth",
                        "severity": "Medium",
                        "evidence": f"URL: {url} (HTTP {resp.status}) | Missing headers: {', '.join(missing)}",
                        "remediation": "Add missing security headers (such as X-Frame-Options, X-Content-Type-Options, and Content-Security-Policy) in web server config.",
                    })
                else:
                    findings.append({
                        "title": "Core HTTP Security Headers Present",
                        "plugin": self.key,
                        "auth_mode": "Non-Auth",
                        "severity": "Info",
                        "evidence": f"URL: {url} (HTTP {resp.status}) | All checked security headers found.",
                        "remediation": "Continue reviewing header policies periodically as application endpoints evolve.",
                    })
        except URLError:
            findings.append({
                "title": "HTTP Service Not Reachable",
                "plugin": self.key,
                "auth_mode": "Non-Auth",
                "severity": "Info",
                "evidence": f"Could not connect via HTTP to {url}.",
                "remediation": "If a web service is expected on this target, verify it is running and listening on port 80.",
            })

        return findings
