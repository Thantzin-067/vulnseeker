from abc import ABC, abstractmethod
from typing import Any, Dict, List


class BasePlugin(ABC):
    key: str = "base"
    name: str = "Base Plugin"
    category: str = "general"
    auth_required: bool = False
    default_severity: str = "Info"

    @abstractmethod
    def run(self, target: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Run the vulnerability/configuration check against target.
        Return a list of standardized finding dicts:
        {
            "title": str,
            "plugin": str,
            "auth_mode": "Auth" | "Non-Auth",
            "severity": "High" | "Medium" | "Low" | "Info",
            "evidence": str,
            "remediation": str,
        }
        """
        pass
