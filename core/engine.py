import importlib
import inspect
import pkgutil
import plugins
from plugins.base_plugin import BasePlugin


class ScannerEngine:
    def __init__(self):
        self.plugins = []
        for _, module_name, _ in pkgutil.iter_modules(plugins.__path__):
            if module_name == "base_plugin":
                continue
            mod = importlib.import_module(f"plugins.{module_name}")
            for _, obj in inspect.getmembers(mod, inspect.isclass):
                if issubclass(obj, BasePlugin) and obj is not BasePlugin:
                    self.plugins.append(obj())

    def execute(self, target, scan_mode="non-auth", selected_keys=None, context=None):
        ctx = context or {}
        findings = []

        for plugin in self.plugins:
            if scan_mode == "non-auth" and plugin.auth_required:
                continue
            if scan_mode == "auth" and not plugin.auth_required:
                continue
            if selected_keys is not None and plugin.key not in selected_keys:
                continue

            results = plugin.run(target, ctx)
            if results:
                findings.extend(results)

        return findings
