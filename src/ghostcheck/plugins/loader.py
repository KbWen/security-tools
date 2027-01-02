import os
import re
import hashlib
import inspect
import logging
import importlib.util
import sys
from .base import BasePlugin

logger = logging.getLogger(__name__)


class PluginLoader:
    def __init__(self, load_local=False, plugin_dirs=None, project_root=None):
        if plugin_dirs is not None:
            self.plugin_dirs = plugin_dirs
        else:
            self.plugin_dirs = [os.path.expanduser("~/.ghostcheck/plugins")]
            if load_local and os.environ.get("GHOSTCHECK_TRUST_WORKSPACE") == "1":
                base_root = os.path.abspath(project_root) if project_root else os.getcwd()
                self.plugin_dirs.append(os.path.join(base_root, ".ghostcheck", "plugins"))
            elif load_local:
                print("WARNING: Local plugins are disabled by default to prevent RCE. Set GHOSTCHECK_TRUST_WORKSPACE=1 to enable.", file=sys.stderr)
        self.plugins = []

    def load_plugins(self):
        self.plugins = []
        for p_dir in self.plugin_dirs:
            if not os.path.exists(p_dir):
                continue

            for filename in sorted(os.listdir(p_dir)):
                if filename.endswith(".py") and filename != "__init__.py":
                    p_path = os.path.join(p_dir, filename)
                    loaded = self._load_all_from_file(p_path)
                    if loaded:
                        self.plugins.extend(loaded)
        return self.plugins

    def _load_all_from_file(self, file_path):
        module_name = None
        loaded = []
        try:
            safe_stem = re.sub(r'[^a-zA-Z0-9_]', '_', os.path.splitext(os.path.basename(file_path))[0])
            path_hash = hashlib.sha256(os.path.abspath(file_path).encode('utf-8')).hexdigest()[:8]
            module_name = f"ghostcheck_user_plugin_{safe_stem}_{path_hash}"
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if not spec or not spec.loader:
                return []

            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)

            # Find all concrete subclasses inheriting from BasePlugin defined in this module
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, BasePlugin)
                    and attr is not BasePlugin
                    and not inspect.isabstract(attr)
                    and getattr(attr, "__module__", None) == module_name
                ):
                    loaded.append(attr())
        except Exception as e:
            if module_name:
                sys.modules.pop(module_name, None)
            logger.debug("Failed to load plugin %s: %s", file_path, e)
            if os.environ.get("GHOSTCHECK_DEBUG") == "1":
                print(f"[DEBUG] Failed to load plugin {file_path}: {e}")
            return []
        return loaded

    def _load_from_file(self, file_path):
        loaded = self._load_all_from_file(file_path)
        return loaded[0] if loaded else None

    def run_all(self, file_path, content):
        all_findings = []
        for plugin in self.plugins:
            try:
                findings = plugin.scan(file_path, content)
                if findings:
                    for f in findings:
                        if 'rule_name' not in f and 'name' not in f:
                            f['name'] = plugin.name
                    all_findings.extend(findings)
            except Exception as e:
                logger.debug("Plugin execution failed (%s): %s", getattr(plugin, 'name', 'unknown'), e)
                if os.environ.get("GHOSTCHECK_DEBUG") == "1":
                    print(f"[DEBUG] Plugin execution failed ({getattr(plugin, 'name', 'unknown')}): {e}")
                continue
        return all_findings
