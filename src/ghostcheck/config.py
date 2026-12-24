import copy
import os
import sys
import logging

logger = logging.getLogger(__name__)

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        print("Error: Missing dependency 'tomli'. Please install it using 'pip install tomli'.")
        sys.exit(1)
from typing import Dict, Any, Optional


class GhostCheckConfig:
    DEFAULT_CONFIG = {
        "severity_threshold": "INFO",
        "exclude_patterns": [],
        "enabled_checks": ["hallucination", "secrets", "rules", "docker"],
        "disabled_rules": [],
        "offline": False,
        "custom_patterns": [],
        "load_local_plugins": False,
        "proxy": None,
        "ssl_verify": True,
        "custom_safe_keywords": [],
        "custom_example_keywords": [],
        "preset": None,
        "timeout": 10
    }

    def __init__(self, project_root: str = ".", disabled_rules: Optional[list] = None):
        self.project_root = os.path.abspath(project_root)
        self.config = copy.deepcopy(self.DEFAULT_CONFIG)
        self._explicit_enabled_checks = False
        if disabled_rules is not None:
            self.config["disabled_rules"] = list(disabled_rules)
        self._load_all_configs()

    @property
    def disabled_rules(self) -> list:
        return self.config.get("disabled_rules", [])

    @disabled_rules.setter
    def disabled_rules(self, val: list):
        self.config["disabled_rules"] = list(val)

    def _load_all_configs(self):
        # 1. Load Global Config (~/.ghostcheck/config.toml)
        global_config_path = os.path.expanduser("~/.ghostcheck/config.toml")
        if os.path.exists(global_config_path):
            self._merge_config(self._read_toml(global_config_path))

        # 2. Upward search for project config
        current = os.path.abspath(self.project_root)
        if os.path.isfile(current):
            current = os.path.dirname(current)
        search_paths = []

        while True:
            search_paths.append(current)
            # Stop at root or if we find .git (likely project root)
            if os.path.exists(os.path.join(current, ".git")):
                break
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent

        for path in reversed(search_paths):  # From top to bottom to allow overrides
            # Check for ghostcheck.toml
            project_config_path = os.path.join(path, "ghostcheck.toml")
            if os.path.exists(project_config_path):
                self._merge_config(self._read_toml(project_config_path))

            # Check pyproject.toml
            pyproject_path = os.path.join(path, "pyproject.toml")
            if os.path.exists(pyproject_path):
                pyproject_data = self._read_toml(pyproject_path)
                if "tool" in pyproject_data and isinstance(pyproject_data["tool"], dict) and "ghostcheck" in pyproject_data["tool"]:
                    self._merge_config(pyproject_data["tool"]["ghostcheck"])

    def _read_toml(self, path: str) -> Dict[str, Any]:
        try:
            with open(path, "rb") as f:
                return tomllib.load(f)
        except Exception as e:
            logger.debug(f"Failed to read TOML from {path}: {e}")
            return {}

    def _apply_kv(self, key: str, value: Any) -> None:
        if key == "timeout":
            if value is not None:
                if type(value) is not int or value <= 0:
                    raise ValueError("Timeout must be a positive integer.")

        if key == "enabled_checks" and isinstance(value, list):
            # Explicit enabled_checks in TOML OVERRIDES default checks instead of unioning
            self.config["enabled_checks"] = list(dict.fromkeys(value))
            self._explicit_enabled_checks = True
            return

        if key in self.config:
            if isinstance(self.config[key], list) and isinstance(value, list):
                seen = []
                combined = self.config[key] + value
                for item in combined:
                    if item not in seen:
                        seen.append(item)
                self.config[key] = seen
            else:
                self.config[key] = copy.deepcopy(value)
        else:
            self.config[key] = copy.deepcopy(value)

    def _merge_config(self, new_data: Dict[str, Any]):
        if not new_data or not isinstance(new_data, dict):
            return

        for key, value in new_data.items():
            if key == "tool" and isinstance(value, dict):
                gh_table = value.get("ghostcheck")
                if isinstance(gh_table, dict):
                    for sub_key, sub_val in gh_table.items():
                        if sub_key != "honeypot":
                            self._apply_kv(sub_key, sub_val)
                # Do not pollute top-level config with raw "tool" dict
                continue

            self._apply_kv(key, value)

    def get_canary_url(self) -> Optional[str]:
        # Search upward for ghostcheck.toml or pyproject.toml (nearest directory wins)
        current = os.path.abspath(self.project_root)
        if os.path.isfile(current):
            current = os.path.dirname(current)
        search_paths = []
        while True:
            search_paths.append(current)
            if os.path.exists(os.path.join(current, ".git")):
                break
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent

        for path in search_paths:
            # Check ghostcheck.toml
            toml_path = os.path.join(path, "ghostcheck.toml")
            if os.path.exists(toml_path):
                data = self._read_toml(toml_path)
                url = data.get("tool", {}).get("ghostcheck", {}).get("honeypot", {}).get("canary_url")
                if url:
                    return url
                url = data.get("honeypot", {}).get("canary_url")
                if url:
                    return url

            # Check pyproject.toml
            pyproject_path = os.path.join(path, "pyproject.toml")
            if os.path.exists(pyproject_path):
                data = self._read_toml(pyproject_path)
                if "tool" in data and isinstance(data["tool"], dict) and "ghostcheck" in data["tool"]:
                    url = data["tool"]["ghostcheck"].get("honeypot", {}).get("canary_url")
                    if url:
                        return url
        return None

    def get(self, key: str, default: Any = None) -> Any:
        return self.config.get(key, default)

    def update_from_args(self, args: Any):
        """Overrides config with CLI arguments."""
        if hasattr(args, 'severity') and args.severity:
            self.config['severity_threshold'] = str(args.severity).upper()
        if hasattr(args, 'offline') and args.offline:
            self.config['offline'] = True
        if hasattr(args, 'load_local_plugins') and args.load_local_plugins:
            self.config['load_local_plugins'] = True
        if hasattr(args, 'insecure') and args.insecure:
            self.config['ssl_verify'] = False
        if hasattr(args, 'preset') and args.preset:
            self.config['preset'] = args.preset
        if hasattr(args, 'timeout') and args.timeout is not None:
            if type(args.timeout) is not int or args.timeout <= 0:
                raise ValueError("Timeout must be a positive integer.")
            self.config['timeout'] = args.timeout
