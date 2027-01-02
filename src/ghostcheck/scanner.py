import os
import json
import hashlib
import threading
import time
import logging

logger = logging.getLogger(__name__)
from .plugin_manager import PluginManager
from .checks.severity_engine import SeverityEngine
from .checks.secret_validator import SecretValidator
from .checks.context_auditor import ContextAuditor
from .scoring import ScoringEngine
from .plugins.loader import PluginLoader
from .ignorefile import IgnoreMatcher
from .presets.manager import PresetManager
from .utils import file_content_context
from . import __version__

class Scanner:
    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
    MAX_CACHE_ENTRIES = 2000

    def __init__(self, root_path, ignore_enabled=True, offline=False, config=None, baseline_path=None, version=None, enabled_checks=None, load_baseline=True, use_cache=True, plugin_manager=None):
        self.version = version or __version__
        self.use_cache = bool(use_cache)
        self.files_scanned = 0
        self.files_ignored = 0
        self.scan_duration_s = 0.0
        # Normalize and store absolute path for boundary checks
        # AC-H3: 使用 realpath 以確保符號連結下的一致性
        self.root_path = os.path.realpath(root_path)
        
        # Determine the project root directory by traversing upwards for project files
        start_dir = self.root_path if os.path.isdir(self.root_path) else os.path.dirname(self.root_path)
        self.project_root = start_dir
        curr = start_dir
        while True:
            if any(os.path.exists(os.path.join(curr, marker)) for marker in ['.git', 'pyproject.toml', 'ghostcheck.toml', '.ghostcheckignore']):
                self.project_root = curr
                break
            parent = os.path.dirname(curr)
            if parent == curr:
                break
            curr = parent
        self.ignore_enabled = ignore_enabled
        self.offline = offline
        self.enabled_checks = list(enabled_checks) if enabled_checks is not None else None
        if enabled_checks is not None:
            if config is None:
                config = {"enabled_checks": list(enabled_checks)}
            elif isinstance(config, dict):
                config = dict(config)
                config["enabled_checks"] = list(enabled_checks)
        self.config = config
        # Load baseline: prefer explicit path, fallback to .ghostcheckbaseline or .ghostcheck-baseline.json in root
        if load_baseline and not baseline_path:
            for candidate in ('.ghostcheckbaseline', '.ghostcheck-baseline.json'):
                auto_baseline = os.path.join(self.project_root, candidate)
                if os.path.exists(auto_baseline):
                    baseline_path = auto_baseline
                    break
                
        self.baseline_path = baseline_path if load_baseline else None
        self.baseline_findings = set()
        
        if load_baseline and baseline_path and os.path.exists(baseline_path):
            try:
                with open(baseline_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for fnd in data.get('findings', []):
                        # Create fingerprints: legacy (file:line:rule) and robust (file:rule:hash)
                        rule_name = fnd.get('name') or fnd.get('pattern_name') or fnd.get('rule_name') or fnd.get('package') or "generic_issue"
                        fp = f"{fnd.get('file')}:{fnd.get('line')}:{rule_name}"
                        self.baseline_findings.add(fp)
                        
                        rfp = fnd.get('robust_fingerprint')
                        if rfp:
                            self.baseline_findings.add(rfp)
            except (IOError, json.JSONDecodeError, KeyError) as e:
                logger.debug(f"Failed to load baseline from {baseline_path}: {e}")

        self.preset_manager = PresetManager()
        self.active_preset = None
        preset_name = config.get('preset') if config else None
        if preset_name:
            self.active_preset = self.preset_manager.get_preset(preset_name)
        else:
            # Auto-detect from project_root (works even when root_path is a single file)
            detected = self.preset_manager.detect_preset(self.project_root)
            if detected != "generic":
                self.active_preset = self.preset_manager.get_preset(detected)

        # Load data files
        base_dir = os.path.dirname(__file__)
        self.cache_dir = os.path.expanduser("~/.ghostcheck/cache")
        proj_key = hashlib.sha256(
            os.path.normcase(os.path.realpath(self.project_root)).encode("utf-8")
        ).hexdigest()[:16]
        self.results_cache_file = os.path.join(self.cache_dir, "projects", f"{proj_key}.json")
        self.results_cache = self._load_results_cache() if self.use_cache else {}
        self._cache_lock = threading.Lock()
        self.cache_hits = 0
        self.secret_patterns_path = os.path.join(base_dir, 'data', 'secret_patterns.json')
        self.risky_rules_path = os.path.join(base_dir, 'data', 'risky_rules.json')
        self.owasp_mapping_path = os.path.join(base_dir, 'data', 'owasp_mapping.json')
        
        try:
            with open(self.owasp_mapping_path, 'r', encoding='utf-8') as f:
                self.owasp_mapping = json.load(f)
        except (IOError, json.JSONDecodeError):
            self.owasp_mapping = {}

        try:
            with open(self.secret_patterns_path, 'r', encoding='utf-8') as f:
                self.raw_secret_patterns = json.load(f)
        except (IOError, json.JSONDecodeError):
            self.raw_secret_patterns = []
            
        self.scoring_engine = ScoringEngine()

        proxy = self.config.get('proxy') if self.config else None
        ssl_verify = self.config.get('ssl_verify', True) if self.config else True
        timeout = self.config.get('timeout', 10) if self.config else 10

        # AC-14: Ignore Handling
        ignore_file = os.path.join(self.project_root, '.ghostcheckignore')
        cfg_excludes = []
        if self.config and ignore_enabled and hasattr(self.config, 'get'):
            raw_excludes = self.config.get('exclude_patterns', [])
            if isinstance(raw_excludes, list):
                cfg_excludes = [str(p) for p in raw_excludes if p]
        self.ignore_matcher = IgnoreMatcher(
            ignore_file if ignore_enabled else None,
            base_path=self.project_root,
            patterns=cfg_excludes
        )

        if plugin_manager is not None:
            self.plugin_manager = plugin_manager
            if not self.plugin_manager.get_all_scanners():
                self.plugin_manager.load_scanners()
        else:
            self.plugin_manager = PluginManager()
            self.plugin_manager.load_scanners()

        self.scanners = []
        import inspect
        for name, cls in self.plugin_manager.get_all_scanners().items():
            try:
                sig = inspect.signature(cls.__init__)
                kwargs = {}
                if 'offline' in sig.parameters: kwargs['offline'] = offline
                if 'proxy' in sig.parameters: kwargs['proxy'] = proxy
                if 'ssl_verify' in sig.parameters: kwargs['ssl_verify'] = ssl_verify
                if 'timeout' in sig.parameters: kwargs['timeout'] = timeout
                if 'secret_patterns_path' in sig.parameters: kwargs['secret_patterns_path'] = self.secret_patterns_path
                if 'raw_secret_patterns' in sig.parameters: kwargs['raw_secret_patterns'] = self.raw_secret_patterns
                if 'risky_rules_path' in sig.parameters: kwargs['risky_rules_path'] = self.risky_rules_path
                if 'enabled' in sig.parameters: kwargs['enabled'] = not offline
                if 'secret_patterns' in sig.parameters: kwargs['secret_patterns'] = self.raw_secret_patterns
                if 'patterns' in sig.parameters: kwargs['patterns'] = self.raw_secret_patterns
                if 'root_path' in sig.parameters: kwargs['root_path'] = self.root_path
                if 'ignore_matcher' in sig.parameters: kwargs['ignore_matcher'] = self.ignore_matcher
                if 'config' in sig.parameters: kwargs['config'] = self.config
                
                plugin_instance = cls(**kwargs)
                if hasattr(plugin_instance, 'skip_git_in_file_scan'):
                    plugin_instance.skip_git_in_file_scan = True
                self.scanners.append(plugin_instance)
            except Exception as e:
                if os.getenv("GHOSTCHECK_DEBUG") == "1":
                    print(f"[DEBUG] Error instantiating plugin {name}: {e}")
        
        load_local = self.config.get('load_local_plugins', False) if self.config else False
        self.plugin_loader = PluginLoader(load_local=load_local, project_root=self.project_root)
        self.plugin_loader.load_plugins()
        
        self.context_auditor = ContextAuditor(config=self.config)
        validate_secrets = bool(self.config.get('validate_secrets', False)) if self.config and hasattr(self.config, 'get') else False
        self.secret_validator = SecretValidator(
            enabled=(not offline and validate_secrets),
            proxy=proxy,
            ssl_verify=ssl_verify,
            timeout=timeout
        )

        # v0.5.0 features
        self.severity_engine = SeverityEngine(self.root_path)


    def _is_safe_path(self, file_path):
        """Ensures the path is within project root and handles potential directory traversal."""
        if not file_path or not isinstance(file_path, str):
            return False
        try:
            abs_path = os.path.normcase(os.path.normpath(os.path.realpath(file_path)))
            root_abs = os.path.normcase(os.path.normpath(os.path.realpath(self.root_path)))
            
            # If root_abs points to a file, use its directory for verification
            if not os.path.isdir(os.path.realpath(self.root_path)):
                root_abs = os.path.dirname(root_abs)
                
            return os.path.commonpath([root_abs, abs_path]) == root_abs
        except (ValueError, OSError, TypeError):
            return False

    def _read_file_safe(self, file_path):
        """Reads file with size limits and path safety. Skips binary files."""
        if not self._is_safe_path(file_path):
            return None
        
        try:
            # AC-S9: Quick binary check
            with open(file_path, 'rb') as f:
                chunk = f.read(1024)
                if len(chunk) > 0 and b'\x00' in chunk:
                    # Likely binary (unless UTF-16, but we primarily target UTF-8 codebases)
                    if not chunk.startswith(b'\xff\xfe') and not chunk.startswith(b'\xfe\xff'):
                        # Check control character density ratio (excludes tabs, newlines, CR)
                        control_chars = sum(1 for b in chunk if b < 32 and b not in (9, 10, 13))
                        if control_chars > 0.02 * len(chunk):
                            if os.getenv("GHOSTCHECK_DEBUG") == "1":
                                print(f"[DEBUG] Skipping {file_path} as it appears to be binary (control character density: {control_chars/len(chunk):.2%}).")
                            return None
            
            # If the file is extremely large, read only the first MAX_FILE_SIZE bytes to prevent OOM
            # while still scanning it (closes the >10MB file bypass vector)
            if os.path.getsize(file_path) > self.MAX_FILE_SIZE:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read(self.MAX_FILE_SIZE)
                        
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except (IOError, OSError):
            return None

    def _iter_files(self, limit_files=None):
        if limit_files:
            # Yield specific files for Git Diff Scan
            for f in limit_files:
                if f and isinstance(f, str) and os.path.exists(f) and os.path.isfile(f):
                    yield os.path.dirname(f), [os.path.basename(f)]
            return

        if os.path.isfile(self.root_path):
            yield os.path.dirname(self.root_path), [os.path.basename(self.root_path)]
        else:
            for root, dirs, files in os.walk(self.root_path):
                if self.ignore_enabled:
                    kept = []
                    for d in dirs:
                        if self.ignore_matcher.is_ignored(os.path.join(root, d)):
                            self.files_ignored += 1
                        else:
                            kept.append(d)
                    dirs[:] = kept
                yield root, files

    def _run_plugins_safely(self, plugins, file_path):
        """Runs matching plugins on a validated non-binary file with size and exception isolation."""
        if not self._is_safe_path(file_path):
            return []
        if self.ignore_enabled and self.ignore_matcher.is_ignored(file_path):
            return []
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            file_size = 0
        oversized_hard_cap = self.MAX_FILE_SIZE * 5  # 50 MB hard OOM guard for raw-disk plugins
        # Skip binary files for text-only plugins while preserving large-file truncation scanning
        content = self._read_file_safe(file_path)
        is_readable_text = content is not None
        if is_readable_text:
            lines = content.split('\n')
            truncated = False
            for i in range(len(lines)):
                if len(lines[i]) > 10000:
                    lines[i] = lines[i][:10000]
                    truncated = True
            if truncated:
                content = '\n'.join(lines)
        out = []
        ctx_mgr = file_content_context(file_path, content) if is_readable_text else None
        if ctx_mgr is not None:
            ctx_mgr.__enter__()
        try:
            for plugin in plugins:
                if not is_readable_text and not getattr(plugin, 'supports_binary', False):
                    continue
                if file_size > oversized_hard_cap and not getattr(plugin, 'supports_binary', False):
                    logger.debug("Skipping plugin %s on oversized file %s (%d bytes)", getattr(plugin, 'name', 'unknown'), file_path, file_size)
                    continue
                try:
                    res = plugin.scan([file_path], self.config)
                    if res:
                        out.extend(res)
                except Exception as e:
                    logger.debug("Plugin %s failed on %s: %s", getattr(plugin, 'name', 'unknown'), file_path, e)
        finally:
            if ctx_mgr is not None:
                ctx_mgr.__exit__(None, None, None)
        return out

    def scan_dependencies(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "hallucination" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                if file in ['requirements.txt', 'package.json']:
                    findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_secrets(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if any(x in getattr(p, 'name', '').lower() for x in ['secret', 'envscanner', 'ast', 'entropy'])]
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_rules(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "rules" in getattr(p, 'name', '').lower() and "firebase" not in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_docker(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "docker" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_iac(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "iac" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)


    def scan_ci(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if getattr(p, 'name', '').lower() in ("ciauditor", "ci_auditor")]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_firebase(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "firebase" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_mcp(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "mcp" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_agency(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "agency" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_vulnerabilities(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "vuln" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                if file in ['requirements.txt', 'package.json']:
                    findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_mobile(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "mobile" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_api(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "api" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_entropy(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "entropy" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)

    def scan_ai_supply_chain(self, limit_files=None):
        findings = []
        plugins = [p for p in self.scanners if "supplychain" in getattr(p, 'name', '').lower() or "ai_supply" in getattr(p, 'name', '').lower()]
        if not plugins: return []
        for root, files in self._iter_files(limit_files):
            for file in files:
                findings.extend(self._run_plugins_safely(plugins, os.path.join(root, file)))
        return self._post_process(findings)


    def _get_fnd_id(self, fnd):
        """Extracts a stable ID for the finding regardless of which scanner produced it."""
        return fnd.get('name') or fnd.get('pattern_name') or fnd.get('rule_name') or fnd.get('package') or "generic_issue"

    def _is_self_scan_exempt(self, fnd):
        """Allows GhostCheck to scan itself without triggering on its own signatures."""
        file_path = fnd.get('file', '').replace('\\', '/')
        fnd_id = self._get_fnd_id(fnd)
        
        if file_path.endswith('ghostcheck.toml'):
            name = str(fnd.get('name') or fnd.get('pattern_name') or '')
            ctx = str(fnd.get('context', ''))
            is_secret = (
                name.startswith('Secret Leaked:')
                or any(k in name.lower() for k in ['key', 'secret', 'token', 'credential', 'password', 'api_key', 'openai', 'anthropic', 'aws'])
                or fnd.get('severity') in ('CRITICAL', 'HIGH')
            )
            if is_secret and 'regex' not in ctx.lower() and 'pattern' not in ctx.lower():
                if not fnd.get('name'):
                    fnd['name'] = f"Secret Leaked: {name}"
                return False
            return True

        # Narrow exemption: Only specific known data/config files
        exempt_files = [
            'src/ghostcheck/data/secret_patterns.json',
            'src/ghostcheck/scanner.py',
            'src/ghostcheck/honeypot.py'
        ]
        if any(file_path.endswith(x) for x in exempt_files):
            return True
            
        # Test files containing deliberate security patterns for testing
        if 'tests/' in file_path and any(x in fnd_id.lower() for x in [
            'secret', 'hallucination', 'rule', 'rag_poisoning', 'memory_poisoning',
            'vectordb_metadata', 'polyglot_', 'multimodal_', 'shadow_env', 'agent_egress'
        ]):
            return True

        # Repo-level findings on our own repository (e.g. AI-assisted development commits)
        if file_path == "" and fnd_id.lower() == 'ai_unreviewed_commit':
            if os.path.exists(os.path.join(self.project_root, 'src', 'ghostcheck')):
                return True

        # Demo fixtures containing intentional patterns for testing/demo
        # Only exempt demo fixtures if scan root is NOT specifically targeting demo_fixtures
        # (Allows `make demo` / targeted demo scans to demonstrate detected issues)
        if 'src/ghostcheck/data/demo_fixtures/' in file_path:
            norm_root = os.path.normpath(self.root_path).replace('\\', '/')
            if 'demo_fixtures' in norm_root:
                return False
            return True

        # Exempt utility files (init.py and config.py) from loops, install command checks, and privilege checks
        if any(file_path.endswith(x) for x in ['src/ghostcheck/init.py', 'src/ghostcheck/config.py']):
            if any(x in fnd_id.lower() for x in ['missing agentic kill-switch', 'silent package installation', 'elevated agent privilege']):
                return True

        # Check implementations often contain the regex signatures themselves
        if 'src/ghostcheck/checks/' in file_path:
            # Exempt known scanner pattern definitions to prevent self-triggering,
            # but still report actual hardcoded credentials/secrets.
            exempt_rules = [
                'dangerous_system_command', 'risky_rule', 'hidden_instruction', 
                'logic_bypass', 'local_llm_env_var', 'silent package installation', 
                'evasion: malformed ignore', 'metadata api ssrf leakage', 
                'mcp tool file leakage', 'mcp tool parameter arbitrary file leakage', 
                'public output leakage', 'lethal_trifecta', 'agent rules', 
                'elevated agent privilege', 'hardcoded_identity_bypass',
                'api_csrf_disabled', 'api_cors_wildcard', 'missing recursive kill-switch',
                'client_side_only_entitlement', 'generic secret key', 'evasion: excessive ignores',
                'context_inflation', 'rag_poisoning', 'memory_poisoning',
                'vectordb_metadata', 'polyglot_', 'multimodal_', 'shadow_env', 'agent_egress'
            ]
            if any(x in fnd_id.lower() for x in exempt_rules):
                return True
                
            # For high_entropy_secret, check if it matches the specific dummy placeholder string in secrets.py
            if fnd_id.lower() == 'high_entropy_secret':
                context = fnd.get('context', '')
                if any(x in context for x in ['abcdefghijklmnopqrstuvwxyz', 'abcd******************wxyz']):
                    return True
            # If it's a secret-type finding in a checker file, do NOT exempt — it could be real
            return False
            
        return False

    @staticmethod
    def _mask_secret(val) -> str:
        s = str(val)
        return s[:4] + "*" * (len(s) - 8) + s[-4:] if len(s) > 8 else "****"

    def _get_cache_meta(self) -> dict:
        preset_info = self.config.get("preset", "none") if self.config and hasattr(self.config, "get") else "none"
        active_preset_name = self.active_preset.get("name", "none") if isinstance(self.active_preset, dict) else "none"
        checks = self.enabled_checks if self.enabled_checks is not None else (
            self.config.get("enabled_checks", []) if self.config and hasattr(self.config, "get") else []
        )
        explicit_checks = bool(self.enabled_checks is not None or getattr(self.config, "_explicit_enabled_checks", False))
        disabled = self.config.get("disabled_rules", []) if self.config and hasattr(self.config, "get") else []
        excludes = self.config.get("exclude_patterns", []) if self.config and hasattr(self.config, "get") else []
        custom_patterns = self.config.get("custom_patterns", []) if self.config and hasattr(self.config, "get") else []
        load_local = bool(self.config.get("load_local_plugins", False)) if self.config and hasattr(self.config, "get") else False
        validate_secrets = bool(self.config.get("validate_secrets", False)) if self.config and hasattr(self.config, "get") else False
        return {
            "version": str(getattr(self, "version", __version__)),
            "offline": bool(getattr(self, "offline", False)),
            "validate_secrets": bool(not getattr(self, "offline", False) and validate_secrets),
            "preset": preset_info,
            "active_preset": active_preset_name,
            "explicit_checks": explicit_checks,
            "checks": list(checks) if isinstance(checks, (list, tuple)) else [],
            "disabled_rules": sorted(str(r).strip().lower() for r in disabled if r) if isinstance(disabled, (list, tuple)) else [],
            "exclude_patterns": sorted(str(p).strip() for p in excludes if p) if isinstance(excludes, (list, tuple)) else [],
            "custom_patterns": custom_patterns if isinstance(custom_patterns, list) else [],
            "load_local_plugins": load_local,
        }

    def _load_results_cache(self) -> dict:
        if os.path.exists(self.results_cache_file):
            try:
                with open(self.results_cache_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    # AC-S3: Use same stable separators for verification
                    if 'integrity' in data:
                        stored_hash = data.pop('integrity')
                        meta = self._get_cache_meta()
                        current_hash = hashlib.sha256((json.dumps(data, sort_keys=True, separators=(',', ':')) + json.dumps(meta, sort_keys=True)).encode()).hexdigest()
                        if stored_hash != current_hash:
                            return {}
                    return data

            except Exception as e:
                logger.debug(f"Failed to load results cache: {e}")
        return {}

    def _save_results_cache(self):
        if not getattr(self, 'use_cache', True):
            return
        try:
            os.makedirs(os.path.dirname(self.results_cache_file) or self.cache_dir, exist_ok=True)
            # AC-S3: Use stable JSON format for integrity check (no whitespace)
            with self._cache_lock:
                items = [(k, v) for k, v in self.results_cache.items() if k != 'integrity']
                # Enforce bounded LRU cache size (keep most-recently-used entries at tail)
                if len(items) > self.MAX_CACHE_ENTRIES:
                    items = items[-self.MAX_CACHE_ENTRIES:]
                    self.results_cache = dict(items)
            cache_to_save = {}
            for k, v in items:
                if isinstance(v, list):
                    cache_to_save[k] = [
                        {fk: fv for fk, fv in f.items() if not str(fk).startswith('_')} if isinstance(f, dict) else f
                        for f in v
                    ]
                else:
                    cache_to_save[k] = v
            
            # Include preset and environment metadata in integrity hash
            meta = self._get_cache_meta()
            
            integrity_hash = hashlib.sha256((json.dumps(cache_to_save, sort_keys=True, separators=(',', ':')) + json.dumps(meta, sort_keys=True)).encode()).hexdigest()
            cache_to_save['integrity'] = integrity_hash
            tmp_cache_file = self.results_cache_file + f".tmp.{os.getpid()}.{threading.get_ident()}"
            try:
                with open(tmp_cache_file, 'w', encoding='utf-8') as f:
                    json.dump(cache_to_save, f, separators=(',', ':'))
                os.replace(tmp_cache_file, self.results_cache_file)
            finally:
                if os.path.exists(tmp_cache_file):
                    try:
                        os.unlink(tmp_cache_file)
                    except OSError:
                        pass
        except Exception as e:
            logger.debug(f"Failed to save results cache: {e}")

    def _get_file_fingerprint(self, file_path: str) -> str:
        try:
            stat = os.stat(file_path)
            # Use path, mtime, and size for quick fingerprint
            return f"{file_path}|{stat.st_mtime}|{stat.st_size}"
        except OSError:
            return ""

    def _get_finding_hash(self, file_path: str, line: int) -> str:
        """Generates a stable hash based on matching line content."""
        content = self._read_file_safe(file_path)
        if not content or line <= 0:
            return ""
        
        lines = content.splitlines()
        if line > len(lines):
            return ""
            
        # Track multiline quote states from line 1 up to the target line
        in_double_quote = False
        in_single_quote = False
        in_triple_double = False
        in_triple_single = False
        
        for idx in range(line):
            current_line = lines[idx]
            is_target = (idx == line - 1)
            normalized = current_line.strip() if is_target else current_line
            
            escape = False
            comment_idx = len(normalized)
            
            i = 0
            while i < len(normalized):
                # Triple quotes checks outside regular string literals
                if not escape and not in_single_quote and not in_double_quote:
                    if not in_triple_single and normalized[i:i+3] == '"""':
                        in_triple_double = not in_triple_double
                        i += 3
                        continue
                    if not in_triple_double and normalized[i:i+3] == "'''":
                        in_triple_single = not in_triple_single
                        i += 3
                        continue
                
                # If inside a triple-quoted multiline string, ignore other single/double quotes
                if in_triple_double or in_triple_single:
                    i += 1
                    continue
                    
                char = normalized[i]
                if escape:
                    escape = False
                    i += 1
                    continue
                if char == '\\':
                    escape = True
                    i += 1
                    continue
                if char == '"' and not in_single_quote:
                    in_double_quote = not in_double_quote
                elif char == "'" and not in_double_quote:
                    in_single_quote = not in_single_quote
                
                if is_target and not in_double_quote and not in_single_quote:
                    # Check markers outside any string literal
                    if normalized[i:i+2] == '//':
                        comment_idx = i
                        break
                    if normalized[i] == '#':
                        comment_idx = i
                        break
                    if normalized[i:i+2] == '--':
                        comment_idx = i
                        break
                i += 1
                
            if is_target:
                normalized = normalized[:comment_idx].strip()
                
        return hashlib.sha256(normalized.encode()).hexdigest()[:16]



    def _is_plugin_allowed(self, plugin):
        if self.active_preset and 'scan_modules' in self.active_preset:
            enabled_modules = self.active_preset['scan_modules']
        else:
            enabled_modules = [
                "hallucination", "secrets", "env", "rules", "docker", 
                "iac", "ci_cd", "mobile", "api", "mcp", "supply_chain", 
                "logic", "privilege", "shadow_ai", "entropy", "vuln", "tamper",
                "context_inflation", "data_exfiltration", "killswitch",
                "lethal_trifecta", "silent_install", "prompt_template", "ai_marker",
                "rag_memory", "multimodal_polyglot", "env_egress", "firebase", "agency"
            ]

        def checks_iter(items):
            for item in items:
                norm = str(item).lower()
                if norm in ("ci_cd", "ci"):
                    yield "ci_auditor"
                    yield "ciauditor"
                elif norm == "env":
                    yield "envscanner"
                elif norm == "ast_python":
                    yield "astsecretchecker"
                elif norm == "ast_js":
                    yield "jsastsecretchecker"
                elif norm == "silent_install":
                    yield "silent_install"
                    yield "silent_package_install_rules_detector"
                elif norm == "privilege":
                    yield "privilege"
                    yield "agencyauditor"
                elif norm == "agency":
                    yield "agencyauditor"
                else:
                    clean = norm.replace("secrets", "secret").replace("supply_chain", "supplychain").replace("shadow_ai", "shadowai")
                    yield clean
                    if clean != item and clean != norm:
                        yield norm

        default_enabled = ["hallucination", "secrets", "rules", "docker"]
        enabled_checks = self.enabled_checks if self.enabled_checks is not None else (
            self.config.get("enabled_checks", []) if self.config else []
        )
        is_explicit = (
            self.enabled_checks is not None
            or bool(getattr(self.config, "_explicit_enabled_checks", False))
        )
        if enabled_checks and (is_explicit or set(enabled_checks) != set(default_enabled)):
            pname_lower = getattr(plugin, 'name', '').lower()
            matched_cfg = False
            for c in checks_iter(enabled_checks):
                if c in pname_lower:
                    matched_cfg = True
                    break
            if not matched_cfg:
                return False

        if enabled_modules:
            pname_lower = getattr(plugin, 'name', '').lower()
            matched_mod = False
            for m in checks_iter(enabled_modules):
                if m in pname_lower:
                    matched_mod = True
                    break
            if not matched_mod:
                return False
        return True

    def _process_single_file(self, file_path):
        """Processes a single file through all relevant scanners."""
        findings = []
        filename = os.path.basename(file_path)

        content = self._read_file_safe(file_path)
        if not content:
            if self._is_safe_path(file_path):
                for plugin in self.scanners:
                    if not getattr(plugin, 'supports_binary', False):
                        continue
                    if not self._is_plugin_allowed(plugin):
                        continue
                    try:
                        plugin_findings = plugin.scan([file_path], self.config)
                        if plugin_findings:
                            findings.extend(plugin_findings)
                    except Exception as e:
                        logger.debug(f"Binary plugin {getattr(plugin, 'name', 'unknown')} error on {file_path}: {e}")
            return findings

        # AC-S8: Chaos Protection - Truncate long lines to prevent regex/parser DoS 
        # instead of abandoning the entire file.
        lines = content.split('\n')
        truncated = False
        for i in range(len(lines)):
            if len(lines[i]) > 10000:
                lines[i] = lines[i][:10000]
                truncated = True
        
        if truncated:
            content = '\n'.join(lines)
            if os.getenv("GHOSTCHECK_DEBUG") == "1":
                print(f"[DEBUG] Truncated extremely long lines in {filename} to prevent DoS.")

        # Guard against extreme multi-hundred-MB text files before dispatching unbounded plugins
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            file_size = 0
        oversized_hard_cap = self.MAX_FILE_SIZE * 5  # 50 MB hard OOM guard for raw-disk plugins

        # Run dynamic plugins with thread-local pre-read content (eliminates redundant disk I/O
        # and enforces AC-S8 10,000-char line truncation consistently across all text plugins)
        with file_content_context(file_path, content):
            for plugin in self.scanners:
                if not self._is_plugin_allowed(plugin):
                    continue
                if file_size > oversized_hard_cap:
                    logger.debug("Skipping plugin %s on oversized file %s (%d bytes)", getattr(plugin, 'name', 'unknown'), file_path, file_size)
                    continue

                try:
                    plugin_findings = plugin.scan([file_path], self.config)
                    if plugin_findings:
                        findings.extend(plugin_findings)
                except Exception as e:
                    logger.debug(f"Error running plugin {getattr(plugin, 'name', 'unknown')} on {file_path}: {e}")

        # Run user/workspace custom plugins loaded via PluginLoader
        if getattr(self, 'plugin_loader', None) and getattr(self.plugin_loader, 'plugins', None):
            try:
                custom_findings = self.plugin_loader.run_all(file_path, content)
                if custom_findings:
                    for cf in custom_findings:
                        if 'file' not in cf or not cf['file']:
                            cf['file'] = file_path
                    findings.extend(custom_findings)
            except Exception as e:
                logger.debug(f"Custom plugin execution failed on {file_path}: {e}")

        return findings

    def _resolve_owasp_llm(self, fnd, fnd_id: str) -> str:
        """Maps a finding to its corresponding OWASP LLM Top 10 category."""
        if fnd.get('owasp_llm') and fnd.get('owasp_llm') != "N/A":
            return fnd['owasp_llm']
        if fnd_id in self.owasp_mapping:
            return self.owasp_mapping[fnd_id]
        fnd_lower = fnd_id.lower()
        for k, v in self.owasp_mapping.items():
            if k.lower() == fnd_lower:
                return v
        if any(x in fnd_lower for x in ['prompt_injection', 'context_inflation', 'tool_poisoning', 'jailbreak', 'jinja', 'delimiter', 'placeholder']):
            return "LLM01: Prompt Injection"
        if any(x in fnd_lower for x in ['kill-switch', 'kill_switch', 'trifecta', 'privilege', 'agency', 'destructive', 'hitl', 'human-in-the-loop', 'human_in_the_loop', 'unconstrained_llm', 'github_token_', 'github_pr_target', 'mcp_root_mount', 'mcp_elevated_execution']):
            return "LLM06: Excessive Agency"
        if any(x in fnd_lower for x in ['hallucinat', 'not_found']) or ('package' in fnd and 'registry' in fnd):
            return "LLM09: Misinformation (Hallucination)"
        if any(x in fnd_lower for x in ['secret', 'api key', 'api_key', 'token', 'password', 'credential', 'creds', 'private key', 'access key', 'connection string', 'webhook', 'service account', 'leakage', 'leaky', 'exfiltration', 'insecure_binding', 'broad_root_mount', 'sensitive', 'unignored environment']):
            return "LLM02: Sensitive Information Disclosure"
        if any(x in fnd_lower for x in ['supply_chain', 'unpinned', 'package_install', 'custom_registry', 'cve_', 'untrusted_source', 'provenance', 'shadow_ai', 'unauthorized_ai', 'local_llm']):
            return "LLM03: Supply Chain Vulnerabilities"
        return "N/A"

    def _post_process(self, raw_findings):
        # v0.6.0: Inline suppression and Baseline filter
        filtered = []
        file_content_cache = {}
        seen_findings = set()
        line_raw_secrets = {}
        line_specific_secrets = {}
        for rf in raw_findings:
            rf_file = rf.get('file')
            if not isinstance(rf_file, str) or not rf_file:
                continue
            rf_line = rf.get('line', 0)
            if not isinstance(rf_line, int):
                try:
                    rf_line = int(rf_line)
                except (ValueError, TypeError):
                    rf_line = 0
            rf_val = rf.get('_raw_value')
            if rf_line > 0 and rf_val is not None and str(rf_val) != "":
                line_raw_secrets.setdefault((rf_file, rf_line), set()).add(str(rf_val))
            # Track provider-specific secrets (non-generic, non-entropy) to suppress duplicate high_entropy_secret
            rf_id = str(self._get_fnd_id(rf))
            rf_id_lower = rf_id.lower()
            if (
                rf_line > 0
                and rf.get('pattern_name')
                and rf_id_lower not in ('high_entropy_secret', 'generic secret key', 'env_secret_found')
            ):
                spec_vals = line_specific_secrets.setdefault((rf_file, rf_line), set())
                if rf_val:
                    spec_vals.add(str(rf_val))
                if rf.get('value_preview'):
                    spec_vals.add(str(rf['value_preview']))

        for fnd in raw_findings:
            # Use original raw string value of file to preserve distinction in edge-case tests
            raw_file_str = str(fnd.get('file'))
            
            # Enforce and sanitize finding fields to prevent downstream crashes
            file_path = fnd.get('file')
            if file_path is None or not isinstance(file_path, str):
                file_path = ""
            fnd['file'] = file_path

            sev = fnd.get('severity')
            if not sev or not isinstance(sev, str):
                sev = 'INFO'
            fnd['severity'] = sev.upper()

            line = fnd.get('line', 0)
            if not isinstance(line, int):
                try:
                    line = int(line)
                except (ValueError, TypeError):
                    line = 0
            fnd['line'] = line

            # Usability: Deduplicate duplicate warnings from different checkers on the same line
            fnd_id = str(self._get_fnd_id(fnd))
            if fnd_id.lower() == 'high_entropy_secret' and file_path and line > 0:
                spec_vals = line_specific_secrets.get((file_path, line))
                if spec_vals:
                    ent_raw = str(fnd.get('_raw_value') or '')
                    ent_ctx = str(fnd.get('context') or '')
                    if any(
                        (ent_raw and (ent_raw in sv or sv in ent_raw))
                        or (ent_ctx and ent_ctx == sv)
                        for sv in spec_vals
                    ):
                        continue
            raw_val = str(fnd.get('_raw_value') or fnd.get('value_preview', ''))
            # Preserve distinct repo-level findings (e.g. multiple ai_unreviewed_commit entries with file="" & line=0)
            if not file_path and line == 0:
                dup_fp = (raw_file_str, line, fnd_id, str(fnd.get('context', '')))
            else:
                dup_fp = (raw_file_str, line, fnd_id, raw_val)
            if dup_fp in seen_findings:
                continue
            seen_findings.add(dup_fp)

            # Baseline check
            if not file_path:
                rel_path = ""
            else:
                try:
                    rel_path = os.path.relpath(file_path, self.project_root).replace(os.sep, '/')
                except (ValueError, Exception):
                    rel_path = file_path.replace(os.sep, '/')
            
            fnd_id = self._get_fnd_id(fnd)
            # (line was already cleaned and validated above)
            
            # v1.0.0: Robust Hash-based FP
            content_hash = ""
            if file_path and line > 0:
                content_hash = self._get_finding_hash(file_path, line)
            
            # Stable fingerprints
            # legacy: file:line:rule
            legacy_fp = f"{rel_path}:{line}:{fnd_id}"
            abs_legacy_fp = f"{fnd.get('file')}:{line}:{fnd_id}"
            
            # robust: file:rule:hash
            robust_fp = f"{rel_path}:{fnd_id}:{content_hash}" if content_hash else ""

            if legacy_fp in self.baseline_findings or \
               abs_legacy_fp in self.baseline_findings or \
               (robust_fp and robust_fp in self.baseline_findings):
                continue
            
            # v0.9.0: Self-scan exemption
            if self._is_self_scan_exempt(fnd):
                continue
            
            # Disabled rules filtering (case-insensitive)
            disabled_rules = []
            if self.config:
                if hasattr(self.config, 'disabled_rules'):
                    disabled_rules = self.config.disabled_rules
                elif isinstance(self.config, dict):
                    disabled_rules = self.config.get('disabled_rules', [])
                elif hasattr(self.config, 'get'):
                    disabled_rules = self.config.get('disabled_rules', [])
            if disabled_rules:
                disabled_set = {str(r).strip().lower() for r in disabled_rules if r}
                fnd_identifiers = [str(x).strip().lower() for x in [
                    fnd.get('name'), fnd.get('rule_id'), fnd.get('rule_name'), fnd.get('pattern_name'), fnd_id
                ] if x]
                if any(fid in disabled_set for fid in fnd_identifiers):
                    continue

            # Inline suppression (Strict Mode)
            # Fetch raw source line for inline ignore checks and dynamic context population
            raw_source_line = ""
            if file_path and line > 0:
                try:
                    if file_path not in file_content_cache:
                        file_content_cache[file_path] = self._read_file_safe(file_path)
                    content = file_content_cache.get(file_path)
                    if content:
                        lines = content.splitlines()
                        if 1 <= line <= len(lines):
                            raw_source_line = lines[line - 1]
                except Exception as e:
                    logger.debug(f"Failed to fetch line context: {e}")

            orig_ctx = fnd.get('context', '')
            had_orig_context = bool(orig_ctx)
            ctx_str = str(orig_ctx) if orig_ctx else ''
            ctx_updated = False
            if not ctx_str and raw_source_line:
                ctx_str = raw_source_line.strip()
                ctx_updated = True
            if ctx_str:
                raw_val_priv = fnd.get('_raw_value')
                sibling_secrets = set(line_raw_secrets.get((file_path, line), set()))
                if raw_val_priv is not None and str(raw_val_priv) != "":
                    raw_val_str = str(raw_val_priv)
                    sibling_secrets.add(raw_val_str)
                    masked_val = str(fnd.get('value_preview') or self._mask_secret(raw_val_str))
                    if raw_val_str in ctx_str:
                        ctx_str = ctx_str.replace(raw_val_str, masked_val)
                        ctx_updated = True
                    elif not had_orig_context:
                        ctx_str = masked_val
                        ctx_updated = True
                for sv in sorted((str(s) for s in sibling_secrets if s), key=len, reverse=True):
                    if sv in ctx_str:
                        ctx_str = ctx_str.replace(sv, self._mask_secret(sv))
                        ctx_updated = True
                if ctx_updated:
                    fnd['context'] = ctx_str

            ignore_target = raw_source_line if raw_source_line else ctx_str
            if "ghostcheck-ignore" in ignore_target.lower():
                import re
                untrusted_asset_rules = {
                    "rag_poisoning_encoded_payload", "memory_poisoning_directive",
                    "multimodal_metadata_injection", "multimodal_svg_hidden_injection",
                    "polyglot_magic_byte_mismatch"
                }
                ignore_match = re.search(r'(#|//|/\*|<!--|--|\brem\b|::)\s*ghostcheck-ignore(?::\s*([^\r\n*#]+))?', ignore_target, re.IGNORECASE)
                if ignore_match:
                    target_rules_str = ignore_match.group(2)
                    if target_rules_str:
                        target_rules_str = re.sub(r'\s*(?:-->|\*/)\s*$', '', target_rules_str)
                        target_rules = [r.strip().lower() for r in target_rules_str.split(',') if r.strip()]
                        fnd_identifiers = [str(x).strip().lower() for x in [
                            fnd.get('name'), fnd.get('rule_id'), fnd.get('rule_name'), fnd.get('pattern_name'), fnd_id
                        ] if x]
                        if any(tid in target_rules or any(tr == tid for tr in target_rules) for tid in fnd_identifiers):
                            continue
                    elif fnd_id.lower() not in untrusted_asset_rules:
                        # Bare ignore suppresses developer-code findings, but untrusted RAG/multimodal
                        # payloads require explicit rule-ID targeting to prevent payload self-suppression
                        continue

            # Context Intelligence: Filter examples and negative constraints in docs
            if fnd_id not in (
                "high_entropy_secret", "rag_poisoning_encoded_payload",
                "memory_poisoning_directive", "polyglot_magic_byte_mismatch",
                "multimodal_metadata_injection", "multimodal_svg_hidden_injection",
                "hidden_prompt_injection"
            ):
                abs_file_path = fnd.get('file', '')
                if abs_file_path and line > 0 and abs_file_path not in file_content_cache:
                    file_content_cache[abs_file_path] = self._read_file_safe(abs_file_path)
                
                content_for_audit = file_content_cache.get(abs_file_path) if abs_file_path else None
                if content_for_audit and self.context_auditor.is_safe_context(abs_file_path, content_for_audit, line):
                    # Suppress or downgrade. Since we want to eliminate FPs in docs, we suppress.
                    if os.getenv("GHOSTCHECK_DEBUG") == "1":
                        print(f"[DEBUG] ContextAuditor suppressed finding: {fnd_id} at {abs_file_path}:{line}")
                    continue

            # v0.8.0: Secret Validation (if applicable and enabled)
            if any(k in fnd_id.lower() for k in ('secret', 'token', 'key', 'openai')):
                validation = self.secret_validator.validate(fnd)
                if validation:
                    fnd['validation'] = validation
                    # Optional: Adjust severity if found valid
                    if validation.get('valid') is True:
                        fnd['severity'] = 'CRITICAL'
                        fnd['message'] = (fnd.get('message', '') + " [VERIFIED ACTIVE]").strip()

            # Apply OWASP mapping
            fnd['owasp_llm'] = self._resolve_owasp_llm(fnd, fnd_id)
            fnd['fingerprint'] = legacy_fp
            if robust_fp:
                fnd['robust_fingerprint'] = robust_fp
            
            # AC-H6: Relativize paths for reports
            if fnd.get('file'):
                try:
                    fnd['file'] = os.path.relpath(fnd['file'], self.project_root).replace(os.sep, '/')
                except (ValueError, Exception):
                    fnd['file'] = fnd['file'].replace(os.sep, '/')

            filtered.append(fnd)

        adjusted = self.severity_engine.adjust_findings(filtered)
        for fnd in adjusted:
            if isinstance(fnd, dict):
                for priv_key in [k for k in list(fnd.keys()) if str(k).startswith('_')]:
                    fnd.pop(priv_key, None)
        return adjusted

    def scan(self, limit_files=None):
        import concurrent.futures
        scan_start = time.perf_counter()
        self.files_scanned = 0
        self.files_ignored = 0
        self.cache_hits = 0

        all_files = []
        cached_results = []
        files_to_scan = []
        use_cache = bool(getattr(self, 'use_cache', True))
        bypass_cache_for_validation = bool(getattr(self, 'secret_validator', None) and self.secret_validator.enabled)

        for root, files in self._iter_files(limit_files):
            for file in files:
                file_path = os.path.join(root, file)
                if self.ignore_enabled and self.ignore_matcher.is_ignored(file_path):
                    self.files_ignored += 1
                    if limit_files:
                        import sys
                        try:
                            rel_path = os.path.relpath(file_path, self.project_root).replace(os.sep, '/')
                        except Exception:
                            rel_path = file_path.replace(os.sep, '/')
                        sys.stderr.write(f"Warning: Target path '{rel_path}' is ignored in .ghostcheckignore. Use --no-ignore to force scan.\n")
                    continue
                
                # Check cache (bypass when --no-cache or validate_secrets is active so _raw_value is available)
                fp = self._get_file_fingerprint(file_path)
                if use_cache and not bypass_cache_for_validation and fp in self.results_cache:
                    self.cache_hits += 1
                    if os.getenv("GHOSTCHECK_DEBUG") == "1":
                        print(f"[DEBUG] Cache hit for {file_path}")
                    with self._cache_lock:
                        cached_findings = self.results_cache.pop(fp, [])
                        self.results_cache[fp] = cached_findings
                    cached_results.extend([dict(f) for f in cached_findings])
                else:
                    files_to_scan.append(file_path)
                all_files.append(file_path)

        self.files_scanned = len(all_files)

        raw_findings = list(cached_results)

        # Optimization: Use max_workers based on CPU count for I/O + Regex heavy tasks
        if files_to_scan:
            with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as executor:
                future_to_file = {executor.submit(self._process_single_file, f): f for f in files_to_scan}
                for future in concurrent.futures.as_completed(future_to_file):
                    f_path = future_to_file[future]
                    try:
                        result = future.result()
                        if result:
                            raw_findings.extend(result)
                        
                        # Update cache entry for this file
                        fp = self._get_file_fingerprint(f_path)
                        if fp:
                            result_line_secrets = {}
                            for f in (result or []):
                                if isinstance(f, dict):
                                    rv = f.get('_raw_value')
                                    if rv is not None and str(rv) != "":
                                        try:
                                            ln = int(f.get('line', 0))
                                        except (ValueError, TypeError):
                                            ln = 0
                                        result_line_secrets.setdefault(ln, set()).add(str(rv))
                            sanitized_cache_entries = []
                            for f in (result or []):
                                if isinstance(f, dict):
                                    entry = {k: v for k, v in f.items() if not str(k).startswith('_')}
                                    try:
                                        line_no = int(f.get('line', 0))
                                    except (ValueError, TypeError):
                                        line_no = 0
                                    line_secrets = result_line_secrets.get(line_no, set())
                                    # Preserve masked context and redact sibling secrets so cache hits never leak raw lines
                                    if entry.get('context'):
                                        ctx_s = str(entry['context'])
                                        for sv in sorted(line_secrets, key=len, reverse=True):
                                            if sv in ctx_s:
                                                ctx_s = ctx_s.replace(sv, self._mask_secret(sv))
                                        entry['context'] = ctx_s
                                    elif f.get('_raw_value'):
                                        entry['context'] = str(
                                            entry.get('value_preview') or self._mask_secret(f['_raw_value'])
                                        )
                                    elif line_secrets:
                                        entry['context'] = "[redacted: line contains secret]"
                                    sanitized_cache_entries.append(entry)
                                else:
                                    sanitized_cache_entries.append(f)
                            with self._cache_lock:
                                self.results_cache[fp] = sanitized_cache_entries
                    except Exception as e:
                        print(f"Error scanning {f_path}: {e}")
            
            # Save cache after new scans
            self._save_results_cache()

        # Repo-level git history audit (decoupled from per-file cache)
        if limit_files is None:
            for plugin in self.scanners:
                if hasattr(plugin, 'scan_git_history') and self._is_plugin_allowed(plugin):
                    try:
                        git_findings = plugin.scan_git_history()
                        if git_findings:
                            raw_findings.extend(git_findings)
                    except Exception as e:
                        logger.debug("Repo-level git history scan failed for %s: %s", getattr(plugin, 'name', 'unknown'), e)
        
        # v0.6.0: Inline suppression and Baseline filter
        final_findings = self._post_process(raw_findings)
        self.scan_duration_s = round(time.perf_counter() - scan_start, 3)
        return final_findings


