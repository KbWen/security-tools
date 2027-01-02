import json
import os
import re
import threading
import logging
import urllib.error
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import read_file_text

logger = logging.getLogger(__name__)


def _get_requests():
    if "requests" in globals():
        return globals()["requests"]
    try:
        import requests as _req
        globals()["requests"] = _req
        return _req
    except ImportError:
        globals()["requests"] = None
        return None


def __getattr__(name):
    if name == "requests":
        return _get_requests()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

class VulnScanner(BaseScannerPlugin):
    plugin_name = "vulnscanner"

    @property
    def name(self) -> str:
        return "vulnscanner"

    @property
    def description(self) -> str:
        return "Scanner plugin for VulnScanner"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            filename = os.path.basename(file_path).lower()
            if filename not in ["requirements.txt", "package.json"]:
                continue
            try:
                findings.extend(self.scan_file(file_path))
            except Exception as e:
                logger.debug("VulnScanner error on %s: %s", file_path, e)
        return findings

    OSV_API_URL = "https://api.osv.dev/v1/query"
    cache_file = None

    def __init__(self, offline=False, proxy=None, ssl_verify=True, timeout=10):
        self.offline = offline
        self.proxy = proxy
        self.ssl_verify = ssl_verify
        self.timeout = timeout
        self.proxies = {"http": proxy, "https": proxy} if proxy else None
        self._consecutive_net_failures = 0
        self.cache_dir = os.path.expanduser("~/.ghostcheck/cache")
        self.cache_file = self.cache_file or os.path.join(self.cache_dir, "osv_cache.json")
        self._cache_lock = threading.Lock()
        self._cache_dirty = False
        self._batch_depth = 0
        self._load_cache()

    def _load_cache(self):
        with self._cache_lock:
            self.cache = {}
            if os.path.exists(self.cache_file):
                try:
                    with open(self.cache_file, 'r', encoding='utf-8') as f:
                        self.cache = json.load(f)
                except Exception as e:
                    logger.debug(f"Failed to load OSV cache: {e}")
                    self.cache = {}

    def _save_cache(self):
        with self._cache_lock:
            self._save_cache_unlocked()

    def _save_cache_unlocked(self):
        try:
            if not os.path.exists(self.cache_dir):
                os.makedirs(self.cache_dir, exist_ok=True)
            tmp_file = f"{self.cache_file}.tmp.{os.getpid()}.{threading.get_ident()}"
            try:
                with open(tmp_file, 'w', encoding='utf-8') as f:
                    json.dump(self.cache, f, separators=(',', ':'))
                os.replace(tmp_file, self.cache_file)
            finally:
                if os.path.exists(tmp_file):
                    try:
                        os.unlink(tmp_file)
                    except OSError:
                        pass
        except (IOError, OSError) as e:
            logger.debug(f"Failed to save OSV cache: {e}")

    def _get_cached(self, ecosystem, package_name, version):
        from datetime import datetime, timedelta
        key = f"{ecosystem}:{package_name}:{version}"
        with self._cache_lock:
            if key in self.cache:
                entry = self.cache[key]
                try:
                    cached_time = datetime.fromisoformat(entry['timestamp'])
                    is_stale = datetime.now() - cached_time > timedelta(hours=24)
                    if not is_stale or self.offline:
                        return entry['data']
                except (ValueError, KeyError, TypeError):
                    pass
        return None

    def _set_cached(self, ecosystem, package_name, version, data):
        from datetime import datetime
        key = f"{ecosystem}:{package_name}:{version}"
        with self._cache_lock:
            self.cache[key] = {
                "timestamp": datetime.now().isoformat(),
                "data": data
            }
            if self._batch_depth > 0:
                self._cache_dirty = True
            else:
                self._save_cache_unlocked()

    def _enter_batch(self):
        with self._cache_lock:
            self._batch_depth += 1

    def _exit_batch(self):
        with self._cache_lock:
            if self._batch_depth > 0:
                self._batch_depth -= 1
            if self._batch_depth == 0 and self._cache_dirty:
                self._save_cache_unlocked()
                self._cache_dirty = False

    @staticmethod
    def _extract_osv_severity(vuln: Dict[str, Any]) -> str:
        db_spec = vuln.get("database_specific")
        if isinstance(db_spec, dict):
            raw_sev = str(db_spec.get("severity") or "").upper()
            if raw_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                return raw_sev
            if raw_sev == "MODERATE":
                return "MEDIUM"
        sev_list = vuln.get("severity")
        if isinstance(sev_list, list):
            for entry in sev_list:
                if not isinstance(entry, dict):
                    continue
                score_str = str(entry.get("score") or "").strip()
                if not score_str:
                    continue
                if score_str.upper().startswith("CVSS:"):
                    logger.debug(
                        "OSV CVSS vector string %r for %s; using fallback severity HIGH",
                        score_str,
                        vuln.get("id"),
                    )
                    continue
                try:
                    score = float(score_str)
                    if score >= 9.0:
                        return "CRITICAL"
                    if score >= 7.0:
                        return "HIGH"
                    if score >= 4.0:
                        return "MEDIUM"
                    if score > 0:
                        return "LOW"
                except ValueError as e:
                    logger.debug(
                        "Unparsed OSV severity score %r for %s: %s",
                        score_str,
                        vuln.get("id"),
                        e,
                    )
        return "HIGH"

    @staticmethod
    def _find_json_key_line(content: str, key: str) -> int:
        pat = re.compile(rf'"{re.escape(key)}"\s*:')
        for idx, line in enumerate(content.splitlines(), 1):
            if pat.search(line):
                return idx
        return 1

    def _query_osv(self, package_name, version, ecosystem):
        cached_data = self._get_cached(ecosystem, package_name, version)
        if cached_data is not None:
            return cached_data

        if self.offline:
            return None
        req = _get_requests()
        if req is None:
            return None
        
        payload = {
            "version": version,
            "package": {
                "name": package_name,
                "ecosystem": ecosystem
            }
        }
        try:
            response = req.post(
                self.OSV_API_URL, 
                json=payload, 
                timeout=self.timeout, 
                proxies=self.proxies,
                verify=self.ssl_verify
            )
            if response.status_code == 200:
                with self._cache_lock:
                    self._consecutive_net_failures = 0
                data = response.json()
                self._set_cached(ecosystem, package_name, version, data)
                return data
            elif 400 <= response.status_code < 500:
                logger.debug("OSV client error %s for %s==%s", response.status_code, package_name, version)
                return []
            else:
                with self._cache_lock:
                    self._consecutive_net_failures += 1
                    if self._consecutive_net_failures >= 2:
                        self.offline = True
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                logger.debug("OSV HTTP client error %s for %s==%s: %s", e.code, package_name, version, e)
                return []
            with self._cache_lock:
                self._consecutive_net_failures += 1
                if self._consecutive_net_failures >= 2:
                    self.offline = True
            logger.debug("OSV API request failed with HTTP %s: %s", e.code, e)
        except req.RequestException as e:
            resp = getattr(e, 'response', None)
            if resp is not None and hasattr(resp, 'status_code') and 400 <= resp.status_code < 500:
                logger.debug("OSV request client error %s for %s==%s: %s", resp.status_code, package_name, version, e)
                return []
            with self._cache_lock:
                self._consecutive_net_failures += 1
                if self._consecutive_net_failures >= 2:
                    self.offline = True
            # Silently fail on network errors but could log here in debug mode
            logger.debug(f"OSV API request failed: {e}")
            if os.environ.get("GHOSTCHECK_DEBUG") == "1":
                print(f"[DEBUG] Vulnerability scan network error. If you are offline, use --offline. Error: {e}")
        except Exception as e:
            code = getattr(e, 'code', None) or getattr(e, 'status_code', None)
            if code and isinstance(code, int) and 400 <= code < 500:
                logger.debug("OSV error %s for %s==%s: %s", code, package_name, version, e)
                return []
            with self._cache_lock:
                self._consecutive_net_failures += 1
                if self._consecutive_net_failures >= 2:
                    self.offline = True
            logger.debug("OSV API error: %s", e)
        return None

    def scan_file(self, file_path):
        findings = []
        filename = os.path.basename(file_path).lower()
        self._enter_batch()
        try:
            if filename == "requirements.txt":
                findings.extend(self._scan_requirements(file_path))
            elif filename == "package.json":
                findings.extend(self._scan_package_json(file_path))
        finally:
            self._exit_batch()
        return findings

    def _scan_requirements(self, file_path):
        findings = []
        content = read_file_text(file_path)
        for i, line in enumerate(content.splitlines()):
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            # Strip inline comments, environment markers, and --hash options
            line = line.split('#', 1)[0].strip()
            line = line.split(';', 1)[0].strip()
            line = line.split('--hash', 1)[0].strip()
            if not line:
                continue

            # Simple parser for name==version
            if '==' in line:
                parts = line.split('==')
                if len(parts) == 2:
                    name, version = parts[0].strip(), parts[1].strip()
                    name = name.split('[', 1)[0].strip()
                    version = version.strip(" \t'\"")
                    res = self._query_osv(name, version, "PyPI")
                    if res and 'vulns' in res:
                        for v in res['vulns']:
                            findings.append({
                                "file": file_path,
                                "line": i + 1,
                                "name": "cve_dependency_vulnerability",
                                "severity": self._extract_osv_severity(v),
                                "package": name,
                                "version": version,
                                "vuln_id": v.get('id'),
                                "message": f"Vulnerability {v.get('id')} found in {name}=={version}: {v.get('summary', 'No summary available')}",
                                "remediation": f"Update {name} to a fixed version."
                            })
        return findings

    def _scan_package_json(self, file_path):
        findings = []
        try:
            content = read_file_text(file_path)
            data = json.loads(content)
            deps = data.get('dependencies', {})
            if not isinstance(deps, dict): deps = {}
            dev_deps = data.get('devDependencies', {})
            if not isinstance(dev_deps, dict): dev_deps = {}
            for name, version in {**deps, **dev_deps}.items():
                if not isinstance(version, str):
                    continue
                ver_lower = version.strip().lower()
                if (ver_lower.startswith('workspace:') or
                    ver_lower.startswith('file:') or
                    ver_lower.startswith('link:') or
                    ver_lower.startswith('portal:') or
                    ver_lower.startswith('npm:') or
                    ver_lower.startswith('git+') or
                    ver_lower.startswith('github:') or
                    '://' in ver_lower or
                    ver_lower in ('*', 'latest', 'next')):
                    continue
                # Clean version (handle spaces after operators like ">= 1.0.0")
                clean_version = version.strip().lstrip('^~<>=').strip().split(' ')[0]
                if not clean_version:
                    continue
                res = self._query_osv(name, clean_version, "npm")
                if res and 'vulns' in res:
                    pkg_line = self._find_json_key_line(content, name)
                    for v in res['vulns']:
                        findings.append({
                            "file": file_path,
                            "line": pkg_line,
                            "name": "cve_dependency_vulnerability",
                            "severity": self._extract_osv_severity(v),
                            "package": name,
                            "version": clean_version,
                            "vuln_id": v.get('id'),
                            "message": f"Vulnerability {v.get('id')} found in npm package {name}@{clean_version}: {v.get('summary')}",
                            "remediation": f"Update npm package {name} to a fixed version."
                        })
        except Exception as e:
            # Log file parsing errors
            logger.debug(f"Error parsing package.json: {file_path} - {e}")
        return findings
