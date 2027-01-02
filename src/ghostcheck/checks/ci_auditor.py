import re
import os
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text

logger = logging.getLogger(__name__)

def _strip_yaml_comment(line: str) -> str:
    """Strip YAML comments (# ...) outside single or double quotes in O(len(line))."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and in_double:
            i += 2
            continue
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i]
        i += 1
    return line


class CIAuditor(BaseScannerPlugin):
    plugin_name = "ci_auditor"
    _GHA_WRITE_ALL_META = {
        "name": "gha_write_all_permission",
        "severity": "HIGH",
        "suggestion": "Use least-privilege permissions (read-only or specific resource scopes) instead of write-all.",
    }
    _GHA_PRT_META = {
        "name": "gha_pull_request_target_risk",
        "severity": "MEDIUM",
        "suggestion": "Be very careful with pull_request_target. Ensure you are not checking out untrusted code from fork with secrets.",
    }

    def __init__(self):
        # GitHub Actions regex patterns (single-line / bounded, no re.DOTALL)
        self.gha_patterns = [
            {
                "name": "gha_unpinned_action",
                "pattern": r'uses:\s*[^@\s]+@(?!(?:[a-fA-F0-9]{40}\b|sha256:[a-fA-F0-9]{64}\b))[a-zA-Z0-9_.:/-]+',
                "severity": "LOW",
                "suggestion": "Pin actions to specific commit SHAs (or sha256 digests for docker:// actions) for supply chain security."
            },
            {
                "name": "gha_secret_exposure_in_run",
                "pattern": r'echo\s+(?:-[en]+\s+)*["\']?[^\r\n"\']*(?:\$\{?[A-Za-z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL|AUTH|PRIVATE)[A-Za-z0-9_]*\}?|\$\{\{\s*secrets\.[^\}]+\s*\}\})',
                "severity": "MEDIUM",
                "suggestion": "Avoid echoing secrets or using them directly in shell scripts. Use them as env vars if needed."
            }
        ]
        
        # GitLab CI patterns
        self.gitlab_patterns = [
            {
                "name": "gitlab_privileged_runner",
                "pattern": r'privileged:\s*true',
                "severity": "HIGH",
                "suggestion": "Running privileged GitLab CI runners introduces security risks."
            },
            {
                "name": "gitlab_secret_exposure_in_run",
                "pattern": r'echo\s+["\']\$[^"\']+["\']',
                "severity": "MEDIUM",
                "suggestion": "Avoid echoing secrets or using them directly in shell scripts. Use them as env vars if needed."
            }
        ]
        
        # Mobile CI (Fastlane) patterns
        self.mobile_ci_patterns = [
            {
                "name": "fastlane_hardcoded_password",
                "pattern": r'(password|api_key|token)\s*[:=]\s*(["\'])([^"\'\r\n]+)\2',
                "severity": "HIGH",
                "suggestion": "Use environment variables or Fastlane Match for credentials."
            }
        ]

    @property
    def name(self) -> str:
        return "ci_auditor"

    @property
    def description(self) -> str:
        return "Scans CI/CD pipelines (GitHub Actions, GitLab CI, Fastlane) for security risks."

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            path_lower = file_path.replace('\\', '/').lower()
            filename = path_lower.split('/')[-1]
            is_ci = any(x in path_lower for x in ['.github/workflows', '.gitlab-ci', 'fastfile', 'matchfile', 'appfile'])
            is_mobile_cfg = filename in ('key.properties', 'googleservice-info.plist', 'google-services.json')
            
            if is_ci or is_mobile_cfg:
                try:
                    content = read_file_text(file_path)
                    findings.extend(self.scan_file(file_path, content))
                except Exception as e:
                    logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def _scan_gha_yaml_blocks(self, file_path: str, content: str) -> List[Dict]:
        """Linear O(N) YAML block scanner for GitHub Actions permissions and triggers."""
        findings: List[Dict] = []
        in_perm_block = False
        perm_indent = 0
        in_on_block = False
        on_indent = 0
        in_on_flow = False
        in_block_scalar = False
        scalar_indent = 0

        perm_header_re = re.compile(r'^\s*(?:-\s+)?permissions\s*:(.*)$', re.IGNORECASE)
        on_header_re = re.compile(r'^\s*["\']?on["\']?\s*:(.*)$', re.IGNORECASE)
        block_scalar_re = re.compile(r'^(?:.*:\s*|-\s*)[|>][+-]?\d*\s*$')
        write_all_token_re = re.compile(r'^["\']?write-all["\']?$', re.IGNORECASE)
        prt_inline_re = re.compile(r'(?<![A-Za-z0-9_-])pull_request_target(?![A-Za-z0-9_-])', re.IGNORECASE)
        prt_block_re = re.compile(r'^(?:-\s+)?["\']?pull_request_target["\']?(?:\s*:.*)?$', re.IGNORECASE)

        for line_num, raw_line in enumerate(content.splitlines(), start=1):
            clean = _strip_yaml_comment(raw_line)
            stripped = clean.strip()
            if not stripped:
                continue

            indent = len(clean) - len(clean.lstrip())

            if in_block_scalar:
                if indent <= scalar_indent:
                    in_block_scalar = False
                else:
                    continue

            if in_on_flow:
                if prt_inline_re.search(stripped):
                    findings.append({
                        "file": file_path,
                        "line": line_num,
                        "name": self._GHA_PRT_META["name"],
                        "severity": self._GHA_PRT_META["severity"],
                        "suggestion": self._GHA_PRT_META["suggestion"],
                        "context": raw_line.strip(),
                    })
                if "]" in stripped:
                    in_on_flow = False
                continue

            if in_perm_block:
                if indent <= perm_indent:
                    in_perm_block = False
                else:
                    if write_all_token_re.match(stripped):
                        findings.append({
                            "file": file_path,
                            "line": line_num,
                            "name": self._GHA_WRITE_ALL_META["name"],
                            "severity": self._GHA_WRITE_ALL_META["severity"],
                            "suggestion": self._GHA_WRITE_ALL_META["suggestion"],
                            "context": raw_line.strip(),
                        })
                    continue

            if in_on_block:
                if indent < on_indent or (indent == on_indent and not stripped.startswith("-")):
                    in_on_block = False
                else:
                    if prt_block_re.match(stripped):
                        findings.append({
                            "file": file_path,
                            "line": line_num,
                            "name": self._GHA_PRT_META["name"],
                            "severity": self._GHA_PRT_META["severity"],
                            "suggestion": self._GHA_PRT_META["suggestion"],
                            "context": raw_line.strip(),
                        })
                    if block_scalar_re.match(stripped):
                        in_block_scalar = True
                        scalar_indent = indent
                    continue

            m_perm = perm_header_re.match(clean)
            if m_perm:
                rest = m_perm.group(1).strip()
                if rest:
                    if write_all_token_re.match(rest):
                        findings.append({
                            "file": file_path,
                            "line": line_num,
                            "name": self._GHA_WRITE_ALL_META["name"],
                            "severity": self._GHA_WRITE_ALL_META["severity"],
                            "suggestion": self._GHA_WRITE_ALL_META["suggestion"],
                            "context": raw_line.strip(),
                        })
                else:
                    in_perm_block = True
                    perm_indent = indent
                continue

            m_on = on_header_re.match(clean)
            if m_on:
                rest = m_on.group(1).strip()
                if rest:
                    if prt_inline_re.search(rest):
                        findings.append({
                            "file": file_path,
                            "line": line_num,
                            "name": self._GHA_PRT_META["name"],
                            "severity": self._GHA_PRT_META["severity"],
                            "suggestion": self._GHA_PRT_META["suggestion"],
                            "context": raw_line.strip(),
                        })
                    elif rest.startswith("[") and "]" not in rest:
                        in_on_flow = True
                else:
                    in_on_block = True
                    on_indent = indent
                continue

            if block_scalar_re.match(stripped):
                in_block_scalar = True
                scalar_indent = indent

        return findings

    def scan_file(self, file_path, content):
        findings = []

        path_lower = file_path.replace('\\', '/').lower()
        is_gha = ".github/workflows" in path_lower
        is_gitlab = ".gitlab-ci" in path_lower
        is_fastlane = "fastfile" in path_lower or "matchfile" in path_lower or "appfile" in path_lower

        patterns = []
        if is_gha:
            findings.extend(self._scan_gha_yaml_blocks(file_path, content))
            patterns = self.gha_patterns
        elif is_gitlab:
            patterns = self.gitlab_patterns
        elif is_fastlane:
            patterns = self.mobile_ci_patterns

        line_index = LineIndex(content)
        for p in patterns:
            for match in re.finditer(p['pattern'], content, re.IGNORECASE):
                start_offset = match.start()
                
                # Filter out comments
                line_start = content.rfind('\n', 0, start_offset) + 1
                line_end = content.find('\n', start_offset)
                if line_end == -1:
                    line_end = len(content)
                current_line = content[line_start:line_end].strip()
                if current_line.startswith('#'):
                    continue

                line_num = line_index.line_of(start_offset)
                if p['name'] == 'fastlane_hardcoded_password':
                    key_name = match.group(1)
                    raw_secret = match.group(3)
                    masked = raw_secret[:4] + "*" * (len(raw_secret) - 8) + raw_secret[-4:] if len(raw_secret) > 8 else "****"
                    findings.append({
                        "file": file_path,
                        "line": line_num,
                        "name": p['name'],
                        "severity": p['severity'],
                        "suggestion": p['suggestion'],
                        "context": f'{key_name}: "{masked}"',
                        "_raw_value": raw_secret,
                    })
                    continue

                context_preview = content[max(0, start_offset - 10):min(len(content), match.end() + 10)].replace('\n', ' ')
                
                findings.append({
                    "file": file_path,
                    "line": line_num,
                    "name": p['name'],
                    "severity": p['severity'],
                    "suggestion": p['suggestion'],
                    "context": context_preview.strip()
                })

        # Fastlane match invocation missing git_url
        if is_fastlane:
            m_match = re.search(r'(?m)^\s*match(?:\s*\(|\s+)', content)
            if m_match and not re.search(r'\bgit_url\b', content):
                line_num = line_index.line_of(m_match.start())
                findings.append({
                    "file": file_path,
                    "line": line_num,
                    "name": "fastlane_match_git_url_missing",
                    "severity": "INFO",
                    "suggestion": "Specify git_url explicitly for Fastlane Match using a secure private repository.",
                    "context": content[m_match.start():m_match.start() + 40].splitlines()[0].strip()
                })
                    
        # Critical: check if signing keys are committed (exact basename, excluding .example/.template)
        mobile_keys = {'key.properties', 'googleservice-info.plist', 'google-services.json'}
        filename_lower = os.path.basename(path_lower)
        if filename_lower in mobile_keys:
             findings.append({
                "file": file_path,
                "line": 1,
                "name": "sensitive_mobile_config_found",
                "severity": "HIGH",
                "suggestion": "Mobile signing configs or service descriptors should not be committed to public repositories.",
                "context": "File detected: " + os.path.basename(file_path)
            })

        return findings
