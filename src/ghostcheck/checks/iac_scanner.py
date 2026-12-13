import re
import os
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin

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


class IaCScanner(BaseScannerPlugin):
    _K8S_SECRET_META = {
        "name": "hardcoded_secret_in_yaml",
        "severity": "HIGH",
        "suggestion": "Use External Secrets or sealed secrets instead of committing raw stringData to Git.",
    }

    def __init__(self):
        # Terraform patterns
        self.tf_patterns = [
            {
                "name": "hardcoded_aws_creds",
                "pattern": r'(access_key|secret_key)\s*=\s*["\'][^"\']+["\']',
                "severity": "CRITICAL",
                "suggestion": "Use environment variables or AWS profiles instead of hardcoding credentials in provider blocks."
            },
            {
                "name": "overly_permissive_security_group",
                "pattern": r'cidr_blocks\s*=\s*\[[^\]]*["\']0\.0\.0\.0/0["\'][^\]]*\]',
                "severity": "HIGH",
                "suggestion": "Restrict CIDR blocks to specific trusted IPs instead of allowing all (0.0.0.0/0)."
            },
            {
                "name": "unencrypted_s3_bucket",
                "pattern": r'resource\s+"aws_s3_bucket"\s+"[^"]+"\s*\{([^}]*)\}',
                "severity": "LOW",
                "suggestion": "Ensure server_side_encryption_configuration is enabled for S3 buckets."
            },
            {
                "name": "terraform_state_not_ignored",
                "pattern": r'\.tfstate',
                "severity": "CRITICAL",
                "suggestion": "Ensure .tfstate files are added to .gitignore to prevent leaking state data."
            }
        ]
        
        # Kubernetes single-line patterns (hardcoded_secret_in_yaml uses document-scoped block scanning)
        self.k8s_patterns = [
            {
                "name": "privileged_container",
                "pattern": r'privileged:\s*true',
                "severity": "HIGH",
                "suggestion": "Avoid using privileged: true unless absolutely necessary for the container functionality."
            },
            {
                "name": "host_network_enabled",
                "pattern": r'hostNetwork:\s*true',
                "severity": "MEDIUM",
                "suggestion": "Host network sharing can lead to breakout attacks. Use standard networking unless required."
            },
        ]

    @property
    def name(self) -> str:
        return "iac_scanner"

    @property
    def description(self) -> str:
        return "Scans Infrastructure as Code files (Terraform, Kubernetes YAML) for misconfigurations."

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            filename = file_path.replace('\\', '/').split('/')[-1]
            if any(filename.lower().endswith(ext) for ext in ['.tf', '.yaml', '.yml', '.tfstate', '.tfstate.backup']):
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    findings.extend(self.scan_file(file_path, content))
                except Exception as e:
                    logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def _scan_k8s_secrets(self, file_path: str, content: str) -> List[Dict]:
        """Split multi-document YAML on '---' boundaries and scan Secret stringData linearly."""
        findings: List[Dict] = []
        docs: List[List[tuple]] = []
        current_doc: List[tuple] = []

        for line_num, raw_line in enumerate(content.splitlines(), start=1):
            if re.match(r'^\s*---\s*$', raw_line):
                if current_doc:
                    docs.append(current_doc)
                    current_doc = []
                continue
            current_doc.append((line_num, raw_line))
        if current_doc:
            docs.append(current_doc)

        secret_kind_re = re.compile(r'^\s*kind\s*:\s*["\']?Secret\b["\']?\s*$', re.IGNORECASE)
        string_data_re = re.compile(r'^\s*stringData\s*:(.*)$', re.IGNORECASE)
        kv_re = re.compile(r'^([A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')\s*:\s*(.*)$')
        empty_vals = {'""', "''", 'null', '~', '{}', '[]'}
        block_scalar_markers = {'|', '>', '|-', '>-', '|+', '>+'}

        for doc in docs:
            has_secret_kind = any(
                secret_kind_re.match(_strip_yaml_comment(raw).strip())
                for _, raw in doc
                if _strip_yaml_comment(raw).strip()
            )
            if not has_secret_kind:
                continue

            in_string_data = False
            string_data_indent = 0
            in_scalar = False
            scalar_indent = 0

            for line_num, raw_line in doc:
                clean = _strip_yaml_comment(raw_line)
                stripped = clean.strip()
                if not stripped:
                    continue
                indent = len(clean) - len(clean.lstrip())

                if in_scalar:
                    if indent <= scalar_indent:
                        in_scalar = False
                    else:
                        continue

                if in_string_data:
                    if indent <= string_data_indent:
                        in_string_data = False
                    else:
                        m_kv = kv_re.match(stripped)
                        if m_kv:
                            val = m_kv.group(2).strip()
                            if val and val.lower() not in empty_vals:
                                findings.append({
                                    "file": file_path,
                                    "line": line_num,
                                    "name": self._K8S_SECRET_META["name"],
                                    "severity": self._K8S_SECRET_META["severity"],
                                    "suggestion": self._K8S_SECRET_META["suggestion"],
                                    "context": raw_line.strip()[:60],
                                })
                                if val in block_scalar_markers:
                                    in_scalar = True
                                    scalar_indent = indent
                        continue

                m_sd = string_data_re.match(clean)
                if m_sd:
                    rest = m_sd.group(1).strip()
                    if not rest:
                        in_string_data = True
                        string_data_indent = indent
                    elif rest.startswith("{") and rest.endswith("}"):
                        inner = rest[1:-1].strip()
                        if inner and re.search(r':\s*["\'][^"\']+["\']', inner):
                            findings.append({
                                "file": file_path,
                                "line": line_num,
                                "name": self._K8S_SECRET_META["name"],
                                "severity": self._K8S_SECRET_META["severity"],
                                "suggestion": self._K8S_SECRET_META["suggestion"],
                                "context": raw_line.strip()[:60],
                            })

        return findings

    def scan_file(self, file_path, content):
        findings = []

        path_lower = file_path.lower()
        is_tf = path_lower.endswith('.tf')
        is_yaml = path_lower.endswith('.yaml') or path_lower.endswith('.yml')

        if is_tf:
            for p in self.tf_patterns:
                for match in re.finditer(p['pattern'], content, re.IGNORECASE | re.DOTALL):
                    if p['name'] == "unencrypted_s3_bucket":
                        block_content = match.group(1)
                        if "server_side_encryption_configuration" in block_content:
                            continue

                    start_offset = match.start()
                    line_idx = content.count('\n', 0, start_offset)
                    context_preview = content[max(0, start_offset):min(len(content), match.end())][:60].replace('\n', ' ')

                    findings.append({
                        "file": file_path,
                        "line": line_idx + 1,
                        "name": p['name'],
                        "severity": p['severity'],
                        "suggestion": p['suggestion'],
                        "context": context_preview.strip()
                    })
        elif is_yaml:
            for p in self.k8s_patterns:
                for match in re.finditer(p['pattern'], content, re.IGNORECASE):
                    start_offset = match.start()
                    line_start = content.rfind('\n', 0, start_offset) + 1
                    line_end = content.find('\n', start_offset)
                    if line_end == -1:
                        line_end = len(content)
                    if content[line_start:line_end].lstrip().startswith('#'):
                        continue
                    line_idx = content.count('\n', 0, start_offset)
                    context_preview = content[max(0, start_offset):min(len(content), match.end())][:60].replace('\n', ' ')

                    findings.append({
                        "file": file_path,
                        "line": line_idx + 1,
                        "name": p['name'],
                        "severity": p['severity'],
                        "suggestion": p['suggestion'],
                        "context": context_preview.strip()
                    })
            findings.extend(self._scan_k8s_secrets(file_path, content))
        
        # Special check: prevent committing tfstate
        if ".tfstate" in file_path.lower() and not file_path.lower().endswith(".gitignore"):
             findings.append({
                "file": file_path,
                "line": 1,
                "name": "terraform_state_file_found",
                "severity": "CRITICAL",
                "suggestion": "Terraform state files contained sensitive data. Do NOT commit them to version control.",
                "context": "File detected: " + os.path.basename(file_path)
            })

        return findings
