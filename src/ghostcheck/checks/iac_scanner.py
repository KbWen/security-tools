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


class IaCScanner(BaseScannerPlugin):
    plugin_name = "iac_scanner"
    _K8S_SECRET_META = {
        "name": "hardcoded_secret_in_yaml",
        "severity": "HIGH",
        "suggestion": "Use External Secrets or sealed secrets instead of committing raw stringData to Git.",
    }

    def __init__(self):
        # Terraform patterns (actual .tfstate files are caught via terraform_state_file_found;
        # S3 bucket blocks use brace-balanced parsing below)
        self.tf_patterns = [
            {
                "name": "hardcoded_aws_creds",
                "pattern": r'(access_key|secret_key)\s*=\s*(["\'])([^"\'\r\n]+)\2',
                "severity": "CRITICAL",
                "suggestion": "Use environment variables or AWS profiles instead of hardcoding credentials in provider blocks."
            },
            {
                "name": "overly_permissive_security_group",
                "pattern": r'cidr_blocks\s*=\s*\[[^\]]*["\']0\.0\.0\.0/0["\'][^\]]*\]',
                "severity": "HIGH",
                "suggestion": "Restrict CIDR blocks to specific trusted IPs instead of allowing all (0.0.0.0/0)."
            },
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
                    content = read_file_text(file_path)
                    findings.extend(self.scan_file(file_path, content))
                except Exception as e:
                    logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    @staticmethod
    def _mask_secret(val: str) -> str:
        s = str(val).strip().strip("'\"")
        return s[:4] + "*" * (len(s) - 8) + s[-4:] if len(s) > 8 else "****"

    def _scan_k8s_secrets(self, file_path: str, content: str) -> List[Dict]:
        """Split multi-document YAML on '---' boundaries and scan Secret stringData/data linearly."""
        findings: List[Dict] = []
        docs: List[List[tuple]] = []
        current_doc: List[tuple] = []

        for line_num, raw_line in enumerate(content.splitlines(), start=1):
            if re.match(r'^\s*---(?:\s*#.*)?\s*$', raw_line):
                if current_doc:
                    docs.append(current_doc)
                    current_doc = []
                continue
            current_doc.append((line_num, raw_line))
        if current_doc:
            docs.append(current_doc)

        secret_kind_re = re.compile(r'^\s*kind\s*:\s*["\']?Secret\b["\']?\s*$', re.IGNORECASE)
        secret_data_re = re.compile(r'^\s*(?:stringData|data)\s*:(.*)$', re.IGNORECASE)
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
                            k_name = m_kv.group(1).strip()
                            val = m_kv.group(2).strip()
                            if val and val.lower() not in empty_vals:
                                raw_unquoted = val.strip("'\"")
                                masked = self._mask_secret(raw_unquoted) if val not in block_scalar_markers else val
                                findings.append({
                                    "file": file_path,
                                    "line": line_num,
                                    "name": self._K8S_SECRET_META["name"],
                                    "severity": self._K8S_SECRET_META["severity"],
                                    "suggestion": self._K8S_SECRET_META["suggestion"],
                                    "context": f"{k_name}: {masked}"[:60],
                                })
                                if val in block_scalar_markers:
                                    in_scalar = True
                                    scalar_indent = indent
                        continue

                m_sd = secret_data_re.match(clean)
                if m_sd:
                    rest = m_sd.group(1).strip()
                    if not rest:
                        in_string_data = True
                        string_data_indent = indent
                    elif rest.startswith("{") and rest.endswith("}"):
                        inner = rest[1:-1].strip()
                        m_flow = re.search(r'([A-Za-z0-9_.-]+)\s*:\s*["\']?([^,}\s"\']+)["\']?', inner)
                        if inner and m_flow and m_flow.group(2).lower() not in empty_vals:
                            raw_flow = m_flow.group(2)
                            findings.append({
                                "file": file_path,
                                "line": line_num,
                                "name": self._K8S_SECRET_META["name"],
                                "severity": self._K8S_SECRET_META["severity"],
                                "suggestion": self._K8S_SECRET_META["suggestion"],
                                "context": f"{m_flow.group(1)}: {self._mask_secret(raw_flow)}"[:60],
                            })

        return findings

    def _scan_tf_s3_buckets(self, file_path: str, content: str) -> List[Dict]:
        """Brace-balanced O(N) scanner for aws_s3_bucket blocks (handles nested tags/lifecycle blocks)."""
        findings: List[Dict] = []
        s3_header_re = re.compile(r'resource\s+"aws_s3_bucket"\s+"([^"]+)"\s*\{', re.IGNORECASE)
        for m in s3_header_re.finditer(content):
            # Ignore commented lines
            line_start = content.rfind('\n', 0, m.start()) + 1
            if content[line_start:m.start()].lstrip().startswith(('#', '//')):
                continue
            depth = 1
            idx = m.end()
            n = len(content)
            while idx < n and depth > 0:
                ch = content[idx]
                if ch == '{':
                    depth += 1
                elif ch == '}':
                    depth -= 1
                idx += 1
            block_content = content[m.end():idx - 1] if depth == 0 else content[m.end():]
            if "server_side_encryption_configuration" not in block_content:
                line_num = LineIndex(content).line_of(m.start())
                findings.append({
                    "file": file_path,
                    "line": line_num,
                    "name": "unencrypted_s3_bucket",
                    "severity": "LOW",
                    "suggestion": "Ensure server_side_encryption_configuration is enabled for S3 buckets.",
                    "context": content[m.start():m.end()][:60].replace('\n', ' ').strip(),
                })
        return findings

    def scan_file(self, file_path, content):
        findings = []

        path_lower = file_path.lower()
        is_tf = path_lower.endswith('.tf')
        is_yaml = path_lower.endswith('.yaml') or path_lower.endswith('.yml')
        line_index = LineIndex(content) if (is_tf or is_yaml) else None

        if is_tf:
            for p in self.tf_patterns:
                for match in re.finditer(p['pattern'], content, re.IGNORECASE | re.DOTALL):
                    start_offset = match.start()
                    line_start = content.rfind('\n', 0, start_offset) + 1
                    line_prefix = content[line_start:start_offset].lstrip()
                    if line_prefix.startswith(('#', '//')):
                        continue

                    line_num = line_index.line_of(start_offset)
                    if p['name'] == "hardcoded_aws_creds":
                        key_name = match.group(1)
                        raw_val = match.group(3).strip()
                        if raw_val.startswith("${") or raw_val.startswith("var."):
                            continue
                        masked = self._mask_secret(raw_val)
                        findings.append({
                            "file": file_path,
                            "line": line_num,
                            "name": p['name'],
                            "severity": p['severity'],
                            "suggestion": p['suggestion'],
                            "context": f'{key_name} = "{masked}"',
                            "_raw_value": raw_val,
                        })
                        continue

                    context_preview = content[max(0, start_offset):min(len(content), match.end())][:60].replace('\n', ' ')
                    findings.append({
                        "file": file_path,
                        "line": line_num,
                        "name": p['name'],
                        "severity": p['severity'],
                        "suggestion": p['suggestion'],
                        "context": context_preview.strip()
                    })
            findings.extend(self._scan_tf_s3_buckets(file_path, content))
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
                    line_num = line_index.line_of(start_offset)
                    context_preview = content[max(0, start_offset):min(len(content), match.end())][:60].replace('\n', ' ')

                    findings.append({
                        "file": file_path,
                        "line": line_num,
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
