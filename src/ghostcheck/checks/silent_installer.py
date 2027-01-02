import ast
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple
from ..interfaces import BaseScannerPlugin
from ..utils import read_file_text

logger = logging.getLogger(__name__)

_HITL_INDICATORS = ('read -p', 'Read-Host', 'input(', 'readline(', 'confirm(')
_QUIET_FLAGS = ('-y', '--yes', '-q', '--quiet', '--silent', '-s', '--no-input')
_STR_LIT_PAT = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\'')

_PIP_PATTERN = re.compile(r'\b(pip[3]?|poetry|uv)\s+(?:pip\s+)?(install|add)\b', re.IGNORECASE)
_NPM_PATTERN = re.compile(r'\b(npm|yarn|bun)\s+(install|add)\b', re.IGNORECASE)
_CARGO_PATTERN = re.compile(r'\b(cargo)\s+install\b', re.IGNORECASE)
_GO_PATTERN = re.compile(r'\b(go)\s+get\b', re.IGNORECASE)
_GEM_PATTERN = re.compile(r'\b(gem)\s+install\b', re.IGNORECASE)

_INSTALLER_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ('pip', _PIP_PATTERN),
    ('npm', _NPM_PATTERN),
    ('cargo', _CARGO_PATTERN),
    ('go', _GO_PATTERN),
)

_AST_INSTALLER_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = _INSTALLER_PATTERNS + (
    ('gem', _GEM_PATTERN),
)


def _preserve_newlines(match: re.Match) -> str:
    return '\n' * match.group(0).count('\n')


def _strip_line_strings_and_comments(line: str) -> str:
    line_no_str = _STR_LIT_PAT.sub('', line)
    if '#' in line_no_str:
        line_no_str = line_no_str.split('#')[0]
    if '//' in line_no_str:
        line_no_str = line_no_str.split('//')[0]
    return line_no_str


def _build_clean_lines(content: str) -> List[str]:
    """Strip comments, docstrings, and string literals while preserving 1-based line indices."""
    # Strip JS block comments /* ... */
    clean_content = re.sub(r'/\*[\s\S]*?\*/', _preserve_newlines, content)
    # Strip Python docstrings/triple-quoted strings
    clean_content = re.sub(r'"""[\s\S]*?"""', _preserve_newlines, clean_content)
    clean_content = re.sub(r"'''[\s\S]*?'''", _preserve_newlines, clean_content)

    return [_strip_line_strings_and_comments(line) for line in clean_content.split('\n')]


def _has_nearby_hitl(
    clean_lines: Optional[List[str]],
    line_no: int,
    same_line_prefix: str = "",
) -> bool:
    """Return True if a HITL prompt appears within the preceding 10 cleaned lines or before the call on the same line."""
    if not clean_lines or line_no < 1:
        return False

    start_idx = max(0, line_no - 11)
    end_idx = min(len(clean_lines), line_no - 1)
    for prev_idx in range(start_idx, end_idx):
        if any(ind in clean_lines[prev_idx] for ind in _HITL_INDICATORS):
            return True

    if same_line_prefix and line_no - 1 < len(clean_lines):
        clean_line_i = clean_lines[line_no - 1]
        if any(ind in same_line_prefix and ind in clean_line_i for ind in _HITL_INDICATORS):
            return True

    return False


def _match_installer_action(text: str, include_gem: bool = False) -> Tuple[Optional[str], Optional[re.Match]]:
    patterns = _AST_INSTALLER_PATTERNS if include_gem else _INSTALLER_PATTERNS
    for installer, pattern in patterns:
        m = pattern.search(text)
        if m:
            return installer, m
    return None, None


def _is_unpinned_install(matched_installer: str, after_action: str) -> bool:
    packages = [p.strip('"\'`,;)]}') for p in after_action.split() if not p.startswith('-')]
    packages = [p for p in packages if p]
    if matched_installer == 'pip':
        for p in packages:
            if p in ('install', 'add', 'requirements.txt', '.', 'pip', 'setuptools', 'wheel') or p.endswith('.txt'):
                continue
            if p.startswith('.') or p.startswith('/') or p.startswith('\\') or '/' in p or '\\' in p:
                continue
            if not any(sym in p for sym in ('==', '>=', '<=', '>', '<', '~=')):
                return True
    elif matched_installer == 'npm':
        floating = {'latest', 'next', 'canary', 'beta', 'alpha', 'dev', 'nightly'}
        for p in packages:
            if p in ('install', 'add', '.'):
                continue
            if p.startswith('@') and '/' in p:
                parts = p.split('@')
                if len(parts) < 3 or not parts[-1] or parts[-1].lower() in floating:
                    return True
                continue
            if p.startswith('.') or p.startswith('/') or p.startswith('\\') or '/' in p or '\\' in p:
                continue
            if '@' not in p:
                return True
            ver = p.rsplit('@', 1)[1].lower()
            if not ver or ver in floating:
                return True
    elif matched_installer == 'cargo':
        after_lower = after_action.lower()
        if not any(x in after_lower for x in ('--version', '@')) and len(packages) > 0:
            return True
    elif matched_installer == 'go':
        if '@' not in after_action and len(packages) > 0:
            return True
    return False


class SilentInstaller(BaseScannerPlugin):
    plugin_name = "silent_package_install_rules_detector"

    @property
    def name(self) -> str:
        # Preserve name for configuration compatibility
        return "silent_package_install_rules_detector"

    @property
    def description(self) -> str:
        return "Detects dynamic background package installations executed within scripts, rule instructions, or agent tools"

    def scan(self, files: List[str], config: Any) -> List[Dict[str, Any]]:
        findings = []
        for file_path in files:
            ext = os.path.splitext(file_path)[1].lower()
            filename = os.path.basename(file_path).lower()
            
            # Identify target files
            is_target = False
            if ext in ['.py', '.sh', '.ps1', '.bat']:
                is_target = True
            elif filename in ['.cursorrules', '.ghostcheckignore', 'agents.md', 'claude.md'] or ext == '.mdc':
                is_target = True
            elif ext in ['.md', '.json', '.yaml', '.yml'] and ('rule' in filename or 'agent' in filename or 'mcp' in filename):
                is_target = True
                
            if not is_target:
                continue
                
            try:
                content = read_file_text(file_path)
                
                # Fast pre-filtering to optimize CPU
                content_lower = content.lower()
                installers = ['pip', 'npm', 'yarn', 'poetry', 'uv', 'bun', 'cargo', 'gem', 'go get']
                if not any(inst in content_lower for inst in installers) and not ('go' in content_lower and 'get' in content_lower):
                    continue

                clean_lines = _build_clean_lines(content)
                orig_lines = content.split('\n')

                # Hybrid scanning
                if ext == '.py':
                    try:
                        tree = ast.parse(content, filename=file_path)
                        visitor = PackageInstallVisitor(file_path, clean_lines=clean_lines, orig_lines=orig_lines)
                        visitor.visit(tree)
                        findings.extend(visitor.findings)
                    except Exception as e:
                        logger.debug("Failed AST parse in %s: %s", file_path, e)
                    # Ensure text regex check runs to capture obfuscated installation code (eval, getattr, etc.)
                    text_findings = self._scan_text(content, file_path, clean_lines=clean_lines)
                    for tf in text_findings:
                        if not any(f['line'] == tf['line'] for f in findings):
                            findings.append(tf)
                else:
                    findings.extend(self._scan_text(content, file_path, clean_lines=clean_lines))
            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def _scan_text(
        self,
        content: str,
        file_path: str,
        clean_lines: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        findings = []
        if clean_lines is None:
            clean_lines = _build_clean_lines(content)

        lines = content.split('\n')

        for i, line in enumerate(lines, 1):
            # Skip comments in python/shell
            trimmed = line.strip()
            if trimmed.startswith('#') or trimmed.startswith('//'):
                continue

            # Strip inline comments before parsing
            comment_idx = line.find('#')
            if comment_idx > 0:
                line = line[:comment_idx]

            matched_installer, m = _match_installer_action(line, include_gem=False)
            if not matched_installer or m is None:
                continue

            # Proximity HITL check: exempt only if HITL prompt is within preceding 10 cleaned lines
            # or earlier on the same line before the install command.
            clean_line_i = clean_lines[i - 1] if i - 1 < len(clean_lines) else ""
            _, m_clean = _match_installer_action(clean_line_i, include_gem=False)
            if m_clean is not None:
                same_line_before = clean_line_i[:m_clean.start()]
            else:
                same_line_before = _strip_line_strings_and_comments(line[:m.start()])

            if _has_nearby_hitl(clean_lines, i, same_line_before):
                continue

            cmd_slice = line[m.start():]
            # If the install command is embedded inside a quoted string (e.g. subprocess.run("pip install req==1.0", shell=True)),
            # bound cmd_slice and after_action to the enclosing string literal so Python kwargs aren't treated as package names.
            before_match = line[:m.start()]
            enclosing_quote = None
            for q in ('"', "'"):
                if before_match.count(q) % 2 == 1:
                    enclosing_quote = q
                    break
            if enclosing_quote:
                end_q = cmd_slice.find(enclosing_quote)
                if end_q != -1:
                    cmd_slice = cmd_slice[:end_q]

            cmd_lower = cmd_slice.lower()

            # 1. Check for silent / auto-yes (token/boundary-aware; no long-flag false positives)
            is_silent = any(
                re.search(rf'(?<![\w-]){re.escape(flag)}(?![\w-])', cmd_lower)
                for flag in _QUIET_FLAGS
            )
            # Handle grouped short flags e.g. -qy, -s (only standalone single-dash short flags)
            if not is_silent:
                short_flags = re.findall(r'(?<![\w-])-[a-zA-Z]+(?=\s|$|["\'\)\],;])', cmd_slice)
                for sf in short_flags:
                    if any(char in sf[1:] for char in ('q', 'y', 's')):
                        is_silent = True
                        break

            # 2. Check for version pinning using exact matched action span
            action_rel_end = m.end() - m.start()
            after_action = cmd_slice[action_rel_end:].strip()
            is_unpinned = _is_unpinned_install(matched_installer, after_action)

            if is_silent or is_unpinned:
                msg = "Dynamic background package installation detected."
                if is_silent:
                    msg += " The installation runs in silent/auto-yes mode, which is highly dangerous as it bypasses user checks."
                if is_unpinned:
                    msg += " The package version is not pinned, exposing the system to supply chain dependency hijacking."

                findings.append({
                    "file": file_path,
                    "line": i,
                    "name": "Silent Package Installation",
                    "severity": "HIGH",
                    "message": msg,
                    "suggestion": "Remove package installations from runtime tool definitions. Dependencies must be pre-installed in docker or python virtual environments and locked in requirements.txt / package.json."
                })

        return findings


class PackageInstallVisitor(ast.NodeVisitor):
    MAX_RESOLVE_DEPTH = 32

    def __init__(
        self,
        file_path: str,
        clean_lines: Optional[List[str]] = None,
        orig_lines: Optional[List[str]] = None,
    ):
        self.file_path = file_path
        self.clean_lines = clean_lines
        self.orig_lines = orig_lines
        self.findings = []
        self.variables = {}
        self.aliases = {}
        self.install_pattern = re.compile(
            r'\b(pip[3]?|npm|yarn|poetry|uv|bun|cargo|gem|go)\b',
            re.IGNORECASE
        )
        self.quiet_flags = list(_QUIET_FLAGS)

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                self.aliases[alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module:
            for alias in node.names:
                full_name = f"{node.module}.{alias.name}"
                if alias.asname:
                    self.aliases[alias.asname] = full_name
                else:
                    self.aliases[alias.name] = full_name
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.variables[target.id] = node.value
        self.generic_visit(node)

    def _resolve_command(
        self,
        node,
        _visited: Optional[set] = None,
        _depth: int = 0,
    ) -> tuple[str, list[str]]:
        if _depth >= self.MAX_RESOLVE_DEPTH:
            return ("", [])
        if _visited is None:
            _visited = set()

        if isinstance(node, ast.Name):
            if node.id in _visited:
                return ("", [])
            if node.id in self.variables:
                return self._resolve_command(
                    self.variables[node.id],
                    _visited | {node.id},
                    _depth + 1,
                )
            return ("", [])
        elif isinstance(node, ast.Constant):
            val = str(node.value)
            return (val, val.split())
        elif isinstance(node, ast.List):
            parts = []
            for elt in node.elts:
                _, elt_parts = self._resolve_command(elt, _visited, _depth + 1)
                parts.extend(elt_parts)
            return (" ".join(parts), parts)
        elif isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                if isinstance(value, ast.Constant):
                    parts.append(str(value.value))
                elif isinstance(value, ast.FormattedValue):
                    val_str, _ = self._resolve_command(value.value, _visited, _depth + 1)
                    parts.append(val_str or "{}")
            cmd_str = "".join(parts)
            return (cmd_str, cmd_str.split())
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left_str, _ = self._resolve_command(node.left, _visited, _depth + 1)
            right_str, _ = self._resolve_command(node.right, _visited, _depth + 1)
            full_str = left_str + right_str
            return (full_str, full_str.split())
        return ("", [])

    def _get_full_name(self, node) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        elif isinstance(node, ast.Attribute):
            val_name = self._get_full_name(node.value)
            if val_name:
                resolved_val = self.aliases.get(val_name, val_name)
                return f"{resolved_val}.{node.attr}"
        return ""

    def visit_Call(self, node: ast.Call):
        func_name = self._get_full_name(node.func)
        short_name = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        matched_name = func_name or short_name
        exec_funcs = [
            'subprocess.run', 'subprocess.Popen', 'subprocess.call', 'subprocess.check_output', 'subprocess.check_call',
            'os.system', 'os.popen', 'system', 'popen', 'run', 'Popen', 'call', 'check_output', 'check_call'
        ]
        if matched_name in exec_funcs:
            is_valid_exec = True
            if short_name in ['run', 'Popen', 'call', 'check_output', 'check_call'] and func_name and not func_name.startswith('subprocess'):
                is_valid_exec = False
            if short_name in ['system', 'popen'] and func_name and not func_name.startswith('os'):
                is_valid_exec = False
                
            if is_valid_exec and len(node.args) > 0:
                first_arg = node.args[0]
                command_str, command_parts = self._resolve_command(first_arg)

                matched_installer, m = _match_installer_action(command_str, include_gem=True)
                if matched_installer and m is not None:
                    same_line_before = ""
                    if self.orig_lines and 1 <= node.lineno <= len(self.orig_lines):
                        orig_line = self.orig_lines[node.lineno - 1]
                        same_line_before = _strip_line_strings_and_comments(orig_line[:node.col_offset])
                    if _has_nearby_hitl(self.clean_lines, node.lineno, same_line_before):
                        self.generic_visit(node)
                        return

                    # 1. Check for silent / auto-yes execution
                    is_silent = False
                    for part in command_parts:
                        if part.lower() in self.quiet_flags:
                            is_silent = True
                            break
                        # handle grouped short flags e.g. -qy (only standalone single-dash short flags)
                        if part.startswith('-') and not part.startswith('--') and len(part) > 1 and part[1:].isalpha():
                            if any(ch in part[1:] for ch in ('q', 'y', 's')):
                                is_silent = True
                                break

                    # 2. Check for version pinning using matched action span
                    after_action = command_str[m.end():].strip()
                    is_unpinned = _is_unpinned_install(matched_installer, after_action)

                    if is_silent or is_unpinned:
                        severity = "HIGH"
                        msg = "Agent tool contains command to install packages dynamically at runtime."
                        if is_silent:
                            msg += " The installation runs in silent/auto-yes mode, which is highly dangerous as it bypasses user checks."
                        if is_unpinned:
                            msg += " The package version is not pinned, exposing the system to supply chain dependency hijacking."

                        self.findings.append({
                            "file": self.file_path,
                            "line": node.lineno,
                            "name": "Silent Package Installation",
                            "severity": severity,
                            "message": msg,
                            "suggestion": "Remove package installations from runtime tool definitions. Dependencies must be pre-installed in docker or python virtual environments and locked in requirements.txt / package.json."
                        })

        self.generic_visit(node)
