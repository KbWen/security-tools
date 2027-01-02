import re
import os
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import read_file_text
from .secrets import _get_secret_value_part, _is_placeholder_value, _is_likely_generic_false_positive

logger = logging.getLogger(__name__)


def _get_esprima():
    if "esprima" in globals():
        return globals()["esprima"]
    try:
        import esprima as _esp
        globals()["esprima"] = _esp
        return _esp
    except ImportError:
        globals()["esprima"] = None
        return None


def __getattr__(name):
    if name == "esprima":
        return _get_esprima()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

class JsAstSecretChecker(BaseScannerPlugin):
    plugin_name = "jsastsecretchecker"

    @property
    def name(self) -> str:
        return "jsastsecretchecker"

    @property
    def description(self) -> str:
        return "Scanner plugin for JsAstSecretChecker"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            if not file_path or not isinstance(file_path, str):
                continue
            ext = os.path.splitext(file_path)[1].lower()
            # JSON files are scanned directly by SecretScanner; avoid redundant esprima fallback overhead
            if ext not in ('.js', '.jsx', '.ts', '.tsx', '.html', '.vue', '.svelte'):
                continue
            try:
                content = read_file_text(file_path, max_bytes=10 * 1024 * 1024)
                findings.extend(self.scan_file(file_path, content))
            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    """
    AST-based secret scanner for JavaScript/TypeScript using esprima.
    Detects secrets in template literals and string concatenations.
    """
    MAX_RECURSION_DEPTH = 50

    def __init__(self, patterns):
        self.patterns = patterns
        self._compiled_patterns = []
        for p in (patterns or []):
            try:
                self._compiled_patterns.append((p, re.compile(p['pattern'])))
            except re.error as e:
                logger.debug("Failed compiling JS AST pattern %s: %s", p.get('name'), e)

    def scan_file(self, file_path, content):
        findings = []
        esp = _get_esprima()
        if esp is None:
            return self._fallback_text_scan(file_path, content)
        
        try:
            try:
                tree = esp.parseModule(content, loc=True)
            except Exception:
                tree = esp.parseScript(content, loc=True)
        except Exception:
            return self._fallback_text_scan(file_path, content)

        self._walk_and_check(tree, file_path, findings)
        return findings

    def _fallback_text_scan(self, file_path, content):
        findings = []
        if not content or not self.patterns:
            return findings
        lines = content.splitlines()
        for idx, line in enumerate(lines, 1):
            self._check_string(line, idx, file_path, findings, is_ast=False)
        return findings

    def _walk_and_check(self, node, file_path, findings, depth=0):
        if not node or depth > self.MAX_RECURSION_DEPTH:
            return

        # Handle different node structures from esprima
        if hasattr(node, 'type'):
            # 1. Template Literals: `sk-${'proj-' + 'part'}`
            if node.type == 'TemplateLiteral':
                full_text = ""
                checked_parts = set()
                quasis = getattr(node, 'quasis', []) or []
                expressions = getattr(node, 'expressions', []) or []
                for idx, quasi in enumerate(quasis):
                    part = quasi.value.cooked or ""
                    full_text += part
                    if part and part not in checked_parts:
                        self._check_string(part, node.loc.start.line, file_path, findings, is_ast=True)
                        checked_parts.add(part)
                    if idx < len(expressions):
                        expr_val = self._get_literal_val(expressions[idx], depth + 1)
                        if expr_val:
                            full_text += expr_val
                if full_text and full_text not in checked_parts:
                    self._check_string(full_text, node.loc.start.line, file_path, findings, is_ast=True)

            # 2. Binary Expressions (Concatenation): 'sk-' + 'part'
            elif node.type == 'BinaryExpression' and node.operator == '+':
                resolved = self._resolve_binop(node)
                if resolved:
                    self._check_string(resolved, node.loc.start.line, file_path, findings, is_ast=True)

            # 3. Simple Literals
            elif node.type == 'Literal' and isinstance(node.value, str):
                self._check_string(node.value, node.loc.start.line, file_path, findings)

            # Recursive walk for children
            esp = _get_esprima()
            node_cls = esp.nodes.Node if esp is not None else ()
            if isinstance(node, (dict, list)) or (node_cls and isinstance(node, node_cls)):
                items = []
                if node_cls and isinstance(node, node_cls):
                    # For esprima nodes, we iterate over attributes
                    items = node.__dict__.items()
                elif isinstance(node, dict):
                    items = node.items()
                elif isinstance(node, list):
                    for item in node:
                        self._walk_and_check(item, file_path, findings, depth + 1)
                    return

                for key, value in items:
                    if isinstance(value, list):
                        for item in value:
                            self._walk_and_check(item, file_path, findings, depth + 1)
                    elif isinstance(value, dict) or (node_cls and isinstance(value, node_cls)):
                        self._walk_and_check(value, file_path, findings, depth + 1)

    def _resolve_binop(self, node, depth=0):
        if depth > self.MAX_RECURSION_DEPTH:
            return ""
        
        left_val = self._get_literal_val(node.left, depth + 1)
        right_val = self._get_literal_val(node.right, depth + 1)
        
        return (left_val or "") + (right_val or "")

    def _get_literal_val(self, node, depth):
        if not hasattr(node, 'type'):
            return ""
        if node.type == 'Literal':
            return str(node.value) if node.value is not None else ""
        if node.type == 'BinaryExpression' and node.operator == '+':
            return self._resolve_binop(node, depth)
        return ""

    def _check_string(self, value, line_no, file_path, findings, is_ast=False):
        if not value or len(value) < 8:
            return
        for p, compiled in self._compiled_patterns:
            try:
                match = compiled.search(value)
                if match:
                    val = match.group(0)
                    secret_val = _get_secret_value_part(val)
                    if _is_placeholder_value(secret_val):
                        continue
                    if p['name'] == "Generic Secret Key" and _is_likely_generic_false_positive(secret_val):
                        continue
                    masked = val[:4] + "*" * (len(val) - 8) + val[-4:] if len(val) > 8 else "****"
                    
                    findings.append({
                        "file": file_path,
                        "line": line_no,
                        "pattern_name": f"{p['name']}{' (JS AST)' if is_ast else ''}",
                        "severity": p['severity'],
                        "value_preview": masked,
                        "_raw_value": secret_val or val,
                        "suggestion": p.get('remediation', "Rotate or revoke this secret.")
                    })
            except Exception as e:
                logger.debug("Failed matching pattern %s against string in %s: %s", p.get('name'), file_path, e)
                continue
