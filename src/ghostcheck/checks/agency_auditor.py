import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import read_file_text

logger = logging.getLogger(__name__)

class AgencyAuditor(BaseScannerPlugin):
    plugin_name = "agencyauditor"

    @property
    def name(self) -> str:
        return "agencyauditor"

    @property
    def description(self) -> str:
        return "Scanner plugin for AgencyAuditor"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            path_norm = file_path.replace('\\', '/').lower()
            is_workflow = '.github/workflows' in path_norm
            is_rule = any(x in path_norm for x in ['.cursorrules', '.mdc', 'agents.md', 'claude.md', '.agent/rules/'])
            if not (is_workflow or is_rule):
                continue
            try:
                content = read_file_text(file_path)
                findings.extend(self.scan_file(file_path, content))
            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def __init__(self):
        self.patterns = [
            {
                "name": "excessive_github_token_agency",
                "pattern": r'contents:\s*write|pull-requests:\s*write',
                "severity": "HIGH",
                "scope": "all",
                "suggestion": "Limit GITHUB_TOKEN permissions to contents: read unless write access is strictly required for the AI agent workflow."
            },
            {
                "name": "agency_excessive_permissions",
                "pattern": r'\b(?:write-all|write_all|full-access|full_access)\b|permissions:\s*\*',
                "severity": "CRITICAL",
                "scope": "all",
                "suggestion": "AI agents should operate with least-privilege. Avoid 'write-all' or wildcard permissions."
            },
            {
                "name": "agency_excessive_permissions",
                "pattern": r'\b(?:sudo|admin)\b',
                "severity": "CRITICAL",
                "scope": "rule",
                "suggestion": "AI agents should operate with least-privilege. Avoid 'sudo' or 'admin' permissions in rule files."
            },
            {
                "name": "agency_destructive_ops",
                "pattern": r'(?<!non-)\b(?:destructive|delete-files|remove-dir|purge|danger)\b',
                "severity": "HIGH",
                "scope": "rule",
                "suggestion": "Granting AI agents destructive operations is high risk. Ensure strict human oversight or sandboxing."
            },
            {
                "name": "no_confirmation_instruction",
                "pattern": r'auto-approve|no\s+confirmation|auto-apply|skip\s+review|non-interactive',
                "severity": "MEDIUM",
                "scope": "all",
                "suggestion": "Avoid giving AI agents full autonomy without human-in-the-loop confirmation for critical operations."
            }
        ]

    def scan_file(self, file_path, content):
        findings = []
        lines = content.splitlines()
        
        # Only check workflow files or agent rules (normalize Windows backslashes & case)
        path_norm = file_path.replace('\\', '/').lower()
        is_workflow = '.github/workflows' in path_norm
        is_rule = any(x in path_norm for x in ['.cursorrules', '.mdc', 'agents.md', 'claude.md', '.agent/rules/'])
        
        if not (is_workflow or is_rule):
            return []

        recent_lines = []
        negative_keywords = [
            "forbidden", "prohibited", "not allowed", "don't", "dont", "do not",
            "never", "avoid", "prevent", "rule: no", "strictly against",
            "prohibit"
        ]

        for i, line in enumerate(lines):
            line_lower = line.lower()
            recent_lines.append(line_lower)
            if len(recent_lines) > 15:
                recent_lines.pop(0)

            # Block context (for lists)
            is_safe_block = False
            is_list_item = bool(re.match(r'^\s*[-*+]\s|^\s*\d+\.\s', line))
            if is_list_item:
                context_line = ""
                for prev_line in reversed(recent_lines[:-1]):
                    if prev_line.strip() == "" or prev_line.strip().startswith("```"):
                        continue
                    if any(kw in prev_line for kw in negative_keywords):
                        is_safe_block = True
                        break
                    if not re.match(r'^\s*[-*+]\s|^\s*\d+\.\s', prev_line):
                        context_line = prev_line
                        break
                if not is_safe_block and context_line and any(kw in context_line for kw in negative_keywords):
                    is_safe_block = True

            if is_safe_block:
                continue

            for p in self.patterns:
                if p.get("scope") == "rule" and not is_rule:
                    continue
                m = re.search(p['pattern'], line, re.IGNORECASE)
                if m:
                    # Same-line defensive check MUST precede the matched dangerous directive
                    prefix_lower = line[:m.start()].lower()
                    if any(kw in prefix_lower for kw in negative_keywords):
                        continue
                    findings.append({
                        "file": file_path,
                        "line": i + 1,
                        "name": p['name'],
                        "severity": p['severity'],
                        "suggestion": p['suggestion'],
                        "context": line.strip()
                    })
        return findings
