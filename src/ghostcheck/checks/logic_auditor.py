import os
import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text, strip_comments_preserving_strings

logger = logging.getLogger(__name__)

class LogicAuditor(BaseScannerPlugin):
    plugin_name = "logicauditor"

    @property
    def name(self) -> str:
        return "logicauditor"

    @property
    def description(self) -> str:
        return "Scanner plugin for LogicAuditor"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        allowed_exts = (
            '.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.vue', '.svelte',
            '.go', '.java', '.kt', '.dart', '.swift', '.php', '.rb', '.cs',
            '.cpp', '.c', '.h', '.yaml', '.yml', '.toml', '.ini', '.conf',
            '.cfg', '.sh', '.bash', '.ps1', '.json'
        )
        for file_path in files:
            if not file_path.lower().endswith(allowed_exts):
                continue
            try:
                content = read_file_text(file_path)
                findings.extend(self.scan_file(file_path, content))
            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    """
    Scans for potential business logic vulnerabilities, specifically 
    around subscription-bypass, inadequate authorization checks, and 
    hardcoded admin defaults.
    """
    def __init__(self):
        # Compiled patterns designed to prevent ReDoS (limit backtracking length with range)
        # and enforce word boundaries to avoid false positives on profile/props/is_production/submit
        self.logic_patterns = [
            {
                "name": "potential_logic_bypass",
                "pattern": re.compile(
                    r'\bif\s*\(?[^\n;{]{0,120}?\b(is_?premium|is_?pro|is_?subscribed|has_?subscription|vip_?level|is_?admin|is_?debug|debug_?mode|is_?dev|is_?test)\b',
                    re.IGNORECASE
                ),
                "severity": "MEDIUM",
                "suggestion": "Detected sensitive logic check (subscription, admin, or debug mode). Ensure this is reinforced by server-side authorization and NOT easily bypassable via client-side state manipulation."
            },
            {
                "name": "hardcoded_identity_bypass",
                "pattern": re.compile(
                    r'\bif\s*\(?[^\n;{]{0,120}?\b(user_?id|email|username|user\.id|req\.id|account\.id)\b[^\n;{]{0,60}?(===|==|!==|!=|\bin\b)\s*[\(\[]?\s*["\']([^"\']+)["\']',
                    re.IGNORECASE
                ),
                "severity": "HIGH",
                "suggestion": "Detected hardcoded identity comparison. This is a common pattern for 'backdoor' admin access. Use role-based access control (RBAC) instead."
            },
            {
                "name": "client_side_only_entitlement",
                "pattern": re.compile(
                    r'\b(localStorage|sessionStorage|document\.cookie)\b[^\n;]{0,120}?\b(plan|tier|user_tier|subscription_tier|subscription|license|premium|is_?pro|pro_?plan|pro|entitlement)\b',
                    re.IGNORECASE
                ),
                "severity": "HIGH",
                "suggestion": "Storing or reading entitlement/subscription data directly from client-side storage is high-risk. Users can manipulate these values to bypass paywalls. Use signed JWTs or server-side session checks."
            }
        ]

    def _clean_comments(self, content: str, file_path: str) -> str:
        return strip_comments_preserving_strings(content, file_path)

    def scan_file(self, file_path, content):
        findings = []
        
        path_lower = file_path.lower().replace('\\', '/')
        # Mobile/frontend heuristic: exclude backend /lib/ directories to prevent server-side FPs
        is_client_side = any(path_lower.endswith(ext) for ext in ['.jsx', '.tsx', '.vue', '.svelte', '.dart', '.swift', '.kt']) or \
                         any(folder in path_lower for folder in ['/components/', '/views/', '/pages/', '/frontend/', '/android/', '/ios/', '/mobile/'])
                          
        relevant_exts = ['.py', '.js', '.ts', '.jsx', '.tsx', '.vue', '.svelte', '.go', '.dart', '.java', '.kt', '.php', '.swift']
        if not any(path_lower.endswith(ext) for ext in relevant_exts):
            return []

        clean_content = self._clean_comments(content, file_path)
        line_index = LineIndex(content)

        for p in self.logic_patterns:
            if p['name'] == 'potential_logic_bypass' and not is_client_side:
                continue
                
            for match in p['pattern'].finditer(clean_content):
                start_offset = match.start()
                
                line_idx = line_index.line_of(start_offset)
                matched_text = match.group(0).strip()
                
                # Get context from the original content
                line_start = content.rfind('\n', 0, start_offset) + 1
                line_end = content.find('\n', start_offset)
                if line_end == -1:
                    line_end = len(content)
                context_snippet = content[line_start:line_end].strip()
                if len(context_snippet) > 100:
                    context_snippet = context_snippet[:97] + "..."
                
                findings.append({
                    "file": file_path,
                    "line": line_idx,
                    "name": p['name'],
                    "severity": p['severity'],
                    "suggestion": p['suggestion'],
                    "context": context_snippet
                })
        return findings
