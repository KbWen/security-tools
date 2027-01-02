import re
import os
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text

logger = logging.getLogger(__name__)

class FirebaseRulesAuditor(BaseScannerPlugin):
    plugin_name = "firebaserulesauditor"

    @property
    def name(self) -> str:
        return "firebaserulesauditor"

    @property
    def description(self) -> str:
        return "Scanner plugin for FirebaseRulesAuditor"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            path_lower = file_path.replace('\\', '/').lower()
            is_rules = path_lower.endswith('.rules') or 'database.rules.json' in path_lower
            if not is_rules:
                continue
            try:
                content = read_file_text(file_path)

                findings.extend(self.scan_file(file_path, content))

            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def __init__(self):
        self.rules_patterns = [
            {
                "name": "firebase_allow_all_read",
                "pattern": r'allow\s+([^:;{}]*read[^:;{}]*)\s*:\s*if\s*(?:true|\(\s*true\s*\)|\d+\s*==\s*\d+|\(\s*\d+\s*==\s*\d+\s*\))\s*;?',
                "severity": "CRITICAL",
                "suggestion": "Rule permits anyone to read all data. Restrict access based on authentication."
            },
            {
                "name": "firebase_allow_all_write",
                "pattern": r'allow\s+([^:;{}]*write[^:;{}]*)\s*:\s*if\s*(?:true|\(\s*true\s*\)|\d+\s*==\s*\d+|\(\s*\d+\s*==\s*\d+\s*\))\s*;?',
                "severity": "CRITICAL",
                "suggestion": "Rule permits anyone to write/delete data. Restrict access strictly with auth checks."
            },
            {
                "name": "firebase_missing_auth_check",
                "pattern": r'allow\s+(?:read|write|create|update|delete)[^;{}]*\b(?:request\.)?auth\s*==\s*null\b',
                "severity": "HIGH",
                "suggestion": "Ensure rules contain proper request.auth != null checks for non-public data."
            },
            {
                "name": "rtdb_allow_all",
                "pattern": r'"\.(read|write)"\s*:\s*(true|"true")', # Realtime DB JSON rules
                "severity": "CRITICAL",
                "suggestion": "Realtime Database is wide open. Use \".read\": \"auth != null\" at minimum."
            }
        ]

    @staticmethod
    def _strip_rules_comments(content: str) -> str:
        """Blank out // line comments and /* */ block comments outside quotes, preserving newlines."""
        out: List[str] = []
        i = 0
        n = len(content)
        in_single = False
        in_double = False
        while i < n:
            ch = content[i]
            if (in_single or in_double) and ch == "\\" and i + 1 < n:
                out.append(content[i:i + 2])
                i += 2
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                out.append(ch)
                i += 1
            elif ch == '"' and not in_single:
                in_double = not in_double
                out.append(ch)
                i += 1
            elif not in_single and not in_double and content.startswith("//", i):
                while i < n and content[i] != "\n":
                    out.append(" ")
                    i += 1
            elif not in_single and not in_double and content.startswith("/*", i):
                out.append("  ")
                i += 2
                while i < n and not content.startswith("*/", i):
                    out.append("\n" if content[i] == "\n" else " ")
                    i += 1
                if i < n:
                    out.append("  ")
                    i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    def scan_file(self, file_path, content):
        findings = []
        path_lower = file_path.replace('\\', '/').lower()
        is_rules = path_lower.endswith('.rules') or 'database.rules.json' in path_lower
        if not is_rules:
            return []

        line_index = LineIndex(content)
        if 'database.rules.json' in path_lower:
            cleaned_json = self._strip_rules_comments(content)
            rtdb_p = self.rules_patterns[3]
            for match in re.finditer(rtdb_p['pattern'], cleaned_json, re.IGNORECASE):
                start_offset = match.start()
                line_num = line_index.line_of(start_offset)
                context_preview = content[max(0, start_offset - 20):min(len(content), match.end() + 20)].replace('\n', ' ')
                findings.append({
                    "file": file_path,
                    "line": line_num,
                    "name": rtdb_p['name'],
                    "severity": rtdb_p['severity'],
                    "suggestion": rtdb_p['suggestion'],
                    "context": context_preview.strip()
                })
            return findings

        cleaned = self._strip_rules_comments(content)
        # Use backreference (\d+)\s*==\s*\1 so `1 == 2` (always false) never flags,
        # and also detect `|| true` tautology bypasses.
        allow_all_re = re.compile(
            r'^\s*allow\s+([^:]+?)\s*:\s*if\s*(?:true|\(\s*true\s*\)|(\d+)\s*==\s*\2|\(\s*(\d+)\s*==\s*\3\s*\)|[^;{}]*\|\|\s*\(?\s*true\s*\)?|\(?\s*true\s*\)?\s*\|\|[^;{}]*)\s*$',
            re.IGNORECASE,
        )
        allow_op_re = re.compile(r'\ballow\s+(?:read|write|get|list|create|update|delete)\b', re.IGNORECASE)
        auth_null_re = re.compile(r'(?<![.\w])(?:request\.)?auth\s*==\s*null\b', re.IGNORECASE)

        read_meta = self.rules_patterns[0]
        write_meta = self.rules_patterns[1]
        missing_auth_meta = self.rules_patterns[2]

        # Statement-scoped linear scan: split by ';', '{', '}' so rules never cross boundaries and O(N) is guaranteed
        for stmt_match in re.finditer(r'[^;{}]+', cleaned):
            stmt_text = stmt_match.group(0)
            stmt_start = stmt_match.start()

            m_all = allow_all_re.match(stmt_text)
            if m_all:
                ops = m_all.group(1)
                start_offset = stmt_start + len(stmt_text) - len(stmt_text.lstrip())
                line_num = line_index.line_of(start_offset)
                context_preview = content[max(0, start_offset - 20):min(len(content), stmt_start + m_all.end() + 20)].replace('\n', ' ')
                if re.search(r'\b(?:read|get|list)\b', ops, re.IGNORECASE):
                    findings.append({
                        "file": file_path,
                        "line": line_num,
                        "name": read_meta['name'],
                        "severity": read_meta['severity'],
                        "suggestion": read_meta['suggestion'],
                        "context": context_preview.strip()
                    })
                if re.search(r'\b(?:write|create|update|delete)\b', ops, re.IGNORECASE):
                    findings.append({
                        "file": file_path,
                        "line": line_num,
                        "name": write_meta['name'],
                        "severity": write_meta['severity'],
                        "suggestion": write_meta['suggestion'],
                        "context": context_preview.strip()
                    })

            m_allow = allow_op_re.search(stmt_text)
            if m_allow:
                m_null = auth_null_re.search(stmt_text, m_allow.end())
                if m_null:
                    # Skip negated auth-null checks such as `!(request.auth == null)`
                    before_null = stmt_text[m_allow.end():m_null.start()].rstrip()
                    if re.search(r'!\s*\(?$', before_null):
                        continue
                    start_offset = stmt_start + m_allow.start()
                    line_num = line_index.line_of(start_offset)
                    match_end = stmt_start + m_null.end()
                    context_preview = content[max(0, start_offset - 20):min(len(content), match_end + 20)].replace('\n', ' ')
                    findings.append({
                        "file": file_path,
                        "line": line_num,
                        "name": missing_auth_meta['name'],
                        "severity": missing_auth_meta['severity'],
                        "suggestion": missing_auth_meta['suggestion'],
                        "context": context_preview.strip()
                    })

        return findings
