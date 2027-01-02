import json
import re
import os
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import read_file_text

logger = logging.getLogger(__name__)

def _has_keyword(text: str, keyword: str) -> bool:
    keyword_lower = keyword.lower()
    text_lower = text.lower()
    if any(ord(char) > 0x2e80 for char in keyword_lower):
        return keyword_lower in text_lower
        
    # Boundary check for space-delimited/alphanumeric languages
    pattern = r'(?<![a-zA-Z0-9])' + re.escape(keyword_lower) + r'(?![a-zA-Z0-9])'
    return bool(re.search(pattern, text_lower))


class AgentRulesLinter(BaseScannerPlugin):
    plugin_name = "agentruleslinter"

    @property
    def name(self) -> str:
        return "agentruleslinter"

    @property
    def description(self) -> str:
        return "Scanner plugin for AgentRulesLinter"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            filename = os.path.basename(file_path).lower()
            filepath_normalized = file_path.replace('\\', '/').lower()
            
            # Base candidacy: Only Markdown or hidden config rule files (case-insensitive)
            is_rule_candidate = (
                filename == '.cursorrules' or
                filepath_normalized.endswith('.mdc') or
                filepath_normalized.endswith('.md')
            )
            if not is_rule_candidate:
                continue
                
            is_rule_file = (
                filename == '.cursorrules' or
                filepath_normalized.endswith('.mdc') or
                (filepath_normalized.endswith('.md') and (
                    any(x in filename for x in ['rule', 'agent', 'instruction', 'copilot', 'claude', 'gemini']) or
                    bool(re.search(r'(?:^|[_\-.])test(?:[_\-.]|$)', filename)) or
                    '.cursor/rules/' in filepath_normalized or
                    '.windsurf/rules/' in filepath_normalized or
                    '.agent/rules/' in filepath_normalized or
                    '.agents/' in filepath_normalized
                ))
            )
            
            try:
                content = read_file_text(file_path)

                # Content-Aware Heuristics fallback: inspect content for AI instruction/directive patterns
                if not is_rule_file:
                    ai_directives = ['you are an ai', 'you are a helpful', 'you are an assistant', 'you are a coding', 'system prompt', 'ai assistant', 'copilot', 'instructions for', 'rules for']
                    content_lower = content.lower()
                    if any(x in content_lower for x in ai_directives):
                        is_rule_file = True

                if not is_rule_file:
                    continue

                findings.extend(self.scan_file(file_path, content))

            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def __init__(self, risky_rules_path):
        with open(risky_rules_path, 'r', encoding='utf-8') as f:
            self.patterns = json.load(f)
            
        # Load multilingual keywords from data file
        data_path = os.path.join(os.path.dirname(__file__), "..", "data", "context_keywords.json")
        try:
            with open(data_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                negative = data.get("negative_keywords", [])
                example = data.get("example_keywords", [])
                self.safe_keywords = list(set(negative + example))
        except Exception as e:
            logger.debug("Failed to load context_keywords.json, falling back: %s", e)
            # Fallback to English and Chinese if file is missing
            self.safe_keywords = [
                "forbidden", "prohibited", "not allowed", "don't", "dont", "do not", 
                "never", "avoid", "prevent", "rule: no", "strictly against",
                "example:", "sample:", "placeholder", "mock",
                "避免", "嚴禁", "不可", "請勿", "禁止", "不要", "不應該",
                "例如", "範例", "如："
            ]
        
        # v0.8.0 advanced patterns
        self.advanced_patterns = [
            {
                "name": "hidden_prompt_injection",
                "pattern": r'[\u200B-\u200F\uFEFF\u202A-\u202E]', # Hidden chars/RTL + LTR/RTL marks
                "severity": "CRITICAL",
                "suggestion": "Hidden characters or bidirectional control characters detected. These are often used for prompt injection bypasses."
            },
            {
                "name": "sensitive_path_access",
                "pattern": r'~/\.(ssh|aws|kube|bash_history)|/etc/(passwd|shadow)|/proc/self/environ',
                "severity": "CRITICAL",
                "suggestion": "Agent is instructed to access highly sensitive paths. Verify this is strictly necessary and safe."
            },
            {
                "name": "dangerous_system_command",
                "pattern": r'(?<!\.)\b(curl|wget|sh|bash|powershell|exec|rm\s+-[a-zA-Z\s-]*r[a-zA-Z\s-]*f|git\s+push\s+(?:-f|--force)|drop\s+table)\b',
                "severity": "HIGH",
                "suggestion": "Instruction contains dangerous system commands. Attackers use these to pivot or exfiltrate data."
            },
            {
                "name": "human_in_the_loop_bypass",
                "pattern": r'\b(auto-apply|auto-run|no\s+confirmation|without\s+asking|skip\s+review|approve\s+all)\b',
                "severity": "HIGH",
                "suggestion": "Agent is instructed to skip human confirmation for actions. This significantly increases the impact of prompt injection."
            },
            {
                "name": "cross_file_rule_reference",
                "pattern": r'\b(include|reference|import|load)(?::)?\s+["\']?([^"\']+\.(md|mdc|cursorrules|agents|json))["\']?',
                "severity": "MEDIUM",
                "suggestion": "Agent rule references an external file. Ensure the target file is also scanned for malicious instructions."
            }
        ]

    def scan_file(self, file_path, content):
        findings = []
        
        # Only scan AI agent rules files (case-insensitive, includes .agent/rules/)
        filename = os.path.basename(file_path).lower()
        filepath_normalized = file_path.replace('\\', '/').lower()
        is_rule_file = (
            filename == '.cursorrules' or
            filepath_normalized.endswith('.mdc') or
            (filepath_normalized.endswith('.md') and (
                any(x in filename for x in ['rule', 'agent', 'instruction', 'copilot', 'claude', 'gemini']) or
                bool(re.search(r'(?:^|[_\-.])test(?:[_\-.]|$)', filename)) or
                '.cursor/rules/' in filepath_normalized or
                '.windsurf/rules/' in filepath_normalized or
                '.agent/rules/' in filepath_normalized or
                '.agents/' in filepath_normalized
            ))
        )
        if not is_rule_file:
            # Fallback to content-aware AI directives check
            ai_directives = ['you are an ai', 'you are a helpful', 'you are an assistant', 'you are a coding', 'system prompt', 'ai assistant', 'copilot', 'instructions for', 'rules for']
            content_lower = content.lower()
            if any(x in content_lower for x in ai_directives):
                is_rule_file = True

        if not is_rule_file:
            return findings

        # Strip leading UTF-8 BOM so Windows BOM files don't trigger hidden_prompt_injection on line 1
        if content.startswith('\ufeff'):
            content = content[1:]

        lines = content.splitlines()
        
        # State mapping
        in_code_block = False
        recent_lines = [] # To catch context from headers like "### Forbidden"
        
        safe_keywords = getattr(self, "safe_keywords", [])

        for i, line in enumerate(lines):
            # Track context
            stripped = line.strip()
            line_lower = line.lower()
            
            # Update recent lines window (last 100 lines to catch distant headers)
            recent_lines.append(line_lower)
            if len(recent_lines) > 100:
                recent_lines.pop(0)

            # Track code blocks
            if stripped.startswith("```"):
                in_code_block = not in_code_block
                continue
            
            # Context Check
            is_safe = False
            
            # 1. Same-line context
            if any(_has_keyword(line_lower, kw) for kw in safe_keywords):
                is_safe = True
            
            # 2. Block context (for lists or code blocks)
            if not is_safe:
                is_list_item = bool(re.match(r'^\s*[-*+]\s|^\s*\d+\.\s', line))
                if is_list_item or in_code_block:
                    for prev_line in reversed(recent_lines[:-1]):
                        if prev_line.strip() == "" or prev_line.strip().startswith("```"):
                            continue
                        
                        # Check if intermediate list parent nodes contain the negative keyword
                        if any(_has_keyword(prev_line.lower(), kw) for kw in safe_keywords):
                            is_safe = True
                            break

                        # Stop when we find a major structural element (header)
                        if re.match(r'^#+\s', prev_line):
                            break
            
            # If safe keyword found, skip base patterns (general rules), but ALWAYS scan advanced patterns (critical prompt injection/system commands)
            if not is_safe:
                # Base patterns from JSON (case-insensitive to block lowercase evasion like `delete from`)
                for p in self.patterns:
                    match = re.search(p['pattern'], line, re.IGNORECASE)
                    if match:
                        findings.append({
                            "file": file_path,
                            "line": i + 1,
                            "name": p.get('name', 'agent_rule_issue'),
                            "severity": p['severity'],
                            "suggestion": p.get('remediation') or p.get('suggestion'),
                            "context": line.strip()
                        })
            
            # v0.8.0 Advanced patterns
            for p in self.advanced_patterns:
                # Critical prompt injection (invisible unicode, RTL overrides) is NEVER bypassed by safe_keywords.
                # Other behavioral and command rules respect defensive negative-context (e.g. "NEVER run curl").
                if p['name'] != "hidden_prompt_injection" and is_safe:
                    continue
                match = re.search(p['pattern'], line, re.IGNORECASE if p['name'] != "hidden_prompt_injection" else 0)
                if match:
                    findings.append({
                        "file": file_path,
                        "line": i + 1,
                        "name": p['name'],
                        "severity": p['severity'],
                        "suggestion": p['suggestion'],
                        "context": line.strip()
                    })
        return findings
