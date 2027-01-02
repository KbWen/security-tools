import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text

logger = logging.getLogger(__name__)

class JavaASTScanner(BaseScannerPlugin):
    plugin_name = "javaastsecretscanner"

    @property
    def name(self) -> str:
        return "javaastsecretscanner"

    @property
    def description(self) -> str:
        return "Scanner plugin for JavaASTScanner"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            if not file_path.lower().endswith(('.java', '.kt', '.kts')):
                continue
            try:
                content = read_file_text(file_path)

                findings.extend(self.scan_file(file_path, content))

            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    """
    Java/Kotlin AST Scanner (v0.9.0 Foundation).
    Detects hardcoded secrets in Java/Kotlin files by matching assignments and validating values.
    """
    def __init__(self, secret_patterns):
        self.secret_patterns = secret_patterns

    def scan_file(self, file_path, content):
        findings = []
        if not file_path.lower().endswith(('.java', '.kt', '.kts')):
            return findings

        # Matches: String key = "value" or val key = "value" or private final String key = "value" or key: "value"
        assignment_pattern = re.compile(r'(?:(?:private|protected|public|static|final|String|val|var)\s+)*(\w+)\s*[:=]\s*(["\'])([^"\'\r\n]+)\2')
        
        line_index = LineIndex(content)
        for match in assignment_pattern.finditer(content):
            var_name = match.group(1)
            var_value = match.group(3)
            
            for pattern in self.secret_patterns:
                p_regex = pattern.get('pattern')
                if not p_regex: continue
                try:
                    match_obj = re.search(p_regex, var_value)
                    if match_obj:
                        val = match_obj.group(0)
                        masked = val[:4] + "*" * (len(val) - 8) + val[-4:] if len(val) > 8 else "****"
                        
                        findings.append({
                            "file": file_path,
                            "line": line_index.line_of(match.start()),
                            "severity": pattern.get('severity', 'HIGH'),
                            "name": f"Java Hardcoded {pattern.get('name', 'Secret')}",
                            "message": f"Potential {pattern.get('name', 'Secret')} found in Java variable '{var_name}'.",
                            "value_preview": masked,
                            "_raw_value": val,
                            "context": f"{var_name} = \"{masked}\"",
                            "remediation": "Use Spring Boot properties or environment variables."
                        })
                        break
                except re.error as e:
                    logger.debug("JavaASTScanner regex error: %s", e)
                    continue

        # Spring @Value: exempt ${...} property placeholders and #{...} SpEL expressions,
        # while catching hardcoded secrets (including secret defaults inside ${key:secret})
        value_pattern = re.compile(r'@Value\s*\(\s*(["\'])([^"\'\r\n]+)\1\s*\)')
        benign_literal_re = re.compile(
            r'^(?:true|false|null|\d+(?:\.\d+)?|classpath:.*|file:.*|https?://[^\s@]+|/[a-zA-Z0-9_./-]*)$',
            re.IGNORECASE,
        )
        for match in value_pattern.finditer(content):
            raw_val = match.group(2).strip()
            # Exempt Spring Expression Language (SpEL): #{...}
            if raw_val.startswith("#{") and raw_val.endswith("}"):
                continue
            # Check property placeholders ${prop} or ${prop:default}
            if raw_val.startswith("${") and raw_val.endswith("}"):
                inner = raw_val[2:-1]
                if ":" not in inner:
                    continue
                default_val = inner.split(":", 1)[1].strip()
                if not default_val or benign_literal_re.match(default_val):
                    continue
                matched_secret = False
                for pattern in self.secret_patterns:
                    p_regex = pattern.get('pattern')
                    if p_regex:
                        try:
                            if re.search(p_regex, default_val):
                                matched_secret = True
                                break
                        except re.error as e:
                            logger.debug("JavaASTScanner @Value regex error: %s", e)
                            continue
                if not matched_secret:
                    continue
                val = default_val
            else:
                if benign_literal_re.match(raw_val):
                    continue
                val = raw_val

            masked = val[:4] + "*" * (len(val) - 8) + val[-4:] if len(val) > 8 else "****"
            findings.append({
                "file": file_path,
                "line": line_index.line_of(match.start()),
                "severity": "HIGH",
                "name": "Spring @Value Hardcoded Secret",
                "message": "Hardcoded value found in @Value annotation.",
                "value_preview": masked,
                "_raw_value": val,
                "context": f"@Value(\"{masked}\")",
                "remediation": "Replace hardcoded value with a property placeholder: @Value(\"${some.property}\")"
            })

        return findings
