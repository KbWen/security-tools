import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text

logger = logging.getLogger(__name__)

class DartASTScanner(BaseScannerPlugin):
    plugin_name = "dartastsecretscanner"

    @property
    def name(self) -> str:
        return "dartastsecretscanner"

    @property
    def description(self) -> str:
        return "Scanner plugin for DartASTScanner"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            if not file_path.lower().endswith('.dart'):
                continue
            try:
                content = read_file_text(file_path)

                findings.extend(self.scan_file(file_path, content))

            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    """
    Dart/Flutter AST Scanner (v0.9.0 Foundation).
    Detects hardcoded secrets in Dart files by matching assignments and validating values.
    """
    def __init__(self, secret_patterns):
        self.secret_patterns = secret_patterns

    def scan_file(self, file_path, content):
        findings = []
        if not file_path.lower().endswith('.dart'):
            return findings

        # Matches: const key = "value" or String key = "value" or var key = 'value' or key: "value"
        assignment_pattern = re.compile(r'(?:(?:const|final|String\??|var|late)\s+)*(\w+)\s*[:=]\s*(["\'])([^"\'\r\n]+)\2')
        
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
                            "severity": pattern.get('severity', 'CRITICAL'),
                            "name": f"Dart Hardcoded {pattern.get('name', 'Secret')}",
                            "message": f"Potential {pattern.get('name', 'Secret')} found in Dart variable '{var_name}'.",
                            "value_preview": masked,
                            "_raw_value": val,
                            "context": f"{var_name} = \"{masked}\"",
                            "remediation": "Use flutter_dotenv or compile-time variables (--dart-define)."
                        })
                        break
                except re.error as e:
                    logger.debug("DartASTScanner regex error: %s", e)
                    continue

        # 2. Leaky Debug Prints (use \b boundary to avoid matching fingerprint/blueprint/sprint)
        leaky_vars = r'(?:password|api[Kk]ey|token|secret|credential|auth)'
        print_pattern = rf'\b(?:print|debugPrint)\s*\(\s*({leaky_vars})\s*\)'
        for match in re.finditer(print_pattern, content):
            findings.append({
                "file": file_path,
                "line": line_index.line_of(match.start()),
                "severity": "MEDIUM",
                "name": "Dart Leaky Print",
                "message": f"Sensitive variable '{match.group(1)}' is being printed to console.",
                "context": match.group(0),
                "remediation": "Remove print statements in production or use a secure logging library."
            })

        return findings
