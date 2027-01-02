import os
import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin
from ..utils import read_file_text

logger = logging.getLogger(__name__)

_LONG_LINE_SKIP_EXTS = (
    ".min.js", ".min.css", ".map", ".svg", ".json", ".jsonl", ".ipynb",
    ".lock", ".lockb", ".snap", ".csv", ".tsv", ".woff", ".woff2", ".ttf",
)
_LONG_LINE_SKIP_NAMES = frozenset({
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock",
    "poetry.lock", "cargo.lock", "go.sum", "npm-shrinkwrap.json",
})
_DOC_EXTS = (".md", ".rst", ".txt", ".adoc")
_COMMENT_PREFIX_RE = re.compile(r'(?:#|//|/\*|<!--|--|\brem\b|::)', re.IGNORECASE)

class TamperAuditor(BaseScannerPlugin):
    plugin_name = "tamperauditor"

    @property
    def name(self) -> str:
        return "tamperauditor"

    @property
    def description(self) -> str:
        return "Detects attempts to bypass or evade security scanning"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            try:
                content = read_file_text(file_path)
                findings.extend(self.scan_file(file_path, content))
            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    def scan_file(self, file_path: str, content: str) -> List[Dict]:
        findings = []
        filename = os.path.basename(file_path).lower()
        skip_long_line = (
            filename in _LONG_LINE_SKIP_NAMES
            or any(filename.endswith(ext) for ext in _LONG_LINE_SKIP_EXTS)
        )
        is_doc = any(filename.endswith(ext) for ext in _DOC_EXTS)
        
        # 1. Detect excessively long lines hiding anywhere in code files (skip minified/data assets)
        lines = content.splitlines()
        if not skip_long_line:
            for i, line in enumerate(lines):
                if len(line) > 5000:
                    findings.append({
                        "file": file_path,
                        "line": i + 1,
                        "name": "Evasion: Long Line Padding",
                        "severity": "HIGH",
                        "message": "File contains excessively long line padding, often used to bypass scanners.",
                        "suggestion": "Review the file manually for hidden payloads."
                    })
                    break

        # 3. Detect invalid ignore syntax hiding in strings/variables (skip prose docs)
        if not is_doc:
            for i, line in enumerate(lines):
                line_lower = line.lower()
                idx = line_lower.find("ghostcheck-ignore")
                if idx != -1:
                    prefix = line_lower[:idx]
                    if not _COMMENT_PREFIX_RE.search(prefix):
                        findings.append({
                            "file": file_path,
                            "line": i + 1,
                            "name": "Evasion: Malformed Ignore",
                            "severity": "HIGH",
                            "message": "Found 'ghostcheck-ignore' not inside a proper comment. This might be an attempt to evade detection via payload injection.",
                            "suggestion": "Ensure ignores are properly commented."
                        })

        return findings
