import os
import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin

logger = logging.getLogger(__name__)

class EnvScanner(BaseScannerPlugin):

    @property
    def name(self) -> str:
        return "envscanner"

    @property
    def description(self) -> str:
        return "Scanner plugin for EnvScanner"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            filename = os.path.basename(file_path).lower()
            # Ensure it is an actual environment configuration file
            if ".env" not in filename:
                continue
            if filename.endswith(".example") or filename.endswith(".sample") or filename.endswith(".template") or filename.endswith(".py") or filename.endswith(".md") or filename.endswith(".json"):
                continue
            if filename != ".env" and not filename.startswith(".env."):
                continue
                
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()

                findings.extend(self.scan_file(file_path, content))

            except Exception as e:
                logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    """
    Specialized scanner for .env files that checks if they are ignored by git.
    Also parses .env variables for potential security misconfigurations.
    """
    
    def __init__(self, root_path, ignore_matcher):
        self.root_path = root_path
        self.ignore_matcher = ignore_matcher

    def _is_gitignored(self, file_path: str) -> bool:
        """
        Check whether a .env file is ignored by .gitignore (instead of .ghostcheckignore).
        Falls back to custom mock ignore_matcher in isolated unit tests when no .gitignore exists.
        """
        from ..ignorefile import IgnoreMatcher

        # Locate nearest .gitignore walking upward from file_path to project/git root
        abs_file = os.path.realpath(file_path)
        start_dir = os.path.dirname(abs_file) if os.path.isfile(abs_file) else os.path.dirname(os.path.abspath(file_path))
        root_dir = os.path.realpath(self.root_path) if self.root_path else start_dir
        if os.path.isfile(root_dir):
            root_dir = os.path.dirname(root_dir)

        gitignore_candidates = []
        curr = start_dir
        for _ in range(20):
            gi = os.path.join(curr, ".gitignore")
            if os.path.isfile(gi):
                gitignore_candidates.append((curr, gi))
            if os.path.normcase(curr) == os.path.normcase(root_dir) or os.path.exists(os.path.join(curr, ".git")):
                break
            parent = os.path.dirname(curr)
            if parent == curr:
                break
            curr = parent

        for base_dir, gi_path in gitignore_candidates:
            gi_matcher = IgnoreMatcher(gi_path, base_path=base_dir, use_defaults=False)
            if gi_matcher.is_ignored(file_path):
                return True

        # Preserve compatibility with unit tests injecting a mock/custom IgnoreMatcher directly
        if self.ignore_matcher is not None:
            is_real_matcher = isinstance(self.ignore_matcher, IgnoreMatcher)
            if not is_real_matcher:
                return bool(self.ignore_matcher.is_ignored(file_path))
            # If caller explicitly passed a real IgnoreMatcher loaded with .gitignore or explicit .env pattern
            if not gitignore_candidates:
                if any(".env" in str(p).lower() for p in getattr(self.ignore_matcher, "patterns", [])):
                    return bool(self.ignore_matcher.is_ignored(file_path))

        return False

    def scan_file(self, file_path, content):
        findings = []
        filename = os.path.basename(file_path)
        
        # 1. Check if .env is ignored in .gitignore
        if not self._is_gitignored(file_path):
            findings.append({
                "file": file_path,
                "line": 1,
                "pattern_name": "Unignored Environment File",
                "severity": "CRITICAL",
                "value_preview": f"{filename} is public/not-ignored",
                "suggestion": f"Add {filename} to your .gitignore immediately."
            })

        # 2. Check for suspicious env values (line-by-line to prevent unclosed-quote swallowing; supports `export KEY=VAL`)
        line_re = re.compile(r'^[ \t]*(?:export[ \t]+)?([a-zA-Z_][a-zA-Z0-9_]*)[ \t]*=[ \t]*(.*)$')
        for idx, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            match = line_re.match(raw_line)
            if not match:
                continue
            key = match.group(1).strip()
            raw_val = match.group(2).strip()
            if len(raw_val) >= 2 and raw_val[0] in ('"', "'") and raw_val[-1] == raw_val[0]:
                val = raw_val[1:-1].strip()
            elif raw_val and raw_val[0] in ('"', "'"):
                # Unclosed quote on this line: extract remainder on this line only
                val = raw_val[1:].strip()
            else:
                val = raw_val.split('#', 1)[0].strip()

            line_idx = idx
            
            # Check for debug enabled in production
            if 'DEBUG' in key.upper() and val.upper() in ['TRUE', '1', 'ON']:
                findings.append({
                    "file": file_path,
                    "line": line_idx,
                    "pattern_name": "Debug Enabled",
                    "severity": "MEDIUM",
                    "value_preview": f"{key}={val}",
                    "suggestion": "Disable DEBUG mode in production environments."
                })
            
            # Check for wildcard CORS/origins
            if 'CORS' in key.upper() or 'ALLOW_ORIGIN' in key.upper():
                origins = [o.strip() for o in val.split(',')]
                if '*' in origins:
                    findings.append({
                        "file": file_path,
                        "line": line_idx,
                        "pattern_name": "Wildcard Origin",
                        "severity": "HIGH",
                        "value_preview": "*",
                        "suggestion": "Specify trusted origins instead of using wildcards (*) for CORS."
                    })

        return findings
