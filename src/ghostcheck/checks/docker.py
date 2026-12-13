import re
import logging
from typing import List, Dict, Any
from ..interfaces import BaseScannerPlugin

logger = logging.getLogger(__name__)

class DockerRiskChecker(BaseScannerPlugin):
    def __init__(self):
        self.risks = [
            {
                "name": "Privileged Container",
                "pattern": r"privileged:\s*true",
                "severity": "HIGH",
                "message": "Privileged containers can bypass many security controls."
            },
            {
                "name": "Root User Execution",
                "pattern": r"(?im)^USER\s+['\"]?(root|0)['\"]?",
                "severity": "MEDIUM",
                "message": "Running containers as root is a security risk."
            },
            {
                "name": "Insecure Port Mapping",
                "pattern": r"(?im)(?:0\.0\.0\.0:)?(?:9000:9000|2375:2375)", # Portainer/Docker API
                "severity": "HIGH",
                "message": "Exposing sensitive management ports is risky."
            },
            {
                "name": "Latest Tag Usage",
                "pattern": r":latest",
                "severity": "MEDIUM",
                "message": "Using 'latest' tag can lead to non-deterministic builds."
            }
        ]

    @property
    def name(self) -> str:
        return "docker_scanner"

    @property
    def description(self) -> str:
        return "Scans Dockerfiles and Docker Compose files for risks"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            filename = file_path.replace('\\', '/').split('/')[-1]
            if "Dockerfile" in filename or "docker-compose" in filename:
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    if "Dockerfile" in filename:
                        findings.extend(self.check_dockerfile(content, file_path))
                    elif "docker-compose" in filename:
                        findings.extend(self.scan_file(file_path, content))
                except Exception as e:
                    logger.debug("Failed to scan %s: %s", file_path, e)
        return findings

    @staticmethod
    def _strip_quoted_values(text: str) -> str:
        """Replace quoted string contents with empty quotes in O(len(text)) to inspect ENV keys only."""
        out = []
        i = 0
        n = len(text)
        in_single = False
        in_double = False
        while i < n:
            ch = text[i]
            if (in_single or in_double) and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                out.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                out.append(ch)
            elif not in_single and not in_double:
                out.append(ch)
            i += 1
        return "".join(out)

    @staticmethod
    def _parse_logical_instructions(content: str):
        """Join backslash-continued Dockerfile lines into (start_line, instruction_text) tuples."""
        instructions = []
        in_continuation = False
        start_line = 0
        parts = []

        for line_num, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not in_continuation:
                if not stripped or stripped.startswith("#"):
                    continue
                start_line = line_num
                parts = []
            else:
                if stripped.startswith("#"):
                    continue

            rstripped = raw_line.rstrip()
            # Count trailing backslashes: odd count means line continuation
            bs_count = len(rstripped) - len(rstripped.rstrip("\\"))
            has_cont = (bs_count % 2) == 1

            segment = rstripped[:-1].strip() if has_cont else stripped
            if segment:
                parts.append(segment)

            if has_cont:
                in_continuation = True
            else:
                if parts:
                    instructions.append((start_line, " ".join(parts)))
                in_continuation = False
                parts = []

        if in_continuation and parts:
            instructions.append((start_line, " ".join(parts)))

        return instructions

    def check_dockerfile(self, content, file_path="Dockerfile"):
        """Specifically scan Dockerfile content for best practices."""
        findings = []
        
        # Check for missing USER instruction anywhere
        if not re.search(r"(?im)^\s*USER\s+", content):
            findings.append({
                "file": file_path,
                "line": 1,
                "rule_name": "Missing USER Instruction",
                "severity": "HIGH",
                "message": "Dockerfile should specify a non-root USER.",
                "suggestion": "Add 'USER <username>' to your Dockerfile to avoid running as root."
            })
        
        # Check for USER root
        for match in re.finditer(r"(?im)^\s*USER\s+['\"]?(root|0)['\"]?\s*$", content):
            start_offset = match.start()
            line_idx = content.count('\n', 0, start_offset)
            findings.append({
                "file": file_path,
                "line": line_idx + 1,
                "rule_name": "Root User Execution",
                "severity": "HIGH",
                "message": "Specify a non-root user for better security.",
                "suggestion": "Create a dedicated user and use 'USER <name>' instead of root."
            })

        # Check for latest tag in FROM
        for match in re.finditer(r"(?im)^\s*FROM\s+.*:latest", content):
            start_offset = match.start()
            line_idx = content.count('\n', 0, start_offset)
            findings.append({
                "file": file_path,
                "line": line_idx + 1,
                "rule_name": "Latest Tag Usage",
                "severity": "MEDIUM",
                "message": "Using 'latest' tag in FROM is risky.",
                "suggestion": "Pin your base image to a specific version or digest (e.g., node:20-alpine)."
            })
            
        # Check for secrets in ENV using logical-instruction continuation parsing (no re.DOTALL)
        env_secret_re = re.compile(r"(?i)(?:^|\s)[A-Za-z0-9_.-]*(?:PASSWORD|SECRET|KEY|TOKEN)\s*=")
        for start_line, instr_text in self._parse_logical_instructions(content):
            m_env = re.match(r"(?i)^ENV\s+(.+)$", instr_text)
            if not m_env:
                continue
            env_args = self._strip_quoted_values(m_env.group(1))
            if env_secret_re.search(env_args):
                findings.append({
                    "file": file_path,
                    "line": start_line,
                    "rule_name": "Hardcoded Secret",
                    "severity": "CRITICAL",
                    "message": "Do not hardcode secrets in ENV instructions.",
                    "suggestion": "Use runtime environment variables, Docker Secrets, or a secret manager."
                })

        return findings

    def scan_file(self, file_path, content):
        findings = []
        lines = content.splitlines()
        for i, line in enumerate(lines):
            for risk in self.risks:
                if re.search(risk['pattern'], line):
                    findings.append({
                        "file": file_path,
                        "line": i + 1,
                        "rule_name": risk['name'],
                        "severity": risk['severity'],
                        "message": risk['message'],
                        "suggestion": risk['message'] # Fallback for legacy risks
                    })
        return findings
