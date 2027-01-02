import json
import logging
import os
import re
from typing import Any, Dict, List
from urllib.parse import urlparse
from ..interfaces import BaseScannerPlugin
from ..utils import LineIndex, read_file_text

logger = logging.getLogger(__name__)

_TRUSTED_AI_HOSTS = (
    "github.com",
    "githubusercontent.com",
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "pythonhosted.org",
    "huggingface.co",
    "openai.com",
    "anthropic.com",
)

_ARTIFACT_URL_RE = re.compile(
    r'https?://[^\s"\'<>]+\.(?:zip|tar\.gz|whl|bin|gguf|pt)(?=$|[\s"\'<>?#),;])',
    re.IGNORECASE,
)

_MODEL_PROVENANCE_RE = re.compile(
    r'^\s*FROM\s+(?!(?:gpt-|claude-|gemini-|llama|mistral|cli|library/))([a-z0-9_-]+/[a-z0-9_.-]+)',
    re.IGNORECASE,
)

_MCP_RUNNER_COMMANDS = {"npx", "uvx", "pipx", "bunx", "pnpx"}
_FLAGS_WITH_VALUE = {
    "-p", "--package", "--registry", "--cache", "--python", "--from",
    "--index-url", "--extra-index-url", "-i", "-c", "--config",
}
_FLOATING_VERSIONS = {"latest", "next", "canary", "beta", "alpha", "dev", "nightly", "main", "master"}


def _is_trusted_host(url: str) -> bool:
    try:
        hostname = (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception as e:
        logger.debug("Failed parsing URL %s: %s", url, e)
        return False
    if not hostname:
        return False
    return any(
        hostname == trusted or hostname.endswith("." + trusted)
        for trusted in _TRUSTED_AI_HOSTS
    )


def _is_pinned_package_spec(pkg: str) -> bool:
    """Return True if an npm/Python package specifier is pinned to a concrete version."""
    spec = pkg.strip()
    if not spec:
        return True
    # Python style pin: pkg==1.2.3
    if "==" in spec:
        ver = spec.split("==", 1)[1].strip()
        return bool(ver)
    # npm scoped package: @scope/name@1.2.3
    if spec.startswith("@"):
        parts = spec.split("@")
        if len(parts) < 3:
            return False
        ver = parts[-1].strip().lower()
        return bool(ver) and ver not in _FLOATING_VERSIONS
    # npm unscoped package: name@1.2.3
    if "@" in spec:
        ver = spec.rsplit("@", 1)[1].strip().lower()
        return bool(ver) and ver not in _FLOATING_VERSIONS
    return False


def _extract_primary_runner_package(args: List[str]) -> str:
    """Extract the primary package argument passed to npx/uvx/pipx/bunx."""
    skip_next = False
    for raw_arg in args:
        if not isinstance(raw_arg, str):
            continue
        arg = raw_arg.strip()
        if not arg:
            continue
        if skip_next:
            skip_next = False
            continue
        if arg.startswith("-"):
            if "=" not in arg and arg in _FLAGS_WITH_VALUE:
                skip_next = True
            continue
        return arg
    return ""


class AISupplyChainScanner(BaseScannerPlugin):
    plugin_name = "aisupplychainscanner"

    @property
    def name(self) -> str:
        return "aisupplychainscanner"

    @property
    def description(self) -> str:
        return "Scanner plugin for AISupplyChainScanner"

    def scan(self, files: List[str], config: Any) -> List[Dict]:
        findings = []
        for file_path in files:
            fname = os.path.basename(file_path).lower()
            if not (
                fname.endswith(('.json', '.yaml', '.yml', '.toml', '.txt', '.sh', '.bash', '.ps1', '.md', '.py', '.js', '.ts'))
                or 'modelfile' in fname
                or 'dockerfile' in fname
            ):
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
                "name": "mcp_npm_package_unfixed",
                "pattern": r'("command"|"args")\s*:\s*\[?\s*"(?:npx|-y|@[a-z0-9_.-]+/[a-z0-9_.-]+)"',
                "severity": "HIGH",
                "suggestion": "Pin MCP server versions using @version (e.g., npx @modelcontextprotocol/server-everything@0.1.0) to prevent rug pull attacks."
            },
            {
                "name": "ai_dependency_untrusted_source",
                "pattern": _ARTIFACT_URL_RE.pattern,
                "severity": "MEDIUM",
                "suggestion": "AI dependencies should be loaded from trusted sources. Verify the integrity of this external resource."
            },
            {
                "name": "model_provenance_unverified",
                "pattern": _MODEL_PROVENANCE_RE.pattern,
                "severity": "MEDIUM",
                "suggestion": "Using a third-party model from a personal namespace. Ensure the model creator is verified and the weights haven't been tampered with."
            }
        ]

    def _find_line(self, lines: List[str], needle: str, start_idx: int = 0) -> int:
        for idx in range(start_idx, len(lines)):
            if needle in lines[idx]:
                return idx + 1
        for idx, line in enumerate(lines):
            if needle in line:
                return idx + 1
        return 1

    def _scan_mcp_json_unfixed(self, file_path: str, content: str, lines: List[str]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        suggestion = self.patterns[0]["suggestion"]

        parsed = None
        try:
            parsed = json.loads(content)
        except Exception as e:
            logger.debug("MCP JSON parse fallback in AISupplyChainScanner for %s: %s", file_path, e)

        if isinstance(parsed, dict):
            search_cursor = 0
            servers_containers = []
            for key in ("mcpServers", "servers"):
                if isinstance(parsed.get(key), dict):
                    servers_containers.append(parsed[key])
            if not servers_containers and ("command" in parsed or "args" in parsed):
                servers_containers.append({"default": parsed})

            for container in servers_containers:
                for srv_name, srv_cfg in container.items():
                    if not isinstance(srv_cfg, dict):
                        continue
                    cmd = str(srv_cfg.get("command", "")).strip()
                    cmd_parts = cmd.split()
                    raw_bin = cmd_parts[0] if cmd_parts else ""
                    inline_args = cmd_parts[1:] if len(cmd_parts) > 1 else []
                    cmd_base = os.path.basename(raw_bin.replace("\\", "/")).lower()
                    if cmd_base.endswith((".cmd", ".exe")):
                        cmd_base = cmd_base[:-4]
                    args = srv_cfg.get("args", [])
                    if not isinstance(args, list):
                        args = []
                    effective_args = inline_args + args

                    if cmd_base in _MCP_RUNNER_COMMANDS:
                        pkg = _extract_primary_runner_package(effective_args)
                        if pkg and not _is_pinned_package_spec(pkg):
                            line_no = self._find_line(lines, pkg, search_cursor)
                            search_cursor = line_no
                            findings.append({
                                "file": file_path,
                                "line": line_no,
                                "name": "mcp_npm_package_unfixed",
                                "severity": "HIGH",
                                "suggestion": suggestion,
                                "context": lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else f"{cmd} {pkg}",
                            })
                        elif not pkg and cmd_base == "npx":
                            line_no = self._find_line(lines, f'"{srv_name}"', search_cursor)
                            search_cursor = line_no
                            findings.append({
                                "file": file_path,
                                "line": line_no,
                                "name": "mcp_npm_package_unfixed",
                                "severity": "HIGH",
                                "suggestion": suggestion,
                                "context": lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else cmd,
                            })
            return findings

        # Fallback for malformed / partial MCP JSON snippets (supports single-line & multiline)
        args_block_re = re.compile(r'"args"\s*:\s*\[([^\]]*)\]', re.DOTALL)
        line_index = LineIndex(content)
        for m in args_block_re.finditer(content):
            tokens = re.findall(r'"([^"]+)"', m.group(1))
            pkg = _extract_primary_runner_package(tokens)
            if pkg and (pkg.startswith("@") or "npx" in content[:m.start() + 50].lower()):
                if not _is_pinned_package_spec(pkg):
                    line_no = line_index.line_of(m.start())
                    findings.append({
                        "file": file_path,
                        "line": line_no,
                        "name": "mcp_npm_package_unfixed",
                        "severity": "HIGH",
                        "suggestion": suggestion,
                        "context": lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else m.group(0).strip()[:120],
                    })
        return findings

    def scan_file(self, file_path, content):
        findings = []
        lines = content.splitlines()

        basename_lower = os.path.basename(file_path).lower()
        path_lower = file_path.replace("\\", "/").lower()

        is_mcp_manifest = (
            "mcp.json" in basename_lower
            or "mcp_config.json" in basename_lower
            or ("mcp" in basename_lower and basename_lower.endswith(".json"))
        )
        is_modelfile = "modelfile" in basename_lower
        is_dockerfile = (
            basename_lower == "dockerfile"
            or basename_lower.startswith("dockerfile.")
            or basename_lower.endswith(".dockerfile")
        )
        is_dep_manifest = any(
            x in path_lower for x in ("requirements.txt", "package.json")
        )

        if not (is_mcp_manifest or is_modelfile or is_dockerfile or is_dep_manifest):
            return []

        if is_mcp_manifest:
            findings.extend(self._scan_mcp_json_unfixed(file_path, content, lines))

        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            # Untrusted external AI artifact URLs
            for url_match in _ARTIFACT_URL_RE.finditer(line):
                url = url_match.group(0)
                if not _is_trusted_host(url):
                    findings.append({
                        "file": file_path,
                        "line": i + 1,
                        "name": "ai_dependency_untrusted_source",
                        "severity": "MEDIUM",
                        "suggestion": self.patterns[1]["suggestion"],
                        "context": stripped,
                    })
                    break

            # Ollama Modelfile provenance check ONLY (never standard Dockerfile FROM org/image)
            if is_modelfile and _MODEL_PROVENANCE_RE.search(line):
                findings.append({
                    "file": file_path,
                    "line": i + 1,
                    "name": "model_provenance_unverified",
                    "severity": "MEDIUM",
                    "suggestion": self.patterns[2]["suggestion"],
                    "context": stripped,
                })

        return findings
