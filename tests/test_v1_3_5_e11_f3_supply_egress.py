import pytest
from ghostcheck.checks.ai_supply_chain import AISupplyChainScanner
from ghostcheck.checks.env_egress_guard import EnvEgressGuard


class TestE11F3AISupplyChainScanner:
    def test_mcp_npm_unfixed_single_and_multiline_json(self, tmp_path):
        scanner = AISupplyChainScanner()

        # Multiline pretty-printed JSON (previously missed due to trailing quote lookahead & line-by-line)
        mcp_multi = tmp_path / "mcp.json"
        mcp_multi.write_text(
            """{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-filesystem"
      ]
    },
    "pinned": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@0.6.2"]
    },
    "floating": {
      "command": "npx",
      "args": ["-y", "@scope/pkg@latest"]
    }
  }
}""",
            encoding="utf-8",
        )
        res = scanner.scan([str(mcp_multi)], None)
        names = [f["name"] for f in res]
        assert names.count("mcp_npm_package_unfixed") == 2

    def test_dockerfile_from_org_image_no_model_provenance_fp(self, tmp_path):
        scanner = AISupplyChainScanner()
        df = tmp_path / "Dockerfile"
        df.write_text("FROM bitnami/node:20\nFROM nvidia/cuda:12.0-base\n", encoding="utf-8")
        res = scanner.scan([str(df)], None)
        assert not any(f["name"] == "model_provenance_unverified" for f in res)

        mf = tmp_path / "Modelfile"
        mf.write_text("FROM attacker/custom-llama\n", encoding="utf-8")
        res_mf = scanner.scan([str(mf)], None)
        assert any(f["name"] == "model_provenance_unverified" for f in res_mf)

    def test_untrusted_source_domain_bypass_and_official_subdomains(self, tmp_path):
        scanner = AISupplyChainScanner()
        req = tmp_path / "requirements.txt"
        req.write_text(
            "\n".join([
                "https://github.com.evil.com/backdoor.whl",
                "HTTPS://evil.example/model.GGUF",
                "https://files.pythonhosted.org/packages/foo-1.0.whl",
                "https://raw.githubusercontent.com/org/repo/main/weights.bin",
                "https://registry.npmjs.org/pkg/-/pkg-1.0.tgz",
            ]),
            encoding="utf-8",
        )
        res = scanner.scan([str(req)], None)
        flagged = [f["context"] for f in res if f["name"] == "ai_dependency_untrusted_source"]
        assert len(flagged) == 2
        assert any("github.com.evil.com" in c for c in flagged)
        assert any("evil.example" in c for c in flagged)


class TestE11F3EnvEgressGuard:
    def test_dockerfile_egress_branch_wired(self, tmp_path):
        guard = EnvEgressGuard()
        df = tmp_path / "Dockerfile"
        df.write_text(
            "FROM openhands/openhands:latest\nVOLUME /workspace\n",
            encoding="utf-8",
        )
        res = guard.scan([str(df)], None)
        assert any(f["name"] == "agent_egress_unrestricted" for f in res)

    def test_compose_per_service_isolation_and_host_network(self, tmp_path):
        guard = EnvEgressGuard()
        compose = tmp_path / "docker-compose.yml"
        # Non-AI service uses host network AND an unattached internal network exists;
        # AI service mounts volumes with NO network isolation -> MUST still be flagged,
        # while non-AI service MUST NOT trigger agent_egress_host_network.
        compose.write_text(
            """version: '3.8'
services:
  metrics:
    image: prom/node-exporter:latest
    network_mode: host
  db:
    image: postgres:15
    networks:
      - db_internal
  mcp-agent:
    image: mcp-agent:latest
    volumes:
      - .:/workspace

networks:
  db_internal:
    internal: true
""",
            encoding="utf-8",
        )
        res = guard.scan([str(compose)], None)
        names = [f["name"] for f in res]
        assert "agent_egress_host_network" not in names
        assert "agent_egress_unrestricted" in names

    def test_python_safe_env_allowlist_and_two_hop_alias(self, tmp_path):
        guard = EnvEgressGuard()
        py_safe = tmp_path / "safe_agent.py"
        py_safe.write_text(
            """import os, subprocess
from openai import OpenAI
subprocess.run(["ls"], env={"PATH": os.environ.get("PATH", ""), "HOME": os.environ["HOME"]})
""",
            encoding="utf-8",
        )
        assert guard.scan([str(py_safe)], None) == []

        py_leak = tmp_path / "leak_agent.py"
        py_leak.write_text(
            """import os, subprocess
from openai import OpenAI
e1: dict = os.environ.copy()
e2 = e1
subprocess.run(["ls"], env=e2)
""",
            encoding="utf-8",
        )
        res_leak = guard.scan([str(py_leak)], None)
        assert any(f["name"] == "shadow_env_subprocess_leak" for f in res_leak)

    def test_js_function_declaration_and_static_plus_no_fp(self, tmp_path):
        guard = EnvEgressGuard()
        js_file = tmp_path / "agent.js"
        js_file.write_text(
            """import { execSync } from 'child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
function exec(cmd) { return cmd; }
execSync("echo a+b");
""",
            encoding="utf-8",
        )
        assert guard.scan([str(js_file)], None) == []
