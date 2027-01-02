---
status: frozen
version: 1.4.0
created: 2027-01-02
epic: Epic 12 (E12-F1..E12-F5) & v1.4.0 Usability, Speed & Precision Overhaul
relationship: EXTENDS docs/specs/v1-3-5-comprehensive-audit-remediation.md (no existing frozen specs modified)
---

# GhostCheck v1.4.0 — Usability, Performance & Precision Overhaul (Epic 12) Spec

## 1. Goal

Deliver GhostCheck `v1.4.0` so that:
1. **Anyone can download/install and use it effortlessly and quickly** — instant built-in `ghostcheck demo`, `--no-cache`, clean `prog="ghostcheck"` `--help` with quickstart examples, 1-command `uvx`/`pipx`/`pip` onboarding docs, lazy heavy imports (`esprima`, `requests`), single-read pre-read content passing (`E12-F1`), static plugin registration + per-project LRU cache (`E12-F2`), and fast O(log N) line mapping.
2. **Both humans and CI can judge results accurately and trust the verdict** — actionable scan summaries (files scanned, cache hits, duration, active preset/mode, severity breakdown, explicit `PASS`/`FAIL` verdict, zero-file-scanned warning when all files are ignored), cross-checker secret-vs-entropy deduplication, and deep false-positive/false-negative hardening across core & AI checkers (`E12-F3`, `E12-F4`, `E12-F5`).

## 2. Acceptance Criteria (AC)

### AC-1: Effortless Onboarding, CLI Ergonomics & Fast Startup
- **AC-1.1 (`ghostcheck demo` Command)**:
  - Provide a built-in `ghostcheck demo` subcommand that runs an offline, self-contained scan against the packaged `src/ghostcheck/data/demo_fixtures/` directory (with `ignore_enabled=False`, `offline=True`, `soft_fail=True`, `use_cache=False`), displaying a clear banner and actionable "Next Steps" (`ghostcheck scan .`, `ghostcheck init`, `ghostcheck init --hook`), exiting `0`.
- **AC-1.2 (`--no-cache`, Clean `--help`, Actionable `init`)**:
  - Add `--no-cache` CLI flag (propagated to `Scanner(use_cache=...)`) to bypass reading and writing results cache.
  - Set `prog="ghostcheck"` on `ArgumentParser` and add concise Quick Start examples to `--help` epilog.
  - Display clear "Next steps" after successful `ghostcheck init`.
- **AC-1.3 (Fast Startup via Lazy Heavy Imports & Split Plugin Loading)**:
  - Use PEP 562 module-level `__getattr__` lazy loading for `esprima` (in `ast_js_scanner.py`, `killswitch_auditor.py`, `lethal_trifecta_detector.py`, `data_exfiltration_detector.py`) and `requests` (in `vuln_scanner.py`, `secret_validator.py`), preserving 100% monkeypatch/attribute compatibility.
  - Split `PluginManager` loading (`load_reporters()`, `load_scanners()`, `load_builtins()`) and avoid instantiating scanner plugins in `cli.py` when only reporters are needed, eliminating redundant 3x plugin instantiation.

### AC-2: Engine Architecture & Performance (`E12-F1`, `E12-F2`)
- **AC-2.1 (`E12-F1` — Shared `utils.py`, Pre-Read Content Passing & O(log N) LineIndex)**:
  - Add `src/ghostcheck/utils.py` providing:
    - `LineIndex` (`bisect_right`-based O(log L) offset→1-based line lookup).
    - `strip_comments_preserving_strings(content, ext)` (O(N) string-aware comment stripper preserving character/newline offsets and never truncating URLs like `https://...`).
    - Thread-local pre-read content store (`push_file_content` / `get_cached_file_content` / `read_file_text`) so `Scanner._process_single_file` supplies pre-read, AC-S8-truncated (`10,000`-char line cap) text to built-in plugins without re-opening disk files 31x per file, while staying 100% backwards-compatible with direct `plugin.scan([file_path], config)` calls.
  - Replace O(N×M) `content.count('\n', 0, offset)` / `content[:offset].count('\n')` loops across scanners with `LineIndex`.
  - Add pre-open filename/extension filters in `HallucinationChecker`, `AgencyAuditor`, `AISupplyChainScanner`, and `MCPAuditor`, and batch disk cache writes per scan in `HallucinationChecker` and `VulnScanner` instead of rewriting cache per package.
- **AC-2.2 (`E12-F2` — Per-Project LRU Results Cache, Static Plugin Registration & `PluginLoader` Hardening)**:
  - Isolate `Scanner` results cache per project root (`~/.ghostcheck/cache/projects/<sha256(project_root)[:16]>.json`) with bounded LRU eviction (`MAX_CACHE_ENTRIES = 2000`), preventing cross-repo cache wiping and unbounded growth.
  - Upgrade `PluginManager._load_from_package` to read static class-level `plugin_name` before falling back to instantiation, and define static `plugin_name` on built-in scanners and reporters so discovery has zero instantiation side effects.
  - Harden `PluginLoader._load_from_file` to skip abstract classes (`inspect.isabstract`) and load all concrete `BasePlugin` subclasses in a module.
  - Remove unused eager checker imports at the top of `src/ghostcheck/scanner.py`.

### AC-3: Accurate Judgment, Actionable Verdicts & Noise Deduplication
- **AC-3.1 (Clear Scan Summary, Verdict & Zero-File-Scanned Guard)**:
  - Track `files_scanned`, `files_ignored`, and `scan_duration_s` on `Scanner`.
  - When `files_scanned == 0` and `files_ignored > 0` in console mode (non-quiet), emit an explicit warning noting that 0 files were scanned and N files were ignored (suggesting `--no-ignore`), instead of silently claiming the project is clean.
  - Include files scanned, duration, mode/preset, and explicit Verdict (`PASS` / `FAIL (findings >= --fail-on <LEVEL>)` / `PASS (soft-fail)`) in the standard Console summary footer (preserving `--compact` and `-q`/`--quiet` behavior).
- **AC-3.2 (Cross-Checker Secret/Entropy Deduplication & Agent-Context Gating)**:
  - In `Scanner._post_process`, suppress redundant `high_entropy_secret` findings on `(file, line)` when a concrete secret finding already matched the same raw value (or substring) on that line.
  - Gate noisy `INFO: Agent Capability Registered` findings in `LethalTrifectaDetector` to files with AI/agent context (path/filename or content indicators), eliminating non-AI repo INFO spam while preserving all existing unit test expectations.

### AC-4: Deep Precision Hardening Across Checkers (`E12-F3`, `E12-F4`)
- **AC-4.1 (`APILinter` & `LogicAuditor`)**:
  - Use `strip_comments_preserving_strings` and `LineIndex` in both; add `.rb` to `#` comment stripping in `APILinter`.
  - Fix `LogicAuditor`: add `\b` boundaries on `potential_logic_bypass` (`is_production`/`is_profile`/`is_device`/`logger.debug` no longer FP), remove `/lib/` from `is_client_side`, include `.vue`/`.svelte` in `relevant_exts`, fix `hardcoded_identity_bypass` (`==`/`===`/`!=`/`!==` only, exempt `.includes("@")` / `.endsWith(".com")` format checks), and add `\b` boundaries + tighten `sub`/`pro` in `client_side_only_entitlement` so `localStorage.getItem("profile")` / `props` / `submit` no longer FP.
- **AC-4.2 (`DockerRiskChecker`, `MobileConfigAuditor`, `TamperAuditor`, `EntropyScanner`)**:
  - `DockerRiskChecker`: support multi-stage Dockerfile final-stage `USER` evaluation (`USER root` in builder + `USER appuser` in final stage is clean; `USER root:root` / `USER 0:0` / inline comments caught); match lowercase `dockerfile` and `compose.yml`/`compose.yaml`; skip `#` comments and detect `user: root`/`user: 0` in Compose files.
  - `MobileConfigAuditor`: strip XML `<!-- ... -->` comments preserving newlines before matching; use anchored exact filename matching (`^AndroidManifest\.xml$`, `^Info\.plist$`, `^(GoogleService-Info\.plist|google-services\.json)$`); use `LineIndex`.
  - `TamperAuditor`: skip minified/bundle/media/lock/JSON/SVG/doc files for long-line padding; check all lines (not only first 20) in non-exempt code files; skip `.md`/`.rst`/`.txt` for malformed ignore and enforce `\brem\b` word boundary.
  - `EntropyScanner`: use `endswith` for skipped extensions (fixing `.map` skipping `sitemap.py`), add `go.sum`, `npm-shrinkwrap.json`, `.min.css`, `.svg`, `.snap`, `.ipynb`, scope `;base64,` exclusion to `data:...;base64,` URIs, skip `h1:` Go checksums, and use `LineIndex`.
- **AC-4.3 (`MultimodalPolyglotScanner`, `DataExfiltrationDetector`, `ShadowAIDetector`, `PromptTemplateScanner`, `RagMemoryAuditor`)**:
  - `MultimodalPolyglotScanner`: anchor zero values in `SVG_HIDDEN_ATTR_RE` (`(?![0-9.])`) so `opacity="0.5"` / `font-size="0.875rem"` do NOT false-positive; strip leading `\ufeff` BOM before zero-width check; inspect tail 64 KB for >2 MB PNG/JPEG polyglots; decode UTF-16LE/BE EXIF strings in JPEG `APP1`.
  - `DataExfiltrationDetector`: fix `'tool' in dec_name` so `@functools.lru_cache`/`@functools.wraps` are NOT misclassified as MCP tools; require exact MCP path/import markers instead of `'tool' in file_lower`; fix `_is_sensitive_path` so `shadow_ai.py`, `box-shadow.css`, `credentials_schema.py`, and `my.environment.ts` do NOT FP; fix `assign_pat` to exclude `==` comparisons.
  - `ShadowAIDetector`: pass full dotted Python module name to `is_sdk_python_unauthorized` and remove reverse `a.startswith(sdk_lower + '.')` (fixing `import google.cloud` FP); narrow `local_llm_ports` auto-flagging to `11434`/`11435` (requiring LLM context on `1234`/`5001`/`8081`) and tighten `/v1` in `local_llm_context_re`; fix JS comment stripping & line offset bug; strip JSONC comments and apply `is_extension_unauthorized()` in `_scan_extensions_json`.
  - `PromptTemplateScanner`: restrict single-brace f-string placeholder regex to valid identifier/format expressions so JSON objects like `{"role": "assistant"}` no longer fire `HIGH: high_risk_placeholder_name`; add word boundaries and defensive-clause exemption on jailbreak check; use `LineIndex`.
  - `RagMemoryAuditor`: replace bare `"HttpClient"` in `VECTOR_DB_IDENTIFIERS` with qualified `chromadb.HttpClient` so generic HTTP clients calling `.upsert()` do not FP; support bounded chunked scanning (up to 100 KB/line) on `.jsonl` lines >10 KB so attackers cannot hide payloads past char 10,000.
- **AC-4.4 (`HallucinationChecker`, `VulnScanner`, `KillSwitchAuditor`, `JsAstSecretChecker`, `AgencyAuditor`)**:
  - `HallucinationChecker`: wire `Cargo.toml` parsing into `scan()` using `_check_crates_online_status()`; anchor `_find_pkg_line()` so `react` does not match `react-dom`; batch cache save per `scan()`.
  - `VulnScanner`: map OSV `database_specific.severity` / CVSS severity dynamically (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`, fallback `HIGH`); resolve real line numbers in `package.json` instead of `line: 0`; case-insensitive `scan_file` filename check; batch cache save per `scan()`.
  - `KillSwitchAuditor`: use function stack in `JsKillSwitchVisitor` (fixing nested callback scope wipe); require LLM/agent context on JS `.invoke`/`.predict`; accept `if not <var>: break` sentinel exits in Python `while True:` loops.
  - `JsAstSecretChecker`: pre-compile regex patterns in `__init__`; walk `node.expressions` in `TemplateLiteral`; stop falling back to raw-line regex on `.json` files (already scanned by `SecretScanner`) and apply `_is_placeholder_value` filtering.
  - `AgencyAuditor`: scope `sudo`/`admin`/`danger`/`purge` patterns to AI agent rule files (not GitHub Actions YAML `sudo apt-get install` steps).

### AC-5: CI Matrix, Docs & v1.4.0 Release Integrity (`E12-F5`)
- Expand `.github/workflows/ci.yml` matrix to include `windows-latest` and Python `3.14`.
- Synchronize version `1.4.0` atomically across `pyproject.toml`, `src/ghostcheck/__init__.py`, `CITATION.cff`, `SECURITY.md` (`1.4.x`), `uv.lock` (`uv lock --check`), `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Update `README.md` & `README_zh-TW.md` with accurate test counts, 1-command `uvx`/`pipx`/`pip` installation, `ghostcheck demo` quickstart, and `v1.4.0` highlights.
- Verify: 100% `pytest` pass (670 baseline + new `v1.4.0` TDD & adversarial tests), `ghostcheck demo` exit `0`, `ghostcheck scan . --offline` Grade A (100/100) with 0 findings and measurable speedup vs `4.52s` baseline, E2E CLI multi-format verification (`console`, `compact`, `quiet`, `json`, `sarif`, `html`, `owasp-llm`, `--no-cache`, `init`, `baseline`), `uv build` wheel/sdist verified, `uv lock --check` passed, `validate.ps1` passed, and isolated independent Pre-Commit & Full Red Team subagent review returns explicit `PASS`.

## 3. Non-Goals
- Do NOT introduce heavy compiled native dependencies (e.g., `tree-sitter` C extensions); keep GhostCheck lightweight pure-Python (`esprima`, `requests`, `tomli<3.11`). Record optional tree-sitter TS/JSX AST parser evaluation as a future backlog enhancement.
- Do NOT modify any existing `[Frozen]` specs.
- Preserve backwards compatibility for all CLI commands, report schemas, custom plugins, and existing 670 tests.

## 4. Risks & Rollback Strategy
- **Risk 1 (Lazy PEP 562 `__getattr__` breaking test monkeypatches)**: Tests patch `esprima` and `requests` attributes directly on check modules. **Mitigation**: Use PEP 562 `__getattr__` caching into `globals()` so `monkeypatch.setattr(mod, "esprima", None)` and `monkeypatch.setattr("...requests.get", ...)` work identically; run full `pytest` immediately after change.
- **Risk 2 (Precision tightening breaking legacy unit tests)**: Existing tests in `tests/` may assert older broad matches (e.g., `LogicAuditor`, `KillSwitchAuditor`, `DataExfiltrationDetector`, `DockerRiskChecker`, `PromptTemplateScanner`). **Mitigation**: Run full `pytest` after every atomic batch and preserve every valid security contract.
- **Risk 3 (Pre-read content store thread safety)**: `Scanner.scan()` runs plugins in a `ThreadPoolExecutor`. **Mitigation**: Store pre-read file content in `threading.local()` scoped strictly to the worker thread's active file via a `try/finally` context manager, guaranteeing zero cross-thread races or memory retention.
- **Rollback**: Single atomic release commit on `main` tagged `v1.4.0`; cleanly reversible via `git revert <commit>` and tag cleanup.
