---
status: frozen
version: 1.3.5
created: 2026-12-24
epic: Epic 11 Closure (E11-F3, E11-F5, E11-F6) & v1.3.4 Full-Codebase Audit Remediation
relationship: EXTENDS docs/specs/v1-3-4-wave2-remediation.md (no existing frozen specs modified)
---

# GhostCheck v1.3.5 — Comprehensive Audit Remediation & Epic 11 Closure Spec

## 1. Goal

Complete all remaining Epic 11 audit remediation items (`E11-F3`, `E11-F5`, `E11-F6`) and remediate the CRITICAL and HIGH-impact security bypasses, severity/cache corruptions, plaintext secret leaks, CLI/baseline data-loss bugs, and factual documentation drift uncovered by the 2026-12-24 full-codebase audit of `v1.3.4` — while formally recording architectural and lower-priority findings into Epic 12 (`docs/specs/_product-backlog.md`) for `v1.4.0+`.

## 2. Acceptance Criteria (AC)

### AC-1 (E11-F3 — `AISupplyChainScanner` & `EnvEgressGuard` Precision & Wiring)
- **AC-1.1 (`AISupplyChainScanner`)**:
  - `mcp_npm_package_unfixed` MUST detect unpinned npm/npx packages in both single-line and pretty-printed multiline MCP JSON configs (fixing the broken trailing `"` negative lookahead).
  - `model_provenance_unverified` MUST NOT trigger on standard `Dockerfile` `FROM org/image` lines (scoped to Ollama `Modelfile` / model manifests).
  - `ai_dependency_untrusted_source` MUST block domain-prefix bypasses (`https://github.com.evil.com/...`), match schemes/extensions case-insensitively with end boundaries, and allow official registries (`files.pythonhosted.org`, `raw.githubusercontent.com`, `registry.npmjs.org`).
- **AC-1.2 (`EnvEgressGuard`)**:
  - `scan()` MUST route `Dockerfile*` files into `_scan_container()` so the Dockerfile egress rules execute instead of remaining dead code.
  - Docker Compose `host_network_directive_present` and `internal: true` / egress-isolation checks MUST be scoped **per-service** so an unrelated service's `internal: true` or `network_mode: host` neither suppresses nor falsely flags an AI service.
  - Explicit safe Python `env` allowlists (e.g., `subprocess.run(cmd, env={"PATH": os.environ.get("PATH", "")})`) MUST NOT false-positive as `shadow_env_subprocess_leak`; 2-hop `env` aliases and `ast.AnnAssign` MUST be tracked; JS `function exec(cmd)` declarations and static strings containing `"+"` MUST NOT false-positive.

### AC-2 (E11-F5 — Config Semantics, Cache Integrity, `AIMarker` Isolation & `scan_*` Parity)
- **AC-2.1 (`GhostCheckConfig` & `init.py` & `ghostcheck.toml`)**:
  - Explicitly specifying `enabled_checks = [...]` in TOML (`ghostcheck.toml` or `[tool.ghostcheck]` in `pyproject.toml`) MUST override the default check set instead of unioning with a 4-item list. When `enabled_checks` is omitted, all checks run by default.
  - `[tool.ghostcheck]` `timeout` MUST undergo the same positive-integer validation as top-level `timeout`.
  - Deep-copy `DEFAULT_CONFIG`, avoid storing raw `"tool"` dict as a top-level config key, fix `get_canary_url()` nearest-directory precedence, and comment out `enabled_checks` by default in `init.py` and repo-root `ghostcheck.toml` (plus safe TOML escaping for `project_name`).
- **AC-2.2 (`AIMarker` Repo-Level Isolation & Deduplication)**:
  - Repo-level `AIMarker.scan_git_history()` MUST run at repo level in `Scanner.scan()` (not cached under an arbitrary single file's fingerprint), and `Scanner._post_process` deduplication MUST preserve distinct `ai_unreviewed_commit` findings instead of collapsing all of them to 1.
- **AC-2.3 (Cache Integrity, `SeverityEngine` & `MAX_FILE_SIZE` Protection)**:
  - `SeverityEngine.adjust_finding()` MUST NOT compute Shannon entropy on masked 8-char `value_preview` or non-secret findings; warm cache-hit runs MUST preserve identical severity to cold runs for `AWS Access Key`, `Private Key`, `Wildcard Origin`, and Go/Java/Dart/Mobile findings.
  - `Scanner._get_cache_meta()` MUST include `custom_patterns`, `load_local_plugins`, and `active_preset`; when `validate_secrets=True`, secret verification MUST NOT be silently skipped by stripped-`_raw_value` cache hits.
  - `Scanner._process_single_file()` and all `scan_*` subcommands MUST enforce `MAX_FILE_SIZE` before invoking built-in plugins; `scan_secrets` MUST include `EntropyScanner`; `scan_ci` MUST match `ciauditor` explicitly (no `"ci"` substring collision with `hallucinationchecker`); `scan_rules` and `scan_ai_supply_chain` MUST execute all matching plugins with per-plugin error handling.
- **AC-2.4 (Windows Path & Ignore-Syntax Consistency)**:
  - `_is_safe_path()` in `Scanner`, `AIMarker`, and `PromptTemplateScanner` MUST use `os.path.normcase(...)` for Windows drive-letter case safety; `PromptTemplateScanner` extension checks MUST be case-insensitive; ignore suggestions in `AIMarker` and `PromptTemplateScanner` MUST include the required colon (`# ghostcheck-ignore: <rule_id>`).

### AC-3 (E11-F6 + Critical CLI, Baseline, Reporter, Honeypot & Ignore/Preset Fixes)
- **AC-3.1 (`cli.py`)**:
  - `severity_threshold` (from TOML or CLI) and `--severity` / `--fail-on` MUST be handled case-insensitively (`.upper()`).
  - Bare `ghostcheck baseline` (missing subcommand) MUST print usage help and exit `2` (never silent Grade A exit `0`).
  - `ghostcheck baseline create` MUST NOT load an existing baseline file before scanning (eliminating the self-wiping baseline bug on second invocation).
  - Scanning a non-existent target path (`ghostcheck scan ./does-not-exist`) MUST print a clear error and exit `2` (never silent Grade A exit `0`).
  - Invalid `timeout` (CLI `--timeout 0` or invalid TOML `timeout`) MUST print a clean error and exit `2` (no unhandled `ValueError` traceback).
  - Replace hardcoded `💡` with `get_icon(..., use_unicode)`; route `--format console --output <file>` summary footer to `output_file`; include `firebase` and `agency` in `list-checks`.
- **AC-3.2 (Reporters)**:
  - `OWASPLLMReporter`: zero ANSI escape leakage under `--no-color` / `--output`; sort `others` by severity rank (not alphabetically) with `.upper()`, line number, and `package` title fallback.
  - `SarifReporter`: non-empty `uri` fallback (`f.get('file') or 'unknown'`), falsy `message` fallback, `package` rule-ID fallback, case-insensitive `_map_severity`.
  - `HTMLReporter`: honor `kwargs.get('output_path')`, `.upper()` severity lookup, `package` title fallback.
  - `ConsoleReporter`: `.upper()` severity in summary counts and remove duplicate sort.
- **AC-3.3 (`honeypot.py`, `init.py`, `presets/manager.py`, `ignorefile.py`)**:
  - `honeypot.py`: reject `\r`, `\n`, and control characters in `--url`.
  - `init --hook`: verify valid git repo/worktree (do not create fake `.git/hooks` in non-git dirs) and refuse to overwrite an existing hook unless `--force` is specified.
  - `PresetManager` / `Scanner`: detect preset from `self.project_root` (not single-file `root_path`), align `react-native` / `fastapi` detection.
  - `IgnoreMatcher`: evaluate `default_ignores` BEFORE user `exclude_patterns` so user negations (`!dist/...`) override defaults.

### AC-4 (Critical & High Security Bypasses, Plaintext Leaks, FPs & Remaining E11-F6 Checkers)
- **AC-4.1 (`ContextAuditor`)**: `_is_doc_file()` MUST inspect basename only and MUST NEVER classify `.rules`, `.cursorrules`, `.windsurfrules`, `.env`, `.json`, `.yml`, `.yaml`, `.tf`, `.xml`, or files under `/rules/` or `/readme/` directories as documentation.
- **AC-4.2 (`EnvScanner`)**: Check `.gitignore` directly (via standalone `IgnoreMatcher` on `.gitignore`) instead of `.ghostcheckignore`; fix unclosed-quote multiline swallow; support `export KEY=VAL`.
- **AC-4.3 (`AstSecretChecker` & `JavaASTScanner` & `Go/Dart AST`)**:
  - `AstSecretChecker`: join `.join([...])` using actual separator `node.func.value.value`, preserve empty segments, deduplicate child nodes in `processed_nodes`, and apply placeholder filtering.
  - `JavaASTScanner`: exempt `@Value("#{...}")` SpEL expressions and non-secret primitive literals (while still flagging hardcoded defaults inside `${key:secret}`), populate `_raw_value`, and check extension before reading files.
  - `GoASTScanner` / `DartASTScanner` / `LogicAuditor`: check file extensions before `open()`, fix Dart `\bprint\b` word boundary (`fingerprint()` FP), quote backreferences, and populate `_raw_value`.
- **AC-4.4 (`LethalTrifectaDetector` & `AgencyAuditor`)**:
  - `LethalTrifectaDetector`: replace non-standard `"WARNING"` severity with `"MEDIUM"` (Python & JS) and remove JS `require` / Python `'copy'` false positives.
  - `AgencyAuditor`: normalize Windows backslashes (`\.agent\rules\`) case-insensitively, add `\b` boundaries on `admin`/`danger`/`destructive`, and tighten `negative_keywords` prefix positioning.
- **AC-4.5 (Zero-Leak & Precision Hardening Across Core Checkers)**:
  - `IaCScanner` & `CIAuditor`: mask secret values in `context` and set `_raw_value` (zero plaintext leak); fix `IaCScanner` `.tfstate` remote backend FP, nested `{}` S3 bug, and K8s `data:` secret detection; fix `CIAuditor` inverted `fastlane_match_git_url_missing`, Docker `@sha256:` FP, braced `echo "${SECRET}"` bypass, and `.example`/`.template` FP.
  - `SecretScanner` + `secret_patterns.json` + `SecretValidator`: lowercase `filename` filter, include `.pem`/`.key`/`.npmrc`/`.pypirc`/`.netrc`, add PKCS#8 `-----BEGIN PRIVATE KEY-----` & `postgresql://`/`mongodb+srv://`/`rediss://` DB URIs, fix Google API key trailing `-` boundary & Stripe vs Clerk `sk_live_` pattern, restrict `SecretValidator` outbound OpenAI calls to genuine OpenAI key formats, and prevent double severity downgrade/upgrade with `SeverityEngine`.
  - `owasp_mapping.json` & `Scanner._resolve_owasp_llm`: map `hallucinated_package` to `LLM09` (making `LLM09` reachable in OWASP LLM report), map all 9 previously `N/A` secret patterns to `LLM02`, map `PrivilegeAuditor` `github_token_*` / `mcp_root_mount` / `mcp_elevated_execution` to `LLM06`, and map active `ShadowAIDetector` / `EnvScanner` / `IaCScanner` / `DartASTScanner` / `TamperAuditor` rules cleanly.
  - `ShadowAIDetector`: fix broken `DEFAULT_AI_SDKS_*` / `allowed_sdks` inverted allowlist logic and scope `local_llm_endpoint` (GSA-04) to known LLM ports/context instead of all `localhost:*` URLs.
  - `MultimodalPolyglotScanner`: eliminate PNG/JPEG `rfind` trailer polyglot bypass AND optimize `_scan_svg_fallback` (fast skip + compiled tag finder) so 500 KB `<desc> * 85000` runs well under `0.2s` (eliminating CI flake).
  - `ContextInflationDetector`: remove `\u3000` (CJK full-width space) and `\ufe00-\ufe0f` (emoji variation selectors) from `zw_chars_class`, reset `run_count` on short-word skip, and fix `\brem\b` stripping.
  - `DataExfiltrationDetector`: fix `'sam'` substring matching `sample.txt` (CRITICAL FP) and require word boundaries for `tainted_vars` in `scan_text()`.
  - `SilentInstaller`: fix scoped npm `@scope/pkg` unpinned bypass and pinned Python `subprocess.run("pip install pkg==1.0", shell=True)` FP.
  - `MCPAuditor`: fix multiline pretty-printed JSON `mcp_custom_registry` bypass, `@latest` floating tag bypass, `MAX_TOKENS` CRITICAL FP, and multi-server `_find_line_number` search start.
  - `PrivilegeAuditor`: fix trailing-slash path bypass (`~/`, `/etc/`, `C:\Users\`), lowercase `filename` in `scan_file`, use `.finditer(line)`, and skip `#` YAML comments.
  - `FirebaseRulesAuditor`: fix `1 == 2` deny-all FP (`(\d+)\s*==\s*\1`), detect `get`/`list`/`create`/`update`/`delete` and `|| true`, and exempt `!(request.auth == null)`.
  - `AgentRulesLinter`: strip leading UTF-8 BOM, add `.agent/rules/`, apply `re.IGNORECASE` on `risky_rules.json`, tighten `'test'`/`'you are'` heuristics.
  - `KillSwitchAuditor`: use function-scope stack (preventing nested function scope wipe) and guard `TypeError` in `_is_truthy_test`.
  - `HallucinationChecker` & `VulnScanner`: use dynamic `f'ghostcheck/{__version__}'` User-Agent, guard non-dict `dependencies`, exempt `npm:` aliases & PEP 508 direct URLs, use UTC-aware timestamps, fix `>= 1.0.0` version parsing, and clean up orphaned `.tmp` files on Windows `os.replace` failure.
  - `GitDiffScanner`: apply `hardening_flags` in `is_git_repo()` and pop `GIT_DIR`/`GIT_WORK_TREE`/`GIT_SSH_COMMAND`/`GIT_ASKPASS`.

### AC-5 (Documentation, Deferred Epic 12 Backlog Recording & Factual Drift)
- Update `docs/specs/_product-backlog.md`: mark `E11-F3`, `E11-F5`, `E11-F6` as `✅` (v1.3.5) and register **Epic 12 (v1.4.0+ Architectural & Deep Checker Hardening)** with all deferred findings (`E12-F1` through `E12-F5`) and clear problem/impact/rationale notes.
- Fix factual drift in `SECURITY.md` (supported `1.3.x`, verified email `luvseldom@hotmail.com`) and `README.md` / `README_zh-TW.md` (replace `"zero-dependency"`/`"零依賴"` with accurate lightweight dependency wording, fix Tests badge link, clarify `check-deps` scope).

### AC-6 (Verification, Independent Review & Release)
- Full `pytest` suite (623 baseline + new v1.3.5 TDD & adversarial regression tests) passes 100%.
- `ghostcheck scan . --offline` achieves Grade A (100/100).
- Version `1.3.5` synchronized atomically across `pyproject.toml`, `src/ghostcheck/__init__.py`, `CITATION.cff`, `uv.lock` (`uv lock --check`), `README.md`, `README_zh-TW.md`, `docs/specs/_product-backlog.md`, and `SECURITY.md`.
- Independent isolated-subagent Pre-Commit & Red Team Review returns explicit `PASS`.
- Release commit created on `main`, tagged `v1.3.5`, and pushed to `origin`.

## 3. Non-Goals (Recorded in Epic 12 for v1.4.0+)

The following architectural and lower-priority items discovered during the v1.3.4 audit are intentionally deferred and recorded in Epic 12 rather than mixed into this patch release:
- **E12-F1**: Refactoring `BaseScannerPlugin.scan()` signature to accept pre-read/truncated `content` from `Scanner` (eliminating 31x redundant file reads and restoring full AC-S8 line truncation) + shared O(log N) `bisect` line-number helper across 12+ checkers.
- **E12-F2**: Per-project LRU-bounded `results_cache` architecture + `PluginManager` static class-attribute `name` registration (eliminating discovery-time instantiation side effects & 3x instantiation) + `PluginLoader` `inspect.isabstract` / multi-class support + dead import cleanup.
- **E12-F3**: Replacing `esprima` (ES2017) with a TS/JSX-capable parser (e.g., tree-sitter); AI-context gating for `KillSwitchAuditor` & `LethalTrifectaDetector`; AST taint tracking & multiline corpus scanning for `RagMemoryAuditor`; parser-aware `PromptTemplateScanner`.
- **E12-F4**: Secondary checker hardening (`APILinter`/`LogicAuditor` string-aware comment stripper & `==?`/`\b` refinements; `DockerRiskChecker` multi-stage `USER` tracking & Compose `user: root`; `MobileConfigAuditor` XML comment stripping; `TamperAuditor` extension filter & >20-line check; `EntropyScanner` `;base64,` & `endswith` cleanup; `HallucinationChecker` `Cargo.toml` wiring & OSV CVSS severity mapping; `ShadowAIDetector` submodule/JSONC/line-offset polish; `DataExfiltrationDetector` dead-code cleanup & CFG validation; `MultimodalPolyglotScanner` >2 MB streaming & UTF-16 EXIF; `JsAstSecretChecker` template expression & `.json` fallback cleanup).
- **E12-F5**: CI matrix expansion (Windows & Python 3.14 runners in `.github/workflows/ci.yml`), `Makefile` `flake8`/`mypy` dev extras alignment, and GitLab SAST v15 schema output support.

## 4. Constraints
- No existing `[Frozen]` specs may be modified.
- Preserve backwards compatibility for existing CLI commands, JSON/SARIF/HTML/Console/OWASP-LLM contracts, and all 623 existing unit tests (updating tests only where an old test explicitly asserted broken behavior, with explicit justification).
- Zero silent `except Exception: pass` blocks; zero plaintext `_raw_value` leakage in outputs/cache/baselines.

## 5. Risks & Rollback Strategy
- **Risk 1 (Self-Scan Regression from `enabled_checks` Override)**: Fixing TOML `enabled_checks` override while repo-root `ghostcheck.toml` lists only 4 checks would reduce self-scan coverage. **Mitigation**: Comment out `enabled_checks` in repo-root `ghostcheck.toml` and `init.py` template, and verify `ghostcheck scan . --offline` achieves Grade A (100/100) with full check coverage.
- **Risk 2 (Existing Test Expectations on Changed Severities/Mappings)**: Changing `LethalTrifectaDetector` `"WARNING"` → `"MEDIUM"`, `hallucinated_package` → `LLM09`, or `EnvScanner` `.gitignore` semantics may require aligning a few existing unit tests. **Mitigation**: Run full `pytest` after each atomic batch and audit every affected test against true security contracts.
- **Risk 3 (Scope Breadth Across Many Checkers)**: Multi-module remediation touches ~30 files. **Mitigation**: Execute in 6 small, functionally atomic steps with targeted test verification per step + full independent isolated-subagent pre-commit & Red Team review before committing.
- **Rollback**: Single atomic release commit on `main` tagged `v1.3.5`; rollback cleanly via `git revert <commit>` and deleting/superseding tag if needed.
