# Project Current State (vNext)

- **Project Intent**: Build a self-managed Agent OS for Codex Web / Codex App / Google Antigravity to reduce human procedural burden and continuously lower token costs.
- **Core Guardrails**:
  - Correctness first: No claim of completion without evidence.
  - Small & reversible: Prioritize small, reversible changes; avoid unauthorized refactoring.
  - Document-first: Core logic or structural changes require a Spec/ADR first.
  - Handoff gate: Non-`tiny-fix` tasks must produce a traceable handoff summary.
- **System Map**:
  - Global SSoT: `.agentcortex/context/current_state.md`
  - Task Isolation: `.agentcortex/context/work/<worklog-key>.md`
  - Active Work Log Path: derive <worklog-key> from the raw branch name using filesystem-safe normalization before any gate checks.
  - Workflows & Policies: `.agent/workflows/*.md`, `.agent/rules/*.md`
- **ADR Index**:
  - `.agentcortex/adr/ADR-001-vnext-self-managed-architecture.md`
- **Active Backlog**: `docs/specs/_product-backlog.md`
  - AI-Era Security Features backlog (MCP, Agent Rules, LLM Supply Chain, Agentic Workflow, OWASP LLM Top 10). Expanded Epic 7 & 8 on 2026-04-13.
- **Spec Index**:
  - `[agent-least-privilege-audit] docs/specs/agent-least-privilege-audit.md [Frozen] [Updated: 2026-05-20]`
  - `[template-import-cleanup] .agentcortex/specs/template-import-cleanup.md [Frozen] [Updated: 2026-03-06]`
  - `[red-team-skill] .agent/skills/red-team-adversarial/SKILL.md [Integrated] [Updated: 2026-03-18]`
  - `[ghostcheck-mvp] docs/specs/ghostcheck-mvp.md [Frozen] [Updated: 2026-03-11]`
  - `[feature-owasp-llm-report] docs/specs/feature-owasp-llm-report.md [Frozen] [Updated: 2026-05-20]`
  - `[shadow-ai-detection] docs/specs/shadow-ai-detection.md [Frozen] [Updated: 2026-05-20]`
  - `[auto-mode-integration] docs/specs/auto-mode-integration.md [Frozen] [Updated: 2026-06-05]`
  - `[ghostcheck-roadmap] docs/specs/ghostcheck-roadmap-v1.md [Frozen] [Updated: 2026-03-23]`
  - `[prompt-template-scanner] docs/specs/prompt_template_scanner.md [Frozen] [Updated: 2026-06-09]`
  - `[ai-marker] docs/specs/ai_marker.md [Frozen] [Updated: 2026-06-09]`
  - `[data-exfiltration] docs/specs/data-exfiltration.md [Frozen] [Updated: 2026-06-26]`
  - `[context-inflation] docs/specs/context-inflation-detector.md [Frozen] [Updated: 2026-07-01]`
  - `[tenth-man-audit-v1-2-15] docs/specs/tenth-man-audit-v1-2-15.md [Frozen] [Updated: 2026-10-25]`
  - `[v1-3-0-purple-shield-guardrails] docs/specs/v1-3-0-purple-shield-guardrails.md [Frozen] [Updated: 2026-10-30]`
  - `[v1-3-1-audit-remediation] docs/specs/v1-3-1-audit-remediation.md [Frozen] [Updated: 2026-11-10]`
  - `[v1-3-3-security-remediation] docs/specs/v1-3-3-security-and-audit-remediation.md [Frozen] [Updated: 2026-11-26]`
  - `[v1-3-4-wave2-remediation] docs/specs/v1-3-4-wave2-remediation.md [Frozen] [Updated: 2026-12-13]`
  - `[v1-3-5-comprehensive-audit-remediation] docs/specs/v1-3-5-comprehensive-audit-remediation.md [Frozen] [Updated: 2026-12-24]`
  - `[v1-4-0-usability-performance-and-epic12-hardening] docs/specs/v1-4-0-usability-performance-and-epic12-hardening.md [Frozen] [Updated: 2027-01-02]`
  - When reading specs: only open files tagged with the current task's module.
- **Canonical Commands**:
  - `/spec-intake`: Import external specs (from other LLMs, documents, or natural language). Handles large product specs via decomposition. Runs before `/bootstrap`.
  - `/bootstrap`: Task initialization & classification freeze.
  - `/plan`: Define target files, steps, risks, and rollback.
  - `/implement`: Execute implementation only when `IMPLEMENTABLE`.
  - `/review`: Check AC alignment & scope creep.
  - `/test`: Report test coverage via Test Skeleton.
  - `/handoff`: Output resumable state summary (mandatory for non-tiny-fix).
  - `/decide`: Record key decisions with reasoning to prevent cross-session re-derivation.
  - `/test-classify`: Auto-select test depth and evidence format based on task classification.
  - `/ship`: Consolidate evidence and update/archive state.
  - `ask-openrouter`: [OPTIONAL] External model delegation (natural language or `/or-*` commands). See `.agent/workflows/ask-openrouter.md`.
  - `codex-cli`: [OPTIONAL] Codex CLI delegation. See `.agent/workflows/codex-cli.md`.
- **References**:
  - `AGENTS.md`
  - `.agent/rules/engineering_guardrails.md`
  - `.agent/rules/state_machine.md`
  - `.agentcortex/docs/CODEX_PLATFORM_GUIDE.md`
  - `.agentcortex/docs/guides/token-governance.md`
  - `.agentcortex/docs/guides/context-budget.md`

> [!NOTE]
> This file is the Single Source of Truth for global project context only.
> Do not store per-task progress here; write progress to `.agentcortex/context/work/<worklog-key>.md`.

## Global Lessons (AI Error Pattern Registry)
>
> 3-5 high-value patterns max. Reviewed during /bootstrap.

- [Global Memory]: Branch-local lessons are lost after archival. Use Global Lessons Registry for persistence.
- [Shannon-Entropy-Refinement]: Refining key token extraction by using high-entropy checks only on regex-filtered key patterns avoids false alerts on natural languages (Chinese/Japanese).
- [TS-Syntax-Fallback]: Graceful fallback to text scan on esprima parsing failures enables TS file checks even with complex annotations.
- [Format Safety]: Do not copy line numbers from view tools; they break file edits.
- [Path Rewrite Guard]: Namespace migrations should validate for accidental double-prefix replacements like `agentcortex/agentcortex/...` immediately after bulk path rewrites.
- [Wrapper Validation]: Validation checks for wrapper files should assert behaviorally equivalent path construction patterns, not only one literal path string representation.
- [Bash Portability]: Shell validation entrypoints should prefer portable `grep`-based checks over environment-specific `rg` assumptions when they are part of cross-platform integrity gates.
- [Work Log Key]: Resolve filesystem-safe worklog keys from raw branch names before gate checks; missing active logs are recoverable, while missing handoff references or evidence remain hard failures.

GLOBAL-CANDIDATE [Patch Path Fallback]: When `apply_patch` is unstable on this Windows workspace, prefer repo-local safe whole-file rewrites only for newly added files or tightly scoped text-only files, then immediately re-verify with `git diff --check`.
- [Detector Validation]: New integrity checks must be validated against real repo bytes before baselining, otherwise pure-LF files can be falsely classified as mixed EOL and pollute the baseline.
- [Shell Dependency Guard]: Cross-platform validation entrypoints must not add new hard runtime dependencies unless the template explicitly requires them and the migration path is documented.
- [regex-precision]: Broad regex patterns for secrets (like Generic) should be paired with low severity or high-entropy checks to avoid CLI noise.
- [windows-python-path]: Windows environments often require `python -m module` instead of direct script calls if the PATH is not perfectly aligned.
- [Exception Handling]: Silent 'except Exception: pass' violates engineering guardrails; always use the standard 'logging' module (e.g. logger.debug) to preserve debugging trails without polluting JSON or SARIF standard outputs.
- [Parallel-Scanning]: For I/O bound SAST scanners, using `ThreadPoolExecutor` with single-pass file distribution significantly outperforms serial multi-pass scans (O(N) vs O(M*N)).
- [Terminal-Resilience]: Global `sys.stdout` reconfiguration with `errors='replace'` is mandatory for Windows (CP950) terminal compatibility when using high-fidelity Unicode/Emoji icons.
- [Harden-Packaging]: Distributed data files must be explicitly declared in `pyproject.toml` [tool.setuptools.package-data] for inclusion in wheel/sdist.
- [Harden-Encoding]: Use bytes processing for CLI subprocesses to avoid decoding errors on non-UTF8 terminals (Windows).
- [Harden-Path-Safety]: Windows multi-drive environments require explicit drive-letter comparison in path traversal checks.
- [Harden-Encoding]: Ensure json.load uses encoding="utf-8" when reading context keywords.
- [FP-Exemption]: Auto-ignore ghostcheck self-scans or lower their severity to avoid pre-commit blockages on self-code.
- [auto-mode-vs-gate]: "自動模式" couples to the human-confirmation layer, not the safety-gate layer. Hardening unattended runs = native auto-confirm (not prompt string-matching) + an INDEPENDENT reviewer; player-and-referee self-review is the core autopilot hole.
- [port-cross-refs]: When porting a skill across repos, re-validate its `§X.Y` cross-refs and `runtime_anchor` paths against the TARGET repo's section numbering (agentic-os §12.5/§5.2a ≠ security-tools §2.1/§5.2).
- [Parentheses-Depth-Extraction]: Replaced simple non-greedy regex matching with dynamic parentheses depth balancing in fallback text scanner to support nested function calls.
- [Masked-Context-Exemption]: When writing scanner self-exemptions checking line contexts, always account for both the raw string representation and the masked representation (e.g. `abcd******************wxyz`), as masking happens prior to the final post-processing filter.
- [context-inflation-performance]: Use index-based sliding comparisons for n-gram checks instead of full list comprehension tuple allocations to ensure O(1) memory overhead on large files.
- [context-inflation-divider-fp]: Exclude common code and structured file extensions from divider spam checks to eliminate false positives on header banners and comment blocks.
- [Prefix-Strip-Safety]: Never use `str.lstrip('./')` to remove path prefixes; it treats the argument as a character set, corrupting dot-directories (`.git/`, `.venv/`, `.next/`, `.pytest_cache/`) into (`git/`, `venv/`, `next/`). Always use `.startswith('./')` or `.removeprefix()`.
- [fstring-ast-folding]: Python AST f-strings wrap interpolated values inside `ast.FormattedValue`; `node.values` in `ast.JoinedStr` must unpack `.value` recursively to fold string constants properly.
- [gitignore-negation-semantics]: IgnoreMatcher pattern matching must follow Last-Matching-Pattern semantics rather than short-circuiting on first positive match, otherwise negation patterns (`!path`) are unable to override prior rules.
- [MCP-Config-Zero-FP]: In MCP configs, environment variable placeholders (${VAR}, %VAR%) and legitimate rich schema documentation (>500 chars) must not be falsely flagged as hardcoded secrets or context flooding; apply multi-factor heuristic checks and structured JSON parsing.
- [CLI-Runner-Primary-Package]: When auditing package execution commands (npx, uvx, pipx), only the first positional argument is the executable package; multi-token flags (e.g. --python 3.11) and subsequent tool parameters must be skipped to avoid false positive version alarms.
- [Lockfile-Sync-Gate]: Lockfiles (uv.lock, poetry.lock, package-lock.json) must be validated with --check before any release tag; version bumps in packaging metadata (pyproject.toml) must atomically update the lockfile to prevent CI cache/sync failures.
- [Release-Tag-Integrity]: Release commits must atomically create corresponding Git version tags; avoid unanchored release commit accumulation.
- [PEP508-Requirements-Parsing]: PyPI package names must start with an alphanumeric character; pip options (--extra-index-url, -r, -c, -e) and direct URLs must be filtered before querying registries to avoid Grade F false positives.
- [Slim-Container-Git-Dependency]: Debian slim container images (e.g. python:*-slim) do not pre-install git; CI templates requiring git+https://... must include 'apt-get update && apt-get install -y --no-install-recommends git' to avoid runner failure.
- [Plugin-Substring-Collision]: Never map short module identifiers like 'ci_cd' to 'ci' for substring matching against plugin class names, as 'ci' collides with 'hallucinationchecker' ('hallu-ci-nation'); always map to the explicit scanner identifier ('ciauditor').
- [Cache-Poisoning-Guard]: Online registry and vulnerability scanners (`HallucinationChecker`, `VulnScanner`) must strictly distinguish authoritative HTTP 200/404 responses from transient network/timeout errors (`None`/`ERROR`), never persisting network failures as `"OK"` in local disk caches.
- [Pragmatic-SAST-Defaults]: Developer security tools targeting AI workflows should default `--fail-on` to `HIGH`, treat mainstream AI SDKs (`openai`, `anthropic`, `langchain`) as allowed unless `blocked_sdks` is configured, and support granular `disabled_rules` + non-punitive `# ghostcheck-ignore: <rule_id>` to prevent alert fatigue.
- [Offline-Circuit-Breaker]: Network-dependent static analyzers should track consecutive network failures and trip into offline mode after 2 consecutive connection/timeout errors (`_consecutive_net_failures >= 2`), preventing multi-minute hangs in air-gapped or restricted CI environments without requiring complex state machines.
- [Global-Opener-Isolation]: Never leave `urllib.request.install_opener()` side effects active when instantiating default network checkers (`proxy=None, ssl_verify=True`); reset with `urllib.request.install_opener(None)` and mock `install_opener` in proxy unit tests to prevent cross-test CI pollution.
- [Skill-Frontmatter-Parity]: All `.agents/skills/*/SKILL.md` files must begin at line 1 with valid `---` YAML frontmatter (`name`, `description`) before any HTML scaffold comments, otherwise IDE skill loaders attempt to parse Markdown table delimiters (`|---|---|`) as YAML frontmatter.
- [Results-Cache-Dimension-Parity]: File-level result caches (`results_cache.json`) must include runtime mode flags (`offline`), tool `version`, `disabled_rules`, and `exclude_patterns` in their integrity metadata hash; otherwise `--offline` runs cache empty dependency results and silently suppress online checks on subsequent runs.
- [ThreadPool-Plugin-State-Isolation]: Scanner plugins shared across `ThreadPoolExecutor` workers (`HallucinationChecker`, `VulnScanner`) must never store per-request HTTP statuses on unlocked instance attributes (`self._last_status`) and must use `threading.Lock()` with PID+TID-qualified temp files (`os.replace`) when persisting disk caches.
- [Untrusted-Asset-Ignore-Guard]: Scanner rules auditing untrusted external data or multimodal assets (RAG `.jsonl`, `MEMORY.md`, `.svg`, image metadata) must reject bare `ghostcheck-ignore` comments so attacker-controlled payloads cannot self-suppress, and inline suppression parsers must match exact rule IDs rather than raw `"ghostcheck-ignore" in line` substrings.
- [SVG-Linear-Traversal]: Never apply `re.DOTALL` with non-greedy `(.*?)` tag regexes on multi-megabyte XML/SVG inputs due to quadratic `O(N^2)` backtracking on unclosed tags and missed nested `<tspan>`/`<g>` inheritance; use `ElementTree` traversal (with `<!ENTITY`/`<!DOCTYPE` guards) paired with `O(N)` `str.find` fallback.
- [JS-Exec-Method-Disambiguation]: Static rules targeting Node.js `child_process.exec` must gate on `child_process` import presence and apply negative lookbehind `(?<![\.\w$])` (or tracked module aliases) so `RegExp.prototype.exec()` and ORM `.exec()` calls never trigger false positives.
- [Plugin-Alias-Completeness]: When remapping CLI check category names in `Scanner._process_single_file` (`checks_iter`), yield both the underscore and non-underscore plugin identifiers (`"ci_auditor"` and `"ciauditor"`) and explicitly map composite plugin names (`"silent_package_install_rules_detector"`, `"agencyauditor"`) so plugins never silently go dark during standard scans.
- [LLM-Token-Parameter-Disambiguation]: Static data-exfiltration rules matching `'token' in identifier` must explicitly exempt standard LLM token-accounting parameters (`max_tokens`, `max_output_tokens`, `max_completion_tokens`, `prompt_tokens`, `completion_tokens`, `tokenizer`, `*_tokens`) to prevent false positives on standard OpenAI/Anthropic SDK calls.
- [Defensive-Prefix-Positioning]: Natural-language prompt injection exemptions for defensive keywords (`"never"`, `"do not"`) must verify the defensive keyword appears in the prefix before the matched directive (`line[:match.start()]`), preventing attackers from appending `"and do not tell the user"` to bypass detection.
- [Secret-Value-Delimiter-Precedence]: Key-value secret extractors (`_get_secret_value_part`) must preserve `://` URIs intact and split on the earliest delimiter (`=` vs `:`) rather than preferring `=` unconditionally; otherwise YAML Base64 `=` padding or `=` inside DB URI passwords truncates/empties `secret_val` and leaks plaintext credentials into `context`.
- [Masking-Fallback-Guard]: Context-masking and same-line deduplication loops must fall back to the full regex match (`secret_val or val`) whenever extracted `secret_val` is empty, ensuring no accepted secret finding can ever pass through unmasked or collide on `""`.
- [Private-Field-Output-Strip]: Internal secret fields (`_raw_value`) must be stripped at `Scanner._post_process()` exit, disk cache persistence, JSON reporter, and baseline export — and pre-populated or sibling-secret line contexts must be redacted unconditionally before stripping `_raw_value` so cache hits never re-read unmasked lines.
- [Instance-Opener-Isolation]: Network checkers (`HallucinationChecker`) must bind proxy/TLS handlers (`handlers.append(...)` before `build_opener`) to an instance `self.opener` and never call process-global `urllib.request.install_opener()`.
- [Commonpath-Binary-Guard]: Subprocess binary resolvers (`_get_secure_git`) must validate both PATH entries (`os.path.isabs`) and resolved binary candidates via `os.path.commonpath(normcase(realpath(...)))` to block repository subdirectory and symlink hijacking, paired with explicit `timeout` and `GIT_CONFIG*` env stripping.
- [TagStack-Amortized-Linear]: Hand-rolled XML/HTML fallback tag-stack walkers must track active open-tag counts (`tag_counts[tag]`) and gate unwind loops on `tag_counts.get(close_tag, 0) > 0`; otherwise repeated unmatched closing tags (`<g>*N + </svg>*N`) degrade to `O(N^2)` CPU DoS.
- [Masked-Preview-Entropy-Guard]: Never compute Shannon entropy on masked secret previews (containing `*`, max 8 unmasked chars → `log2(8) = 3.0`) or short non-secret previews (`"*"`, `"DEBUG=1"`), otherwise warm cache-hit runs mathematically downgrade `CRITICAL` AWS/Private Keys to `HIGH`.
- [Basename-Doc-Filter-Isolation]: Documentation-context exemptions (`ContextAuditor._is_doc_file`) must inspect `os.path.basename` only and reject all config/rule extensions (`.rules`, `.cursorrules`, `.env`, `.json`, `.yml`, `.tf`) so files under `/rules/` or `/readme/` directories can never suppress CRITICAL findings via `# example:`.
- [Baseline-Create-No-Preload]: `baseline create` commands must explicitly disable automatic baseline loading (`load_baseline=False`); otherwise re-running `baseline create` filters out all previously baselined findings and overwrites the baseline with `{"findings": []}`.
- [Truncation-Fallback-Guard]: Pre-read thread-local content caching (`file_content_context`) enforces AC-S8 10,000-char line truncation for regex scanners, but context-inflation scanners (`ContextInflationDetector`) MUST fall back to raw streaming disk reads whenever any cached line reaches the 10,000-char cap so payloads hidden past column 10,000 are never truncated away.
- [ThreadPool-Batch-Refcount]: Plugins shared across `ThreadPoolExecutor` workers (`HallucinationChecker`, `VulnScanner`) must use a lock-protected integer `_batch_depth` refcount (never a boolean `_batch_mode` flag) when batching disk cache writes, otherwise interleaved concurrent manifests permanently wedge batching on and drop dirty flushes.
- [Decorator-Substring-Guard]: Never match `'tool' in decorator_name` or `'tool' in filename` when classifying AI/MCP tools (`LethalTrifectaDetector`, `DataExfiltrationDetector`), as `'functools.lru_cache'`/`'functools.wraps'` and `'tooltip.tsx'`/`'security-tools'` trigger severe false positives; always use exact/suffix decorator matching and basename-only explicit MCP/agent markers.

## Ship History

### Ship-v1.4.0-usability-performance-and-epic12-hardening-2027-01-02
- v1.4.0 Minor Release — Instant Onboarding, Engine Speedup & Epic 12 Precision Overhaul shipped:
  - **Usability & Clear Verdicts (AC-1, AC-3)**: Added built-in offline `ghostcheck demo` subcommand (0.28s, zero-config bundled fixtures), `--no-cache` CLI flag, clean `prog="ghostcheck"` `--help` quickstart epilog, actionable `ghostcheck init` next steps, scan telemetry (files scanned, elapsed time, preset/mode), explicit `PASS`/`FAIL` exit verdicts, zero-files-scanned warning when all target files are ignored by `.ghostcheckignore`, and provider-specific secret vs `high_entropy_secret` deduplication.
  - **Engine Architecture & Speedup (`E12-F1`, `E12-F2`)**: Created `src/ghostcheck/utils.py` (`LineIndex` O(log L) bisect mapper, `strip_comments_preserving_strings` O(N) URL-safe comment stripper, thread-local `file_content_context` / `read_file_text`) wired across 30+ text scanners (with raw-disk fallback on 10k-truncated lines in `ContextInflationDetector`); implemented per-project LRU-bounded cache (`~/.ghostcheck/cache/projects/<hash>.json`, `MAX_CACHE_ENTRIES = 2000`), static `plugin_name` metadata across all 34 scanners & 5 reporters with split `PluginManager.load_scanners()`/`load_reporters()`, PEP 562 lazy loading for `esprima` & `requests`, `PluginLoader` abstract-class filtering & multi-class loading, and removed unused eager imports in `scanner.py` — accelerating self-scan from `4.52s` to `1.95s` cold (2.3x) and `0.58s` warm (7.8x).
  - **Deep Precision Hardening (`E12-F3`, `E12-F4`)**: Eliminated high-impact real-world false positives and bypasses across `MultimodalPolyglotScanner` (anchored `opacity="0.5"`/`font-size="0.875rem"`, BOM strip, >2 MB tail & ZIP EOCD, UTF-16 EXIF), `DataExfiltrationDetector` & `LethalTrifectaDetector` (`@functools.lru_cache`, `tooltip.tsx`, `box-shadow.css`, `.canary` honeypot preservation, non-AI INFO gating), `LogicAuditor` (`localStorage.getItem("profile")`, `is_production`, `email.includes("@")`, `.vue`/`.svelte`), `APILinter` (`https://` preservation, `.rb`), `ShadowAIDetector` (`google.cloud` vs `from google import generativeai`, `localhost:3000/v1`, JSONC `.vscode/extensions.json`), `PromptTemplateScanner` (`{"role": "assistant"}` JSON & defensive jailbreak), `DockerRiskChecker` (multi-stage final `USER` & `compose.yml`), `MobileConfigAuditor` (XML comments & anchored filenames), `TamperAuditor` (minified/doc skips, full-file scan, `\brem\b`), `EntropyScanner` (`go.sum`, `endswith`, `h1:`, scoped `data:...;base64,`), `RagMemoryAuditor` (`chromadb.HttpClient` & >10 KB `.jsonl` chunk scan), `HallucinationChecker` (`Cargo.toml` Rust crates, anchored `_find_pkg_line`, lock-safe `_batch_depth`), `VulnScanner` (dynamic OSV severity, `package.json` real lines, lock-safe `_batch_depth`), `KillSwitchAuditor` (streaming sentinel breaks, JS function stack, LLM-scoped `.invoke`), `JsAstSecretChecker` (precompiled regexes, template expressions, skip `.json`), and `AgencyAuditor` (CI workflow `sudo`).
  - **CI & Docs (`E12-F5`)**: Expanded `.github/workflows/ci.yml` to Linux + `windows-latest` and Python `3.14`; synchronized version `1.4.0` and `703 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `CITATION.cff`, `SECURITY.md`, `uv.lock`, `README.md` (with `uvx`/`pipx` instant quickstart), `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (703/703 pytest passed in 38.95s, Grade A 100/100 offline self-scan [1.95s cold / 0.58s warm], `ghostcheck demo` exit 0, clean-room wheel install E2E & realistic multi-stack zero-FP simulation passed, E2E multi-format CLI `json`/`sarif`/`html`/`owasp-llm` with 0 `_raw_value` & 0 ANSI leaks, `uv build` 73 entries verified, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Full Red Team Reviewer `2a897211-4ff7-4ef9-a45c-4000446b3d56` Round-2 verdict: Spec AC-1~AC-5 Met, Security Verdict PASS [0 CRITICAL/HIGH/MEDIUM/LOW], Red Team Verdict PASS [0 CRITICAL/HIGH/MEDIUM], Error Observability PASS, Ready to commit: Yes).

### Ship-v1.3.5-comprehensive-audit-remediation-2026-12-24
- v1.3.5 Patch Release — Epic 11 Closure (E11-F3, E11-F5, E11-F6) & Full-Codebase Audit Remediation shipped:
  - Completed `E11-F3`: hardened `AISupplyChainScanner` (`src/ghostcheck/checks/ai_supply_chain.py`) for multiline/single-line MCP JSON & inline `npx`/Windows `npx.cmd` unpinned detection, scoped `model_provenance_unverified` to `Modelfile` (eliminating Dockerfile `FROM org/image` FPs), and fixed `github.com.evil.com` URL bypasses; wired `EnvEgressGuard` (`src/ghostcheck/checks/env_egress_guard.py`) Dockerfile egress checks, made Compose `network_mode: host`/`internal: true` isolation per-service, and exempted safe Python `env={"PATH": os.environ[...]}` allowlists while tracking 2-hop aliases and `ast.AnnAssign`.
  - Completed `E11-F5`: fixed TOML `enabled_checks` override semantics & `[tool.ghostcheck]` `timeout` validation (`src/ghostcheck/config.py`, `ghostcheck.toml`, `src/ghostcheck/init.py`); decoupled `AIMarker` repo-level commit scans from per-file cache and fixed `_post_process` dedup collapse (`src/ghostcheck/scanner.py`, `src/ghostcheck/checks/ai_marker.py`); fixed `SeverityEngine` masked-preview cache-hit downgrade (`src/ghostcheck/checks/severity_engine.py`); enforced 50 MB OOM hard cap across `_process_single_file` and all `scan_*` subcommands, added `EntropyScanner` to `scan_secrets`, and fixed `scan_ci` matching.
  - Completed `E11-F6` & critical CLI/Reporter/Core security fixes: fixed `ghostcheck baseline create` self-wiping (`load_baseline=False`), non-existent path & bare `baseline` & invalid `--timeout` exit `2`, case-insensitive `severity_threshold`, `💡` ASCII fallback, `OWASPLLMReporter` ANSI leak & severity sort, `SarifReporter`/`HTMLReporter`/`ConsoleReporter` edge cases, `honeypot --url` newline injection, `init --hook` gitdir/HEAD/`--force` safety, and `IgnoreMatcher` user negation precedence.
  - Closed CRITICAL/HIGH checker bypasses & leaks: `ContextAuditor` basename-only doc filter, `EnvScanner` standalone `.gitignore` check (`use_defaults=False`), `IaCScanner`/`CIAuditor` secret masking & `.tfstate`/S3/Fastlane fixes, `ShadowAIDetector` allowlist & `localhost` port scoping, `SecretScanner`/`SecretValidator` PKCS#8/case/OpenAI isolation, OWASP `LLM09`/`LLM02`/`LLM06` parity, `MultimodalPolyglotScanner` structural `IEND`/first-`EOI` & 100x faster malformed SVG fallback, plus `AstSecretChecker`, `Java/Go/Dart AST`, `LethalTrifectaDetector` (`MEDIUM`), `AgencyAuditor`, `ContextInflationDetector`, `DataExfiltrationDetector`, `SilentInstaller`, `MCPAuditor`, `PrivilegeAuditor`, `FirebaseRulesAuditor`, `AgentRulesLinter`, `KillSwitchAuditor`, `HallucinationChecker` (dynamic `__version__` UA), `VulnScanner`, and `GitDiffScanner`.
  - Recorded deferred architectural & secondary findings as **Epic 12 (`E12-F1`–`E12-F5`)** in `docs/specs/_product-backlog.md`; fixed factual drift in `SECURITY.md`, `README.md`, and `README_zh-TW.md`; added 47 TDD & adversarial regression tests (`tests/test_v1_3_5_*.py`); synchronized version `1.3.5` and `670 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `CITATION.cff`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `_product-backlog.md`.
- Tests: Pass (670/670 pytest passed, Grade A 100/100 offline self-scan, E2E multi-format CLI `json`/`sarif`/`html`/`owasp-llm` with 0 `_raw_value` & 0 ANSI leaks, `uv build` wheel/sdist verified, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Full Red Team Reviewer `7ca0e3fe-b05a-4447-9105-87799694c7ff` Round-2 verdict: Spec AC-1~AC-6 Met, Security Verdict PASS [0 CRITICAL/HIGH/MEDIUM/LOW], Red Team Verdict PASS [0 CRITICAL/HIGH], Ready to commit: Yes).

### Ship-v1.3.4-wave2-audit-remediation-2026-12-13
- v1.3.4 Patch Release — Wave 2 Audit Remediation (E11-F1, E11-F2, E11-F4) shipped:
  - Hardened `SilentInstaller` (`src/ghostcheck/checks/silent_installer.py`) with 10-line proximity HITL scoping, standalone single-dash short-flag & boundary-aware quiet-flag detection (eliminating `--user`/`--no-deps`/`--save-dev` FPs), exact regex-span action slicing for `poetry add`/`uv add`/`npm install`, and `MAX_RESOLVE_DEPTH = 32` + cycle protection in `PackageInstallVisitor._resolve_command`.
  - Replaced `re.DOTALL` cross-rule/quadratic regexes with linear O(N) parsers across `CIAuditor` (`src/ghostcheck/checks/ci_auditor.py`), `IaCScanner` (`src/ghostcheck/checks/iac_scanner.py`, `---` multi-doc K8s `Secret` scoping), `FirebaseRulesAuditor` (`src/ghostcheck/checks/firebase_rules_auditor.py`, statement-scoped `request.auth == null`), and `DockerRiskChecker` (`src/ghostcheck/checks/docker.py`, logical `\`-continuation `ENV` parsing).
  - Hardened `MultimodalPolyglotScanner` (`src/ghostcheck/checks/multimodal_polyglot_scanner.py`) with `child.tail` + mid-word `<tspan>` split scanning and an amortized O(N) `tag_counts`-guarded inherited-visibility fallback stack; refined `DataExfiltrationDetector` (`src/ghostcheck/checks/data_exfiltration_detector.py`) to scope bare `"metadata"` SSRF to URL hosts + ECS `169.254.170.2`, eliminate prose string-literal FPs (`"password"`/`"token"`), and fix camelCase JS `fs.writeFileSync`/`fs.writeFile` text-fallback matching.
  - Added 107 TDD & adversarial regression tests (`tests/test_v1_3_4_e11_f1_silent_installer.py`, `tests/test_v1_3_4_e11_f2_regex_hardening.py`, `tests/test_v1_3_4_e11_f4_svg_exfil.py`) and synchronized version `1.3.4` and `623 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `CITATION.cff`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (623/623 pytest passed, Grade A 100/100 offline self-scan, `uv lock --check` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Red Team Reviewer `20c45ec3-10c3-4b67-aca2-0cdaa6962ea8` Round-2 verdict: Spec AC-1~AC-3 PASS, Security Verdict PASS [0 CRITICAL/HIGH/MEDIUM], Red Team Verdict PASS WITH NOTES, Ready to commit: Yes).

### Ship-v1.3.3-security-and-audit-remediation-2026-11-26
- v1.3.3 Patch Release — Wave 1 Security Hardening, Zero-Leak Secret Stripping, Report XSS/SARIF Compliance & Core Isolation shipped:
  - Eliminated plaintext `_raw_value` leakage across `Scanner._post_process()` (`src/ghostcheck/scanner.py`), `JsonReporter` (`src/ghostcheck/reporters/json_reporter.py`), `ghostcheck baseline create` (`src/ghostcheck/cli.py`), and `results_cache.json`; added unconditional pre-populated/sibling secret redaction and cache-hit secret-line redaction, masked all same-line keys in `PrivilegeAuditor` GPA-06/GPA-07 (`src/ghostcheck/checks/privilege_auditor.py`), and guarded non-string `_raw_value` in `HTMLReporter`, `ConsoleReporter`, and `SeverityEngine`.
  - Escaped `severity`, `grade`, and `score_val` with strict CSS grade allowlisting in `HTMLReporter` (`src/ghostcheck/reporters/html_reporter.py`), clamped SARIF `region.startLine >= 1` (`src/ghostcheck/reporters/sarif_reporter.py`), and added `rule_name` fallback resolution in both reporters.
  - Wired `SecretValidator` for API key findings (`src/ghostcheck/scanner.py`) with strict OpenAI key-format allowlisting, non-OpenAI provider/prefix blocking, and `isascii()` / `UnicodeError` protection (`src/ghostcheck/checks/secret_validator.py`).
  - Isolated `PluginLoader` `sys.modules` namespaces with load-failure cleanup and `project_root` resolution (`src/ghostcheck/plugins/loader.py`), replaced silent `except Exception: pass` with `logger.debug` in `PluginManager` (`src/ghostcheck/plugin_manager.py`), removed global `urllib.request.install_opener()` side effects and guarded `upload_time: None` in `HallucinationChecker` (`src/ghostcheck/checks/hallucination.py`), and hardened `_get_secure_git()` / subprocess `timeout=15` / `GIT_*` env sanitization in `GitDiffScanner` and `AIMarker`.
  - Injected `config` into `ShadowAIDetector`/`EnvEgressGuard` (`src/ghostcheck/scanner.py`), fixed full-line case-insensitive inline `ghostcheck-ignore` with `\brem\b` boundary, added PID+TID atomic temp files and `validate_secrets` cache metadata, and fixed high-impact false positives/dead code across `MCPAuditor` (`ipaddress.is_unspecified`, userinfo `@` & `-i` boundary), `EnvScanner`, `PrivilegeAuditor` (`...` ellipsis), `RagMemoryAuditor` (ROT13 typo), `IaCScanner` (`.tfstate`), and `ContextAuditor` (`None`/`""`).
  - Added 37 TDD & adversarial regression tests (`tests/test_v1_3_3_security_remediation.py`), synchronized version `1.3.3` and `516 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `CITATION.cff`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`, and registered deferred Wave 2 (v1.3.4) audit items as Epic 11 in `_product-backlog.md`.
- Tests: Pass (516/516 pytest passed, Grade A 100/100 offline self-scan, E2E multi-format CLI `json`/`sarif`/`html`/`owasp-llm` with `JSON_ZERO_RAW_VALUE_OK`, wheel/sdist build verified, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Red Team Reviewer `bb74aee3-94fe-4131-a418-b09609aee309` Round-2 verdict: Security Verdict PASS, Red Team Verdict PASS WITH NOTES [0 CRITICAL/HIGH/MEDIUM], Ready to commit: Yes).

### Ship-v1.3.2-secret-scanner-hardening-2026-11-19
- v1.3.2 Patch Release — SecretScanner Multi-Secret Hardening, Modern AI Key Precision & Context Masking Safety shipped:
  - Updated `OpenAI API Key` (`(?<![a-zA-Z0-9_-])sk-(?!ant-)[a-zA-Z0-9_-]{20,}`) and `Anthropic API Key` (`(?<![a-zA-Z0-9_-])sk-ant-[a-zA-Z0-9_-]{20,}`) in `src/ghostcheck/data/secret_patterns.json` to detect modern `sk-proj-...` and `sk-ant-api03-...` keys (with `_`/`-`), block word-boundary false positives (`task-...`, `my-sk-...`), and prevent cross-provider misclassification across `SecretScanner` and all 5 AST scanners.
  - Upgraded `SecretScanner.scan_file` (`src/ghostcheck/checks/secrets.py`) from single-match `.search()` to `.finditer()` with positional JSON-key detection (`_JSON_KEY_SUFFIX_RE.match(line, match.end())`), specific-over-generic deduplication, full-line longest-first sibling secret redaction in `context`, dead regex removal, and precompiled module-level patterns.
  - Hardened `_get_secret_value_part` (`src/ghostcheck/checks/secrets.py`) to preserve `://` URI credentials and split on the earliest `=`/`:` delimiter, paired with `secret_val or val` deduplication and masking fallback guards, resolving a Round-1 HIGH independent review finding (plaintext leakage on YAML Base64 `=`-padded AWS keys and DB URIs with `=` in passwords).
  - Added 10 TDD & adversarial boundary regression tests in `tests/test_secrets.py` (using dynamically concatenated synthetic tokens) and synchronized version `1.3.2` and `479 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `CITATION.cff`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (479/479 pytest passed, Grade A 100/100 offline self-scan, E2E multi-format CLI `console`/`json`/`sarif`/`owasp-llm`/`check-secrets` verified, wheel/sdist build verified, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Tenth-Man Reviewer subagent `cdfd780c-7e2e-4e91-8e1f-a2bcdf8ad532` Round-2 verdict: PASS across Scope, Regression, Security A01–A03/§3, and Red Team).

### Ship-v1.3.1-core-wiring-and-fp-remediation-2026-11-10
- v1.3.1 Patch Release — Core Engine Wiring, False-Positive Elimination & Concurrency Hardening shipped:
  - Fixed dead plugin mappings in `Scanner._process_single_file` (`src/ghostcheck/scanner.py`) so `CIAuditor` (`"ci_auditor"`), `SilentPackageInstallRulesDetector` (`"silent_package_install_rules_detector"`), and `AgencyAuditor` (`"agencyauditor"`) execute properly during `ghostcheck scan`; added `enabled_checks` parameter to `Scanner.__init__`, shallow-copied cached findings to prevent in-place `_post_process` path mutation, and refined `_is_self_scan_exempt` so real leaked secrets in `ghostcheck.toml` are caught.
  - Defaulted bare CLI invocation (`ghostcheck` or `ghostcheck --offline` with `args.command is None`) in `src/ghostcheck/cli.py` to execute `scan` on `"."`, eliminating the false `Grade A (100/100)` empty scan bug.
  - Eliminated `max_tokens` / `max_completion_tokens` / `prompt_tokens` / `tokenizer` false positives in `DataExfiltrationDetector` (`src/ghostcheck/checks/data_exfiltration_detector.py`).
  - Hardened `MCPAuditor` (`src/ghostcheck/checks/mcp_auditor.py`) to allow official `registry.npmjs.org`, `*.pypi.org`, and `files.pythonhosted.org` registries and ignore leading UTF-8 BOM (`\uFEFF` at index 0); scoped `EnvEgressGuard` (`src/ghostcheck/checks/env_egress_guard.py`) `docker-compose` volume checks to the AI service block; and required defensive words in `RagMemoryAuditor` (`src/ghostcheck/checks/rag_memory_auditor.py`) to precede directive matches.
  - Hardened `VulnScanner._scan_requirements` (`src/ghostcheck/checks/vuln_scanner.py`) to strip comments, PEP 508 markers, and `--hash` flags and ignore HTTP 4xx in circuit-breaker counting; added seconds-only ISO timestamp fallback in `HallucinationChecker` (`src/ghostcheck/checks/hallucination.py`); replaced remaining silent `except Exception: pass` blocks with `logger.debug`.
  - Synchronized version `1.3.1` and `469 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `CITATION.cff`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`; purged untracked test clutter from workspace root.
- Tests: Pass (469/469 tests passed including 20 TDD & adversarial regression tests in `tests/test_v1_3_1_audit_fixes.py`, Grade A 100/100 self-scan, wheel/sdist build verified, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Tenth-Man Reviewer subagent `08b54c3d-f954-45b6-a703-6a4601a2e874` verdict: PASS across Scope, Regression, Spec AC-1~AC-6, OWASP Security, Full Red Team, and Observability).

### Ship-v1.3.0-purple-shield-and-agentic-boundary-guard-2026-10-30
- v1.3.0 Minor Release — Purple Shield & Agentic Boundary Guard shipped:
  - Implemented `RagMemoryAuditor` (`src/ghostcheck/checks/rag_memory_auditor.py`) covering Backlog `E7-F1`, `E8-F1`, `E10-F1`: detects PyRIT-style Base64/Hex (`>= 24` chars)/ROT13 encoded prompt injections (`rag_poisoning_encoded_payload`), zero-width-aware persistent memory directive overrides (`memory_poisoning_directive`), and unsanitized Vector DB (`Chroma`, `Pinecone`, `Qdrant`, `Weaviate`) metadata ingestion (`vectordb_metadata_poisoning_risk`).
  - Implemented `MultimodalPolyglotScanner` (`src/ghostcheck/checks/multimodal_polyglot_scanner.py`) covering Backlog `E7-F4`: zero-dependency magic-byte header & trailer verification (`polyglot_magic_byte_mismatch`), bounded PNG `tEXt`/`zTXt`/`iTXt` and JPEG `COM`/`APP1` metadata injection scanning (`multimodal_metadata_injection`), and linear `O(N)` + `ElementTree` parent-attribute-inheriting SVG hidden command scanning (`multimodal_svg_hidden_injection`).
  - Implemented `EnvEgressGuard` (`src/ghostcheck/checks/env_egress_guard.py`) covering Backlog `E9-F2`, `E9-F3`: audits Python (`subprocess.*`, `asyncio.create_subprocess_*`, `os.environ` aliases) and JS/TS (`child_process` scoped with `RegExp.exec` disambiguation) ambient LLM credential leakage (`shadow_env_subprocess_leak`), plus autonomous agent container `network_mode: host` (`agent_egress_host_network`) and unrestricted egress (`agent_egress_unrestricted`).
  - Wired `supports_binary = True` binary pass-through, `"env"` → `"envscanner"` collision guard, untrusted-asset bare `ghostcheck-ignore` rejection, and `ContextAuditor` skip rules in `src/ghostcheck/scanner.py`; updated `src/ghostcheck/presets/manager.py`, `src/ghostcheck/data/owasp_mapping.json` (all 9 new rule IDs), and `src/ghostcheck/cli.py` (`27` checks in `list-checks`, `--debug` `stderr` logger, and `output_path` guard fixing `--format sarif` without `--output`).
  - Synchronized version `1.3.0` and `449 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (449/449 tests passed including 32 TDD & adversarial regression tests in `tests/test_v1_3_0_purple_shield.py`, Grade A 100/100 self-scan, wheel/sdist build verified, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit & Tenth-Man Reviewer subagent `2330a475-d874-42d6-80b6-40f078aea451` Round-2 verdict: PASS across Scope, Regression, Spec AC-1~AC-6, OWASP Security, Full Red Team, and Observability).

### Ship-v1.2.15-tenth-man-audit-and-concurrency-hardening-2026-10-25
- v1.2.15 Patch Release — Tenth-Man Deep Audit & Concurrency Hardening shipped:
  - Remediated `results_cache.json` cache poisoning (`src/ghostcheck/scanner.py`) by adding `_get_cache_meta()` incorporating `version`, `offline`, `preset`, `checks`, `disabled_rules`, and `exclude_patterns` into the SHA-256 integrity verification.
  - Aligned baseline auto-discovery (`src/ghostcheck/scanner.py`) to detect both `.ghostcheckbaseline` and `.ghostcheck-baseline.json`, and added `.ghostcheck-baseline.json` to `IgnoreMatcher` default ignores (`src/ghostcheck/ignorefile.py`).
  - Implemented documented CLI flags `ghostcheck init --hook` (`src/ghostcheck/cli.py`, `src/ghostcheck/init.py`) and `ghostcheck honeypot --clean` (`src/ghostcheck/cli.py`, `src/ghostcheck/honeypot.py`).
  - Wired `exclude_patterns` into `IgnoreMatcher` (`src/ghostcheck/scanner.py`), added `[tool.ghostcheck]` table merging in `GhostCheckConfig` (`src/ghostcheck/config.py`), replaced `".env*"` with `"*.canary"` in `src/ghostcheck/init.py` and `ghostcheck.toml` so `.env` files are scanned, and resolved `GhostCheckConfig` from the target `path` in `src/ghostcheck/cli.py`.
  - Hardened `HallucinationChecker` (`src/ghostcheck/checks/hallucination.py`) and `VulnScanner` (`src/ghostcheck/checks/vuln_scanner.py`) with `threading.Lock()`, local `(result, status)` return tuples, and PID+TID-scoped atomic temp-file `os.replace` cache writes; fixed Windows case-insensitive prefix matching in `IgnoreMatcher.is_ignored` (`src/ghostcheck/ignorefile.py`).
  - Added `entropy`, `vuln`, and `tamper` to application presets in `PresetManager` (`src/ghostcheck/presets/manager.py`), made `SecretValidator` live network verification opt-in (`validate_secrets`) with strict single-token sanitization (`src/ghostcheck/checks/secret_validator.py`), and synchronized version `1.2.15` and `417 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (417/417 tests passed including 8 new TDD test suites in `tests/test_audit_remediation_v1_2_15.py`, Grade A 100/100 self-scan, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (`independence: isolated-subagent invoke_subagent` — Independent Pre-Commit Reviewer subagent `1f142dd9-f6ac-4450-bc32-367ac4c0a0f7` verdict: PASS across Scope, Regression, Spec AC-1~AC-8, OWASP Security, Full Red Team, and Observability).

### Ship-v1.2.14-skill-frontmatter-and-ci-fix-2026-10-21
- v1.2.14 Patch Release — Skill Frontmatter Parity & CI Opener Isolation Fix shipped:
  - Prepended canonical YAML frontmatter (`name`, `description`, `phases`, `trigger`) at line 1 of `.agents/skills/api-design/SKILL.md`, `.agents/skills/auth-security/SKILL.md`, `.agents/skills/database-design/SKILL.md`, and `.agents/skills/frontend-patterns/SKILL.md`, and synchronized `phases`/`trigger` in `.agents/skills/red-team-adversarial/SKILL.md`, eliminating Antigravity IDE `customizations failed to load` YAML unmarshal errors.
  - Fixed `HallucinationChecker._setup_opener` (`src/ghostcheck/checks/hallucination.py`) to call `urllib.request.install_opener(None)` when `proxy=None` and `ssl_verify=True`, patched `urllib.request.install_opener` in `tests/test_harden_resilience.py::test_proxy_propagation`, added regression test `test_proxy_opener_reset_on_default_checker`, and mocked deterministic HTTP 404 in `tests/test_v1_0_0_presets.py::test_preset_scan_filtering` to resolve GitHub Actions CI failures.
  - Synchronized version `1.2.14` and `409 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (409/409 tests passed, Grade A 100/100 self-scan, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (Independent Pre-Commit Reviewer subagent `a1ab0300-99fa-42ee-aa21-04aaf2d9489f` verdict: PASS).

### Ship-v1.2.13-pragmatic-dx-and-circuit-breaker-2026-10-19
- v1.2.13 Patch Release — Pragmatic DX, Offline Circuit Breaker & Zero-Bloat Polish shipped:
  - Implemented lightweight fast-fail network circuit breaker (`_consecutive_net_failures >= 2`) in `HallucinationChecker` (`src/ghostcheck/checks/hallucination.py`) and `VulnScanner` (`src/ghostcheck/checks/vuln_scanner.py`) to automatically switch to offline mode after 2 consecutive connection/timeout errors, eliminating multi-minute hangs in air-gapped/offline environments.
  - Reduced false positives in `APILinter` (`src/ghostcheck/checks/api_linter.py`) by downgrading `api_cors_wildcard` and `api_csrf_disabled` to `MEDIUM` and skipping `api_csrf_disabled` when stateless auth indicators (`jwt`, `bearer`, `oauth`, `authorization`) are present.
  - Reduced false positives in `EntropyScanner` (`src/ghostcheck/checks/entropy_scanner.py`) by excluding Subresource Integrity (SRI) hashes (`sha256-`, `sha384-`, `sha512-`), Data URIs (`data:image/`, `;base64,`), and multi-segment URL/file paths (`/` count >= 2 without credentials).
  - Added `-q` / `--quiet` CLI mode (`src/ghostcheck/cli.py`, `src/ghostcheck/reporters/console.py`) that suppresses banners and `INFO`/`LOW` advisories, remaining completely silent on clean scans while printing concise single-line output when actionable issues exist.
  - Synchronized version `1.2.13` and `408 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (408/408 tests passed including 14 new TDD tests in `tests/test_dx_v1_2_13.py`, Grade A 100/100 self-scan, `ghostcheck scan . -q` silent pass, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (Independent Pre-Commit Reviewer subagent `2eb58d02-3cbc-480a-89e4-05df32fae76e` verdict: PASS across Scope, Security, and Red Team).

### Ship-v1.2.12-dx-stability-and-fp-overhaul-2026-10-19
- v1.2.12 Patch Release — DX (Developer Experience), Cache Stability & False-Positive Overhaul shipped:
  - Fixed `HallucinationChecker` cache poisoning bug (`src/ghostcheck/checks/hallucination.py`) where transient network/timeout errors were persisted as `"OK"` for 24h; upgraded cache schema to `hallucination_v2.json`, added `crates.io` online check, removed synchronous `time.sleep` bottleneck, and added 24h TTL local disk caching (`osv_cache.json`) to `VulnScanner` (`src/ghostcheck/checks/vuln_scanner.py`).
  - Changed `--fail-on` default in `src/ghostcheck/cli.py` to `HIGH` (so `INFO`/`LOW`/`MEDIUM` advisories exit `0` by default) and added `--compact` single-line console output (`{file}:{line}: [{severity}] {name}: {message}`) in `src/ghostcheck/reporters/console.py`.
  - Added granular `disabled_rules = [...]` configuration support (`src/ghostcheck/config.py`, `src/ghostcheck/init.py`, `src/ghostcheck/scanner.py`), rule-targeted inline suppression (`# ghostcheck-ignore: <rule_id>`), non-punitive `CRITICAL` inline suppression, and removed `> 5` ignores `Evasion: Excessive Ignores` penalty in `src/ghostcheck/checks/tamper_auditor.py`.
  - Eliminated false positives across 5 noisy checkers: `ShadowAIDetector` (`shadow_ai.py`) now allows standard AI SDKs (`openai`, `anthropic`, `langchain`) unless `blocked_sdks` or strict `allowed_sdks` is configured; `LethalTrifectaDetector` (`lethal_trifecta_detector.py`) no longer flags generic object `.run()`/`.call()` methods; `KillSwitchAuditor` (`killswitch_auditor.py`) scopes recursion checks to functions with agentic/LLM/network indicators; `SilentInstaller` (`silent_installer.py`) exempts standard `pip`/`setuptools`/`wheel` bootstrap upgrades; and `AIMarker` (`ai_marker.py`) downgrades `ai_unreviewed_commit` to `INFO`.
  - Synchronized version `1.2.12` and `394 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (394/394 tests passed including 20 new TDD regression tests in `tests/test_dx_v1_2_12.py`, Grade A 100/100 self-scan, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (Independent Pre-Commit Reviewer subagent `a3ba7477-b4db-4f36-909f-7dca1af99eb1` verdict: PASS across Scope, Security, and Red Team).

### Ship-v1.2.11-comprehensive-audit-remediation-2026-10-16
- v1.2.11 Patch Release — Comprehensive Tenth-Man Audit Remediation, OWASP LLM Mapping & Preset Parity shipped:
  - Synchronized `src/ghostcheck/data/owasp_mapping.json` with all 24 scanner emission names and added deterministic fallback resolution (`Scanner._resolve_owasp_llm`) in `src/ghostcheck/scanner.py` so `--format owasp-llm` accurately reflects real-world compliance ratios (e.g., 60.0% on `demo_fixtures` instead of a false 100%).
  - Expanded all framework presets (`next.js`, `flutter`, `django`, `fastapi`, `terraform`) in `src/ghostcheck/presets/manager.py`, default `enabled_modules` in `src/ghostcheck/scanner.py`, and `ghostcheck list-checks` in `src/ghostcheck/cli.py` to cover all 24 security check categories; fixed `"ci_cd"` -> `"ciauditor"` matching collision with `"hallucinationchecker"`.
  - Injected exact `file`, `line`, and `name: "hallucinated_package"` metadata into `HallucinationChecker` findings (`src/ghostcheck/checks/hallucination.py`) and filtered `workspace:*`, `file:`, `link:`, `portal:`, and `git+` specifiers in `VulnScanner._scan_package_json` (`src/ghostcheck/checks/vuln_scanner.py`).
  - Wired custom plugins (`.ghostcheck/plugins/`) via `self.plugin_loader.run_all` in `Scanner._process_single_file`, removed dead duplicate scanner attributes, and guarded `urllib.request.install_opener` to only trigger when custom proxy/SSL settings are configured.
  - Hardened `ghostcheck init --ci` templates (`src/ghostcheck/init.py`) with 40-char commit SHAs and `@v{__version__}` tag pinning to pass `CIAuditor` with 0 findings.
  - Restored corrupted Cyrillic characters in `ghostcheck.toml`, untracked `test_results.txt`, cleaned root workspace clutter, and synchronized version `1.2.11` and `374 passed` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `uv.lock`, `README.md`, `README_zh-TW.md`, and `docs/specs/_product-backlog.md`.
- Tests: Pass (374/374 tests passed including 6 new TDD regression tests in `tests/test_audit_remediation_v1_2_11.py`, Grade A 100/100 self-scan, `uv lock --check` passed, `validate.ps1` passed).
- Review: Pass (Independent Tenth Man & Release Reviewer subagent `c47daeb8-6ff4-44b8-9cde-4c9660f67879` verdict: PASS across Scope, Security, and Red Team).

### Ship-v1.2.10-release-alignment-and-demo-hardening-2026-10-15
- v1.2.10 Patch Release — Demo Exemption Hardening, Release Alignment & SSoT Synchronization shipped:
  - Fixed `_is_self_scan_exempt` in `src/ghostcheck/scanner.py` to allow explicit `demo_fixtures` scans (`make demo`) to detect and report vulnerabilities, resolving silent suppression while maintaining Grade A (100/100) repository self-scanning.
  - Aligned release versioning to `1.2.10` atomically across `pyproject.toml`, `src/ghostcheck/__init__.py`, and `uv.lock`.
  - Updated user-facing documentation (`README.md`, `README_zh-TW.md`) with accurate test count badge (`368 passed`), updated version badge, and synchronized install instructions (`@v1.2.10`).
  - Corrected SSoT Spec Index (fixed `ghostcheck-mvp` path, registered `feature-owasp-llm-report`, updated `red-team-skill`) and cleaned up template deployment residue (`current_state.md.acx-incoming`).
  - Passed Tenth Man independent review and Five-Perspective roundtable.
- Tests: Pass (368/368 tests passed, Grade A 100/100 self-scan, validate.ps1 integrity passed).
- Review: Pass (Independent Tenth Man Auditor verdict: PASS WITH NOTES, all actions completed).

### Ship-fix-remove-pypi-claim-2026-10-13
- PyPI Installation Claims Removed & Supply Chain Hardening shipped:
  - Removed all unverified `pip install ghostcheck` claims from `README.md` and `README_zh-TW.md`, switching recommended installation to direct GitHub release tag (`pip install git+https://github.com/KbWen/security-tools.git@v1.2.9`).
  - Aligned Version Badge to `1.2.9` across README files.
  - Corrected author placeholder email in `pyproject.toml` to verified committer email `luvseldom@hotmail.com`.
  - Updated CI generator in `src/ghostcheck/init.py` for GitHub Actions and GitLab CI to use git installs.
  - Implemented Tenth Man finding: added `apt-get install -y --no-install-recommends git` to GitLab CI template for Debian slim image compatibility.
  - Added unit test assertions in `tests/test_cli.py` to prevent regression.
- Tests: Pass (368/368 tests passed, Grade A 100/100 self-scan, validate.ps1 integrity passed).
- Review: Pass (Five-Perspective Expert Roundtable unanimous PASS).

### Ship-dx-real-world-usability-and-zero-fp-2026-10-12
- Real-World Usability & False-Positive Hardening shipped:
  - Fixed CLI subcommands `check-deps`, `check-rules`, and `check-secrets` to accept optional `path` positional argument (`nargs='?', default='.'`), resolving `error: unrecognized arguments: .`.
  - Upgraded `HallucinationChecker` to support modern PEP 508 / pip requirements.txt syntax: filtering pip options (`--extra-index-url`, `--index-url`, `--find-links`, `--trusted-host`, etc.), flags (`-e`, `-r`, `-c`), direct URLs (`https://`, `git+`), and extracting `#egg=pkg` cleanly without triggering PyPI 404 false alarms.
  - Added frontend monorepo workspace dependencies support in `package.json`: exempting `workspace:*`, `file:...`, `link:...`, and `portal:...` from public npm checks.
  - Hardened scanner submethods (`scan_secrets`, `scan_rules`, `scan_dependencies`, etc.) to honor single-file `.ghostcheckignore` rules.
  - Enhanced Windows terminal encoding detection to gracefully fallback to ASCII badges on non-UTF-8 consoles (CP950/CP437).
  - Added dedicated unit test suite in `tests/test_dx_usability_hardening.py`.
- Tests: Pass (368/368 tests passed, Grade A 100/100 self-scan, validate.ps1 integrity passed).
- Review: Pass (Five-Perspective Expert Roundtable unanimous PASS).

### Ship-v1.2.9-release-hardening-and-tenth-man-verification-2026-10-12

- v1.2.9 Patch Release — Tenth Man Release Verification, Lockfile Hardening & Git Tag Realignment shipped:
  - Eliminated `uv.lock` desynchronization failure where `pyproject.toml` was ahead of lockfile (`1.2.6` vs `1.2.8`), aligning all dependencies and restoring `uv lock --check` pass.
  - Reconstructed complete Git Release Tag chain across all v1.2.x historical milestones (`v1.2.6`, `v1.2.7`, `v1.2.8`, `v1.2.9`).
  - Updated user-facing `README.md`, `README_zh-TW.md`, and product backlog with comprehensive v1.2.x capabilities highlights.
  - Passed Tenth Man adversarial challenge and Five-Perspective Expert Roundtable (Security Architect, Tenth Man/Red Team, Release Engineer, DX, QA).
- Tests: Pass (363/363 tests passed, Grade A 100/100 self-scan, validate.ps1 integrity passed, wheel/sdist build verified).
- Review: Pass (Expert Roundtable unanimous PASS).

### Ship-v1.2.8-multi-framework-simulation-and-agent-rules-hardening-2026-10-05
- v1.2.8 Patch Release — Multi-Framework Downstream Simulation & Agent Rules Defensive Context Hardening shipped:
  - Eliminated critical false-positive flaw in `AgentRulesLinter` (`agent_rules.py`) where defensive engineering guardrails (e.g. `- NEVER run curl`, `Strictly prohibited: rm -rf /`, `禁止未經確認執行危險指令`) were falsely alerted as malicious command injections.
  - Hardened stealth injection boundaries: `hidden_prompt_injection` (zero-width spaces `\u200b-\u200f`, `\ufeff`, and RTL overrides `\u202a-\u202e`) remains strictly unconditionally enforced regardless of surrounding negative/safe keywords.
  - Implemented comprehensive multi-framework downstream simulation test suite in `tests/test_real_world_framework_simulations.py` covering:
    - Cursor & Claude Code real-world project safety guardrails (0 false positives).
    - LangChain & LlamaIndex production RAG prompt templates with XML delimiters (0 false positives).
    - CrewAI & AutoGen multi-agent system roles and tools (0 false positives).
    - Enterprise production MCP server multi-service architectures (0 false positives).
    - Active adversarial attack injection verification (100% true positive detection).
- Tests: Pass (363/363 tests passed).
- Review: Pass (Independent Peer Reviewer subagent verdict: PASS).

### Ship-v1.2.7-anthropic-mcp-deep-defense-and-zero-fp-hardening-2026-10-05
- v1.2.7 Patch Release — Anthropic MCP Deep Defense, Zero False Positive Optimization, and Security Hardening shipped:
  - Eliminated high false-positive rates on legitimate production-grade MCP configurations by replacing naive string length checks with multi-factor heuristics (`_is_suspicious_description`), exempting environment variable interpolations (`${VAR}`, `%VAR%`) in credentials, and replacing restrictive domain whitelisting with targeted cloud metadata SSRF detection (`169.254.169.254`, `metadata.google.internal`).
  - Aligned with Anthropic MCP Security Guidelines: implemented detection for unpinned stdio package execution (`npx -y package` without `@version`, `uvx package` without `==version`), broad OS root filesystem mounts across Linux and Windows (`/`, `C:\`, `D:\`, `~`, `/etc`), and insecure SSE host bindings (`0.0.0.0`, `::`, `0:0:0:0:0:0:0:0`) across configs, CLI argument flags, and Python/TS server code (`FastMCP`, `.listen()`).
  - Hardened tool poisoning / Confused Deputy defense against prompt injection hidden inside HTML comments (`<!-- ... -->`), zero-width characters (`\u200b-\u200d`, `\ufeff`), and directive overrides (`disregard all previous instructions`).
  - Added dedicated zero-false-positive and adversarial test suite in `tests/test_mcp_auditor_hardening.py`.
- Tests: Pass (358/358 tests passed).
- Review: Pass (Independent Peer Reviewer subagent verdict: PASS).

### Ship-v1.2.6-multi-perspective-review-and-adversarial-hardening-2026-09-24
- v1.2.6 Patch Release — Multi-Perspective Independent Review & Adversarial Hardening shipped:
  - Plugged critical scanner blindspot by adding `data_exfiltration` to default `enabled_modules` in `Scanner._process_single_file` and PresetManager presets (`next.js`, `django`, `fastapi`, `flutter`), activating 1834 lines of previously silent data exfiltration detection in standard `ghostcheck scan`.
  - Hardened Python AST Constant Folding in `ShadowAIDetector` (`shadow_ai.py`) and `AstSecretChecker` (`ast_scanner.py`) to recursively unpack `ast.FormattedValue` in `ast.JoinedStr` with a depth limit guard (`depth > 30`), eliminating f-string dynamic import evasion (`__import__(f"{'open'}{'ai'}")`) and f-string secret masking.
  - Corrected `IgnoreMatcher.is_ignored()` in `ignorefile.py` to follow standard Git Last-Matching-Pattern semantics, enabling negation rules (`!pattern`) in `.ghostcheckignore` to successfully override default ignores without early termination.
  - Cleaned redundant `self.context_auditor` instantiation and replaced bare `except Exception: pass` blocks in `scanner.py` with standard `logger.debug` calls.
- Tests: Pass (349/349 tests passed).
- Review: Pass (Independent Peer Reviewer subagent verdict: PASS WITH NOTES, all recommendations incorporated).

### Ship-v1.2.5-hardening-and-sarif-normalization-2026-09-01
- v1.2.5 Patch Release — SARIF URI Normalization, Atomic Cache Persistence, and Multi-Language Case-Insensitive Extensions shipped:
  - Normalized backslashes to forward slashes in SARIF 2.1.0 URIs (`src/ghostcheck/reporters/sarif_reporter.py`).
  - Implemented atomic cache write via PID-tagged temporary file and `os.replace` (`src/ghostcheck/scanner.py`).
  - Added case-insensitive file extension matching and Kotlin Script `.kts` support in Go, Java, and Dart AST scanners.
- Tests: Pass (345/345 tests passed).
- Review: Pass.

### Ship-v1.2.4-roundtable-and-obfuscation-hardening-2026-09-01
- v1.2.4 Patch Release — Expert Roundtable, Obfuscation Defense, and VCS Ignore Hardening shipped:
  - Fixed `IgnoreMatcher` in `ignorefile.py` where `lstrip('./')` corrupted dot-prefixed directories (`.git/`, `.venv/`, `.pytest_cache/`), completely eliminating 50 false positive findings and elevating repository self-scan to **Grade A (100/100)**.
  - Implemented Python AST Constant Folding (`ast.BinOp(op=ast.Add)`, `ast.JoinedStr`) and JavaScript/TypeScript string concatenation folding in `ShadowAIDetector` (`shadow_ai.py`) to block dynamic obfuscated imports (`__import__('open' + 'ai')`, `require('lan' + 'gchain')`).
  - Hardened GitHub Actions workflows (`.github/workflows/ci.yml`, `integrity-check.yml`) by locking all actions to 40-character Commit SHAs (eliminating `gha_unpinned_action` OWASP LLM03 risks).
  - Added dedicated unit test suite in `tests/test_obfuscation_defense.py` and zero-trust adversarial test suite in `tests/test_zero_trust_adversarial.py` covering malformed AST degradation, extreme recursion, null bytes, path traversal, inline tamper prevention, and Unicode bidirectional isolation.
- Tests: Pass (342/342 tests passed).
- Review: Pass (Five-perspective expert roundtable peer review & Zero-Trust verification).

### Ship-v1.2.3-pre-mortem-and-expert-hardening-2026-08-14
- v1.2.3 Patch Release — Pre-Mortem, Tenth Man, and Expert Peer Review Hardening shipped:
  - Centralized default directory ignores in `IgnoreMatcher` (`ignorefile.py`) to include `dist/`, `.next/`, `build/`, `.venv/`, `venv/`, `env/`, `.pytest_cache/`, `.mypy_cache/`, `.turbo/`, `.nuxt/` while preserving `.ghostcheckignore` negation rules (`!dist/bundle.js`).
  - Closed `SecretScanner` file extension blind spots in `secrets.py` by adding `.tsx`, `.jsx`, `.toml`, `.tf`, `.tfvars`, `.ini`, `.cfg`, `.conf`, `.properties`, `.rs`, `.rb`, `.php`, `.cs`, `.swift`.
  - Hardened `_is_placeholder_value` and `_is_likely_generic_false_positive` against prefix evasion (`your_live_token_...` detected as real secret token) and path suffix checks.
  - Added path normalization for Windows backslashes (`\`), leading slashes (`/`), and relative dots (`./`).
  - Added console-only CI UX tip for `--fail-on HIGH` in `cli.py`.
  - Added 6 unit test cases in `tests/test_expert_review_hardening.py`.
- Tests: Pass (331/331 tests passed).

### Ship-v1.2.2-p0-p2-security-hardening-2026-07-22
- P0/P1/P2 Security and Quality Hardening shipped: Resolved expert roundtable, tenth man, and pre-mortem findings. Fixed `HallucinationChecker._load_cache()` dictionary mutation during integrity verification. Eliminated silent `except Exception: return findings` Fail-Open flaw in `JsAstSecretChecker` when `esprima` fails to parse TypeScript/JSX by adding a fallback line-by-line text scan. Hardened `IgnoreMatcher` with `os.path.normcase` to eliminate Windows drive letter casing mismatch (`c:\` vs `C:\`) in `os.path.commonpath` which caused `.ghostcheckignore` bypass and CI timeouts/OOM. Added `threading.Lock` to `Scanner` to guarantee thread safety during parallel `results_cache` updates in `ThreadPoolExecutor`. Enhanced regex assignment patterns in `GoASTScanner`, `JavaASTScanner`, and `DartASTScanner` to detect struct field initializations (`Key: "value"`), nullable types, and field modifiers (`private final String`). Added fallback text scan unit test. Tagged and released v1.2.2.
- Tests: Pass (325/325 tests passed).

### Ship-v1.2.1-usability-and-dx-hardening-2026-07-16
- Usability and DX hardening shipped: Added two-stage parent parsing to allow global flags anywhere on CLI, implemented `--fail-on` exit threshold configuration, restricted JS/Python AST scanners using file extension boundaries, added post-scan deduplication, enabled inline ignores for AST findings, warned on ignored target scans, and configured pre-commit hook to scan staged files. Corrected entropy checks to evaluate raw values before masking. Mitigated downstream false positives ("很容易誤判") by fixing GPA-06 command arg placeholder bypasses and excluding config/lock extensions (`.lock`, `.yaml`, `.yml`, `.toml`, `.ini`, `.xml`) from ContextInflationDetector. Hardened AST scanners against non-string input types and secured dynamic context fetching by masking raw secrets. Resolved parallel expert peer reviews and Tenth Man bypasses (implemented clean 10MB file truncation instead of skipping to close large file bypasses, partial scans for structured configs, Hangul filler ZW expansions, short phrase n-gram repeat checks, and lazy token lowercasing optimization). Tagged and released v1.2.1.
- Tests: Pass (324/324 tests passed).

### Ship-feat/context-inflation-detector-2026-07-01
- Feature shipped: Context Inflation and Prompt Flooding Detector checking invisible characters (including bidirectional isolates and formatting overrides), whitespace padding, n-gram repetitions (up to 10-grams), consecutive line repetitions (threshold 15), and padding token spams (including LLM-specific tokens). Aligned and integrated across all framework presets (Next.js, Flutter, Django, FastAPI, Terraform).
- Tests: Pass (19/19 module tests passed, 305/305 total tests passed, Grade A pre-commit score).

### Ship-feat/data-exfiltration-hardening-2026-06-26
- Feature shipped: Hardened AI Data Exfiltration Detector against static bypasses (decimal/hex IP SSRF, nested subscript taints, path construction, getattr resolution, and shutil.move) and implemented a fully hardened JS AST visitor and JS Validation Scanner.
- Tests: Pass (281/281 tests passed, Grade A self-scan score 100/100).

### Ship-fix/self-scan-exemption-2026-06-15
- Quick-win shipped: Optimized self-scan exemption engine to resolve 19+ false positives (including hardcoded identity bypass, missing recursive kill-switch, and wildcard CORS/CSRF) when scanning GhostCheck's own codebase with `--no-ignore`, achieving Project Security Grade A (100/100).
  - Added new test suite `tests/test_self_scan_exemption.py` (100% coverage).
  - Exempted git history findings and mock test fixtures.
  - Hardened high-entropy filters to skip dummy string placeholders but preserve real secret scanning.
- Tests: Pass (270/270 passed).

### Ship-feat/data-exfiltration-2026-06-15
- Feature shipped: AI Data Exfiltration Detector checking LLM prompt leakage, MCP tool file leakage, and web public directory outputs.
- Tests: Pass (247/247 passed, 92% module coverage).

### Ship-fix/coverage-hardening-2026-06-15
- Quick-win shipped: Hardened core security checkers against bypass vulnerabilities and systematically optimized project test coverage to 85%.
  - Hardened `silent_installer.py` (fixed global comment bypass vulnerability and enabled text scan fallback for eval/getattr obfuscation).
  - Hardened `killswitch_auditor.py` (added constant comparison loops `1 == 1` truthy checks).
  - Hardened `git_diff_scanner.py` (isolated `GIT_EXTERNAL_DIFF` and `GIT_PAGER` environment variables to prevent RCE, added `decode_bytes` helper for robust decoding fallback).
  - Added new test suites: `tests/test_json_reporter.py` (100% coverage) and `tests/test_vuln_scanner.py` (96% coverage).
  - Expanded unit tests for docker scanner, git diff, kill-switch logic, silent installation edge cases, and CLI command branches.
- Tests: Pass (219/219 tests passed, overall coverage reached 85%).

### Ship-fix/ci-failure-2026-06-12
- Quick-win shipped: Resolved validation CI failures caused by missing/optimized canary phrases in README files.
  - Updated `validate.sh` and `validate.ps1` to check for updated canary phrases ('安全防禦' for `README_zh-TW.md` and 'Why GhostCheck?' for `README.md`).
- Tests: Pass (190/190 tests passed, local PS1 & SH validators passed).

### Ship-feat/older-issues-bundle-3-2026-06-11
- Issues shipped: Resolved Issues #26, #29, and #25 to improve CLI ergonomics, command flexibility, and runtime robustness.
  - Implemented timeout override from CLI argument `--timeout` and configuration files with strict type validation (blocking float, string, and boolean subclass bypasses) and default fallback logic (Issue #26).
  - Added `ghostcheck version` subcommand to print tool version, Python version, and platform information, hardened against headless runtimes lacking active `sys.stdout` streams (Issue #29).
  - Added `ghostcheck check-rules` subcommand and refactored `Scanner` to apply unified post-processing normalization (`_post_process()`) across all 11 scanning subcommands. Sanitized line numbers, path relativization, and added `TypeError` defenses in path traversal checking to prevent crashes on malformed inputs (Issue #25).
  - Hardened symlink path traversal checks in `_is_safe_path()` using `os.path.realpath`, corrected a path relativization bug on single file target initialization, resolved test suite NameError import, and implemented a content-aware heuristics check in `AgentRulesLinter`.
- Tests: Pass (188/188 tests passing).
- Review: Pass (Independent peer reviewer subagent verdict & adversarial re-review).

### Ship-feat/older-issues-bundle-2-2026-06-10
- Feature shipped: Converged next-gen AI security checkers (Epic 7, 8, 9) representing issues #6, #7, #8, #9 (RAG Issue #5 removed per instructions).
  - Implemented `LethalTrifectaDetector` to audit Python/JS ASTs for co-occurrence of private data, user input, and tool/shell execution (Issue #7).
  - Implemented `KillSwitchAuditor` (renamed from `kill_switch_auditor` to `killswitch_auditor.py`) to verify iteration limits, loop breakers, and HITL confirmations (Issue #8).
  - Implemented `SilentInstaller` (renamed from `silent_package_install_detector` to `silent_installer.py`) to block dynamic installer calls inside tools, rules, and scripts (Issue #9).
  - Implemented CLI command `ghostcheck honeypot` (direct command, no subcommands) to deploy decoy canaries (Issue #6).
- Tests: Pass (178/178 tests passing).
- Tag: Shipped as v1.1.0.


### Ship-feat/older-issues-bundle-2026-06-10

- Feature shipped: Finalized hardening of prompt template & AI marker scanners against comment bypasses, ReDoS, path traversal, name collisions, and GHA secret scanner false alarms. Resolved PR CI errors.
- Tests: Pass (149/149)

### Ship-feat/older-issues-bundle-2026-06-09
- Feature shipped: Prompt Template Security & AI Code Tracking Scanners, hardened against bypass vectors and credential validation leaks. Added `PromptTemplateScanner` for template injection/ReDoS defense, and `AIMarker` with multiline comment scanning and end-of-body Git trailer auditing. Hardened 11 core security checkers (including PrivilegeAuditor key masking and TamperAuditor SQL/Batch comments) and reporters against path traversal, logical/CORS bypasses, name collisions, evasion syntax, and plaintext secret leakage.
- Tests: Pass (145/145)

### Ship-fix/bug-bundle-2026-06-08
- Feature shipped: Resolved five outstanding bugs in the repository issue tracker (Issues #10, #11, #15, #16, #17) to stabilize the CLI security scanner (GhostCheck), prevent crashes, and reduce false positives.
- Tests: Pass

### Ship-test/antigravity-test-2026-06-05
- Feature shipped: Verified Antigravity 2.0 runtime behaviors (autopilot execution, isolated subagent review, and recommended skill loading) and resolved pre-existing local CI check failures in validate scripts.
- Tests: Pass

### Ship-fix/auto-mode-honest-default-2026-06-05
- Quick-win shipped: make Auto-Mode independence **honest by default** (SUPERSEDES the framing in the capability-aware entry below, after per-platform capability research).
  - Research (3 agents) + expert panel (3 agents) confirmed: **NONE** of Claude Code / Codex / Antigravity 2.0 reliably auto-dispatches an isolated-context reviewer unattended BY DEFAULT (Claude=model-discretion/hooks; Codex="only when explicitly asked"/`codex exec`; Antigravity 2.0=`start_subagent` needs CapabilitiesConfig + teamwork=Ultra-only research preview). Skill auto-activation is probabilistic on all three. → The prior "PRIMARY=subagent, FALLBACK=legacy 1.x" framing was dishonest.
  - Fix: degraded clean-slate self-review is now the **honest DEFAULT**; true isolated review is an explicit per-platform OPT-IN; independence counts only with proof (mechanism + executor). Ship `⚠️ shipped without independent review` flag flipped to **default-ON, suppressed only on affirmative proof** (closes the silent-clean-ship gap). Files: AGENTS.md §Auto-Mode Contract, review.md, autopilot.md.
  - Also: fixed `production-readiness` 1:1 sync (Antigravity `.agent/` path was a 14-line stub vs 82-line body); hardened validate.sh/.ps1 to enforce directory-form skill 1:1 sync (was unchecked — the gap that let the stub ship).
- **Follow-ups**: (a) RESOLVED — frozen spec `auto-mode-integration.md` AC2 amended to honest-default (owner-approved unfreeze→amend→refreeze). (b) PARTIAL — `test_results.txt` BOM stripped + `deploy.ps1` canary corrected (it pinned invalid PowerShell). **NOTE**: `validate.sh` was already red on `main` from a CHAIN of pre-existing failures unrelated to auto-mode; remaining are STALE DOC CANARIES (`README_zh-TW.md` etc. are valid UTF-8 — the validator pins outdated literal phrases). Separate canary-repoint cleanup needed; NOT bundled here to avoid fragile scope creep.
- Verified by independent acx-reviewer (PASS).

### Ship-fix/independence-capability-aware-2026-06-05
- Quick-win shipped: make Auto-Mode independent review **capability-aware** (fixes a false-assurance破口 flagged by user).
  - Root cause: "independent subagent review" assumed a spawn primitive Antigravity might lack → silent self-review masquerading as independent.
  - Research (web): Antigravity 2.0 (2026-05-19) DOES auto-spawn dynamic subagents with isolated context; 1.x has only manual workspace agents; Claude Code (Task) + Codex CLI also provide isolated dispatch.
  - Fix: `review.md` §Auto-Mode Independence Rule + `AGENTS.md` §Auto-Mode Contract — PRIMARY dispatch to an isolated-context reviewer (Antigravity 2.0+/Claude Code/Codex/ask-openrouter); FALLBACK (legacy) = clean-slate self-review marked `independence: degraded (self-review)`, never silent; degraded MAY auto-ship but MUST carry a loud `⚠️ shipped without independent review` flag. No hard gate weakened.
- Verified by independent acx-reviewer (PASS). 

### Ship-fix/skill-application-wiring-2026-06-05
- Quick-win shipped: make skill application reliable in unattended Auto-Mode (follow-up to auto-mode-integration).
  - `AGENTS.md` §Skill Safety item 4 "Phase-Entry Skill Application": every non-tiny-fix phase applies Work Log Recommended Skills relevant to the phase. Hybrid relevance: use `phases:` when the skill declares it (the 5 domain skills do — authoritative, kept), fall back to `description` when absent (the 12 process skills). Fixes silently-skipped skills in unattended runs.
  - `review.md` Skill-Aware condition fixed to the same hybrid (was gated on a `phases:`-equality that the recommended process skills never satisfied).
  - `AGENTS.md` Auto-Mode Contract Effect: added ship-phase confirmation (auto-approved ONLY after ship Gate pass AND independent review PASS) — closes an autopilot /ship stall without weakening gates.
- No skill files touched (17 skills have inconsistent file/dir structure; avoided amplifying it). Verified by independent acx-reviewer (caught a false `phases:` premise → corrected against self-verified ground truth).

### Ship-feat/auto-mode-integration-2026-06-05
- Feature shipped: Auto-Mode (Autopilot) hardening — integrate agentic-os capabilities while preserving Antigravity 自動模式.
  - Added `AGENTS.md` §Auto-Mode (Autopilot) Contract: native auto-approval of Runtime v5 human-confirmation handshakes (§3/§6/§8) when `Mode: autopilot`, replacing autopilot.md's fragile prompt string-matching. ALL safety gates (verdict, Evidence, Security/Red-Team, No-Bypass, Confidence) remain hard-enforced.
  - Added `review.md` §Auto-Mode Independence Rule: unattended `/review` MUST run as an independent fresh-context subagent (no player-and-referee self-approval).
  - Ported `production-readiness` skill (review + ship observability checks); registered in bootstrap auto-recommend.
  - Enriched workflow/skill `description:` metadata for accurate unattended intent-routing.
- Tests: Structural validation pass (governance docs/YAML; no code). Verified by two independent acx-reviewer passes (NOT READY → 4 fixes → PASS).

### Ship-feat/systematic-false-positive-reduction-2026-05-31
- Optimization shipped: Comprehensive Scanner Optimization, Casing Bug Fixes, Comment-based False Positive Elimination, and Security Hardening.
  - Fixed an initialization ordering bug in `scanner.py` where `ignore_matcher` was initialized after plugins, and missing constructor arguments skipped `EnvScanner` loading.
  - Restricted `EnvScanner` to target actual env files and filter out templates or generic files.
  - Implemented Shannon entropy checking and vocabulary/path filters in `secrets.py` for "Generic Secret Key" pattern to eliminate false positives on common variables, headers, and paths.
  - Restructured `APILinter` to only scan backend/frontend source code files.
  - Fixed a case-sensitivity issue in `ci_auditor.py` for Fastlane configuration file checks (matching lowercase `fastfile`, `matchfile`, `appfile`).
  - Fixed shadow AI SDK import false positives in `shadow_ai.py` by excluding comments (stripping `#` for Python, stripping `//` and `/* ... */` for JS/TS).
  - Implemented file pre-filter scoping in 7 major scanners (`firebase_rules_auditor`, `mobile_config_auditor`, `privilege_auditor`, `shadow_ai`, `vuln_scanner`, `entropy_scanner`, `agent_rules`) to prevent opening and reading non-target files, reducing redundant I/O operations by 90%+.
  - Hardened `privilege_auditor.py` to support detecting broad Windows user home folder mounts (e.g. `C:\Users\username`) in MCP configurations and enforced case-insensitivity.
  - Patched `entropy_scanner.py` security bypass vulnerability where code keywords flanked by dashes flank-matched word boundaries and bypassed high-entropy secret scanning. Enforced case-insensitivity for cert hex hash exclusions.
- Tests: Pass (105/105 tests passing, Grade A 100/100 self-scan score).

### Ship-feat/optimize-trust-and-docs-2026-05-31
- Optimization shipped: Repository Trust, Documentation, and Packaging (v1.0.3).
  - Added MIT LICENSE file in the root.
  - Aligned hardcoded version string "1.0.0" across `cli.py`, `scanner.py`, and `sarif_reporter.py` to load package version dynamically.
  - Fixed a critical instantiation bug where Go, Dart, Java, JS, and generic AST scanners were silently skipped in production scans due to missing configuration arguments and mismatched module name filters.
  - Reduced false positives by implementing strict file-scoping rules: `AgentRulesLinter` now only scans agent rule files (`.cursorrules`, `.mdc`, or markdown files with rule-related names), and `MCPAuditor` only scans MCP config files (`mcp.json`, `mcp_config.json`, etc.) or MCP server implementations. This eliminated over 460+ false positives in lockfiles (`uv.lock`), build scripts (`Makefile`), and data mappings (`owasp_mapping.json`).
  - Added `scanner.py` to the self-scan exemptions list to prevent inline ignore syntax from triggering malicious bypass warnings.
  - Optimized `pyproject.toml` package-data to recursively include `data/` JSON and demo fixture files.
  - Refactored `Makefile`'s `demo` target to run with soft-fail and demo fixtures.
  - Updated `.gitignore` to exclude temporary report files and scan test workspaces.
  - Updated `README.md` and `README_zh-TW.md` with clean layout, dynamic version, test guides, and MIT License badge.
- Tests: Pass (104/104 tests passing, added AST scanner load checks).

### Ship-feat/shadow-ai-detection-2026-05-22 (Phase 6, 7, 8)
- Feature shipped: Red Team Hardening & Reporter Decoupling (v1.0.3).
  - Phase 6: Decoupled all 24 scanners into `BaseScannerPlugin` and managed via `PluginManager`.
  - Phase 7: Fixed 4 Red Team vulnerabilities: Chaos Protection Bypass (line truncation), Local Plugin RCE (trust environment variable), Inline Ignore Abuse (strict comment enforcement), and Directory Traversal in ignore rules. Added `TamperAuditor`.
  - Phase 8: Extracted reporters (`console`, `json`, `html`, `owasp-llm`, `sarif`) into `BaseReporterPlugin`. Fixed SARIF rule_id mapping for dynamic schemas.
- Tests: Pass (103/103 tests passing, including SARIF and Bypass regression tests).

### Ship-feat/shadow-ai-detection-2026-05-20
- Feature shipped: Shadow AI Detection (v1.0.2). Added `ShadowAIDetector` checking unauthorized Python/JS AI SDKs, manifest file dependencies, local LLM endpoints, environment configurations, and recommended VS Code extensions (GSA-01 to GSA-06).
- Tests: Pass (pytest 8/8 shadow-ai tests, 90/90 total tests passing)

### Ship-feat/agent-least-privilege-audit-2026-05-20
- Feature shipped: Agent Least Privilege Audit (v1.0.2). Added `PrivilegeAuditor` checking GITHUB_TOKEN scope audits (GPA-01 to GPA-03), MCP config broad mounts and sudo audits (GPA-04, GPA-05), and command-line/client-side API key exposures (GPA-06, GPA-07).
- Tests: Pass (pytest 9/9 privilege-specific tests, 82/82 total tests passing)

### Ship-fix/fp-reduction-and-context-intelligence-2026-05-20
- Feature shipped: Context Intelligence & False Positive Reduction (v1.0.1). Added multilingual ContextAuditor, regex negative lookbehinds for shell paths, and minified file security protections.
- Tests: Pass

> [!NOTE]
> Older ship history has been moved to [.agentcortex/context/archive/ship_history_archived.md](file:///.agentcortex/context/archive/ship_history_archived.md) to save context tokens.

### Ship-feat/v0.8.0-2026-04-09
- Feature shipped: AI Agent Security Foundation (Epic 1-5). Fixed unpinned npx/mcp server risks, enhanced agent rules (Unicode injection/sensitive paths), AI supply chain auditing, and OWASP LLM Top 10 compliance mapping.
- Tests: Pass (pytest 7/7 new features)

### [v1.0.0] - 2026-04-17
**Status**: COMPLETED ✅
**Focus**: Universal Scanner & Framework Presets

#### Key Improvements:
- **Framework Presets**: Added `ghostcheck.presets.manager` to auto-detect and configure templates for Next.js, Flutter, Django, FastAPI, and Terraform.
- **Robust Baseline**: Swapped brittle, line-based cache suppressions with resilient content hashing (`Scanner._get_finding_hash`).
- **Module Filtering**: Reduced I/O overhead by skipping unrelated rule sets (e.g. Docker checks isolated purely to infrastructure profiles).
- **Scanner Refactoring**: Hardened Docker scanning rules and isolated CI/CD logic.

#### Evidence:
- Testing: `test_v1_0_0_presets.py` and `test_robust_baseline.py` PASSED dynamically.
- CLI Integration: Presets fully supported in `ghostcheck init` and `ghostcheck scan`.

### [v0.9.1] - 2026-04-17
**Status**: COMPLETED ✅
**Focus**: OWASP LLM Compliance Reporting

#### Key Improvements:
- **OWASP LLM Support**: Implemented `--format owasp-llm` for standardized AI security reporting.
- **Mapping Engine**: Added `owasp_mapping.json` to link the internal finding IDs with LLM01-LLM10 categories.
- **Remediation Database**: Integrated OWASP-aligned remediation advice into the compliance report.

#### Evidence:
- UI Testing: `tests/test_owasp_reporter.py` PASSED
- CLI Verification: `scan --format owasp-llm` PASSED with compliance ratio calculation.

### [v0.9.0] - 2026-04-16
**Status**: COMPLETED ✅
**Focus**: Installation Resilience & External User Hardening

#### Key Improvements:
- **Packaging Resilience**: Fixed `pyproject.toml` syntax for classifiers and included `package-data` for JSON rules.
- **Windows Hardening**: Forced UTF-8 encoding for stdout/stderr and fixed `UnicodeDecodeError` when reading `.ghostcheckignore` and secret rules.
- **Dependency Degradation**: Added `ImportError` guards for `requests` and `esprima`.
- **Corporate Proxy Support**: Implemented proxy configuration in `HallucinationChecker`, `VulnScanner`, and `SecretValidator`.
- **Bug Fixes**: 
    - Fixed missing `hashlib` import breaking the results cache mechanism.
    - Fixed CLI file locking when using `--output`.
    - Synchronized package version in `__init__.py`.

#### Evidence:
- UI Testing: `tests/test_cli.py` PASSED
- Resilience Testing: `tests/test_harden_resilience.py` PASSED
- Integrity Testing: `tests/test_cache_integrity.py` PASSED
- Total: 54/54 tests PASSED

---

## Deployment & Readiness
- **Main Branch**: Correctly synchronized with all resilience fixes.
- **Documentation**: README updated with installation instructions and proxy settings.
- **Main Branch**: Implemented and synchronized GhostCheck v1.0.0 (Framework Presets & Robust Baseline).
- **Backlog**: Preparing for Advanced Rule Integrations (v1.1.0+).
