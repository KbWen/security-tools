# Archive Index

Index of all archived work logs, categorized by module, pattern, and key decisions.

## By Module

- `tests/test_antigravity_verification.py` → `test-antigravity-test-20260605.md` (Antigravity 2.0 integration and runtime verification test)
- `.agentcortex/bin/validate.*` → `test-antigravity-test-20260605.md` (Resolved README_zh-TW.md canary validation failures in CI scripts)
- `src/ghostcheck/checks/context_auditor.py` → `fix-fp-reduction-and-context-intelligence.md` (Context Intelligence layer added for FP reduction)
- `src/ghostcheck/checks/privilege_auditor.py` → `feat-agent-least-privilege-audit.md` (Agent Least Privilege Audit checker implemented)
- `src/ghostcheck/checks/prompt_template_scanner.py` → `feat-older-issues-bundle.md` (Implemented Prompt Template Injection Scanner plugin)
- `src/ghostcheck/checks/ai_marker.py` → `feat-older-issues-bundle.md` (Implemented AI-Generated Code Marker plugin)
- `src/ghostcheck/checks/` → `fix-bug-bundle.md` (Resolved outstanding bugs in diff scanner, severity engine, mcp auditor, entropy scanner, and hallucination checker)
- `src/ghostcheck/checks/data_exfiltration_detector.py` → `feat-data-exfiltration.md` (AI Data Exfiltration Detector checking LLM prompt, MCP tool leakage, and public writes)
- `src/ghostcheck/checks/context_inflation_detector.py` → `feat-context-inflation-20260701.md` (Context Inflation / Prompt Flooding Detector scanner plugin)
- `src/ghostcheck/presets/manager.py` → `feat-context-inflation-20260701.md` (Integrated context_inflation into Next.js, Flutter, Django, FastAPI, Terraform presets)
- `src/ghostcheck/ignorefile.py`, `src/ghostcheck/checks/secrets.py`, `src/ghostcheck/cli.py` → `ship-main-pre-mortem-and-expert-hardening-2026-08-14.md` (Pre-Mortem, Tenth Man, and Expert Peer Review Hardening)
- `README.md`, `README_zh-TW.md`, `pyproject.toml`, `src/ghostcheck/init.py` → `fix-remove-pypi-claim.md` (Removed PyPI install claims, switched to GitHub install, hardened CI templates)
- `src/ghostcheck/scanner.py`, `Makefile`, `tests/test_self_scan_exemption.py` → `fix-v1.2.10-release-alignment.md` (Fixed demo_fixtures exemption so targeted demo scans report vulnerabilities while preserving Grade A repo self-scans)
- `src/ghostcheck/scanner.py`, `src/ghostcheck/data/owasp_mapping.json`, `src/ghostcheck/presets/manager.py`, `src/ghostcheck/checks/hallucination.py`, `src/ghostcheck/checks/vuln_scanner.py`, `src/ghostcheck/init.py`, `src/ghostcheck/cli.py`, `ghostcheck.toml` → `ship-v1.2.11-comprehensive-audit-remediation-2026-10-16.md` (Comprehensive Tenth-Man Audit Remediation F-01~F-09, OWASP LLM mapping alignment, preset parity, and CI SHA pinning)
- `src/ghostcheck/cli.py`, `src/ghostcheck/config.py`, `src/ghostcheck/scanner.py`, `src/ghostcheck/reporters/console.py`, `src/ghostcheck/checks/hallucination.py`, `src/ghostcheck/checks/vuln_scanner.py`, `src/ghostcheck/checks/shadow_ai.py`, `src/ghostcheck/checks/lethal_trifecta_detector.py`, `src/ghostcheck/checks/killswitch_auditor.py`, `src/ghostcheck/checks/tamper_auditor.py`, `src/ghostcheck/checks/silent_installer.py`, `src/ghostcheck/checks/ai_marker.py` → `ship-v1.2.12-dx-stability-and-fp-overhaul-2026-10-19.md` (v1.2.12 DX overhaul: fixed HallucinationChecker cache poisoning, added OSV disk cache, set default --fail-on HIGH, added --compact and disabled_rules, and eliminated false positives across 5 noisy checkers)
- `src/ghostcheck/checks/hallucination.py`, `src/ghostcheck/checks/vuln_scanner.py`, `src/ghostcheck/checks/api_linter.py`, `src/ghostcheck/checks/entropy_scanner.py`, `src/ghostcheck/cli.py`, `src/ghostcheck/reporters/console.py` → `ship-v1.2.13-pragmatic-dx-and-circuit-breaker-2026-10-19.md` (v1.2.13 pragmatic DX polish: fast-fail offline circuit breaker, APILinter stateless JWT CSRF & MEDIUM severity, EntropyScanner SRI/DataURI/path exclusions, and -q/--quiet mode)
- `.agents/skills/*/SKILL.md`, `src/ghostcheck/checks/hallucination.py`, `tests/test_harden_resilience.py`, `tests/test_v1_0_0_presets.py` → `ship-v1.2.14-skill-frontmatter-and-ci-fix-2026-10-21.md` (v1.2.14 skill YAML frontmatter parity & global urllib opener isolation fix for CI)
- `src/ghostcheck/scanner.py`, `src/ghostcheck/cli.py`, `src/ghostcheck/config.py`, `src/ghostcheck/init.py`, `src/ghostcheck/honeypot.py`, `src/ghostcheck/ignorefile.py`, `src/ghostcheck/presets/manager.py`, `src/ghostcheck/checks/hallucination.py`, `src/ghostcheck/checks/vuln_scanner.py`, `src/ghostcheck/checks/secret_validator.py`, `tests/test_audit_remediation_v1_2_15.py` → `ship-v1.2.15-tenth-man-audit-and-concurrency-hardening-2026-10-25.md` (v1.2.15 Tenth-Man deep audit remediation: results cache metadata isolation, baseline filename alignment, `init --hook` & `honeypot --clean`, `exclude_patterns` wiring, thread-safe network checkers with atomic `os.replace`, Windows prefix case-insensitivity, and opt-in `SecretValidator`)
- `src/ghostcheck/checks/rag_memory_auditor.py`, `src/ghostcheck/checks/multimodal_polyglot_scanner.py`, `src/ghostcheck/checks/env_egress_guard.py`, `src/ghostcheck/scanner.py`, `src/ghostcheck/presets/manager.py`, `src/ghostcheck/data/owasp_mapping.json`, `src/ghostcheck/cli.py`, `tests/test_v1_3_0_purple_shield.py` → `ship-v1.3.0-purple-shield-and-agentic-boundary-guard-2026-10-30.md` (v1.3.0 Purple Shield & Agentic Boundary Guard: RAG/Memory poisoning auditor, binary/SVG multimodal polyglot scanner with binary pass-through, subprocess env & container egress guard, and CLI SARIF default output fix)
- `src/ghostcheck/scanner.py`, `src/ghostcheck/cli.py`, `src/ghostcheck/checks/data_exfiltration_detector.py`, `src/ghostcheck/checks/mcp_auditor.py`, `src/ghostcheck/checks/env_egress_guard.py`, `src/ghostcheck/checks/rag_memory_auditor.py`, `src/ghostcheck/checks/vuln_scanner.py`, `src/ghostcheck/checks/hallucination.py`, `src/ghostcheck/checks/secrets.py`, `tests/test_v1_3_1_audit_fixes.py` → `ship-v1.3.1-core-wiring-and-fp-remediation-2026-11-10.md` (v1.3.1 Core Engine Wiring, False-Positive Elimination & Concurrency Hardening: wired CIAuditor/SilentInstaller/AgencyAuditor, disambiguated max_tokens, defaulted bare CLI to scan, scoped compose volume checks, and hardened defensive prefix checks)
- `src/ghostcheck/checks/secrets.py`, `src/ghostcheck/data/secret_patterns.json`, `tests/test_secrets.py` → `ship-v1.3.2-secret-scanner-hardening-2026-11-19.md` (v1.3.2 SecretScanner Multi-Secret Hardening: finditer multi-secret same-line scanning & full-line sibling masking, modern OpenAI/Anthropic key precision with `(?!ant-)`, delimiter-safe URI/YAML `_get_secret_value_part`, and `secret_val or val` fallback guards)
- `src/ghostcheck/scanner.py`, `src/ghostcheck/cli.py`, `src/ghostcheck/plugins/loader.py`, `src/ghostcheck/plugin_manager.py`, `src/ghostcheck/reporters/*.py`, `src/ghostcheck/checks/{secret_validator,hallucination,git_diff_scanner,ai_marker,privilege_auditor,mcp_auditor,env_scanner,rag_memory_auditor,iac_scanner,context_auditor,severity_engine}.py`, `tests/test_v1_3_3_security_remediation.py` → `ship-v1.3.3-security-and-audit-remediation-2026-11-26.md` (v1.3.3 Wave 1 Security Hardening: zero-leak `_raw_value` stripping & sibling/cache-hit redaction, HTML XSS escaping & SARIF 2.1.0 compliance, `SecretValidator` OpenAI allowlist & `isascii()`, `PluginLoader`/`HallucinationChecker` isolation, `_get_secure_git` commonpath + timeout hardening, full-line `ghostcheck-ignore`, and high-impact checker precision fixes)
- `src/ghostcheck/{scanner,config,cli,init,honeypot,ignorefile}.py`, `src/ghostcheck/presets/manager.py`, `src/ghostcheck/reporters/*.py`, `src/ghostcheck/data/{owasp_mapping,secret_patterns}.json`, `src/ghostcheck/checks/*.py`, `tests/test_v1_3_5_*.py` → `ship-v1.3.5-comprehensive-audit-remediation-2026-12-24.md` (v1.3.5 Epic 11 Closure & Full-Codebase Audit Remediation: `enabled_checks` override, `AIMarker` repo-level isolation, `SeverityEngine` masked-preview guard, `baseline create` no-preload, `ContextAuditor` basename doc filter, `EnvScanner` standalone `.gitignore`, `IaC`/`CI` masking, `ShadowAIDetector` allowlist/ports, OWASP `LLM09`, PNG/JPEG structural trailer & 100x SVG fallback speedup, and Epic 12 backlog recording)

## By Pattern

- `[antigravity-verification]` → `test-antigravity-test-20260605.md`
- `[ci-validation-fix]` → `test-antigravity-test-20260605.md`
- `[fp-reduction]` → `fix-fp-reduction-and-context-intelligence.md`
- `[multilingual-config]` → `fix-fp-reduction-and-context-intelligence.md`
- `[least-privilege]` → `feat-agent-least-privilege-audit.md`
- `[mcp-security]` → `feat-agent-least-privilege-audit.md`
- `[plugin-architecture]` → `feat-shadow-ai-detection.md`
- `[red-team-hardening]` → `feat-shadow-ai-detection.md`
- `[bug-fix-bundle]` → `fix-bug-bundle.md`
- `[scoped-pkg-encoding]` → `fix-bug-bundle.md`
- `[kebab-case-exclusion]` → `fix-bug-bundle.md`
- `[prompt-template-injection]` → `feat-older-issues-bundle.md`
- `[ai-code-marking]` → `feat-older-issues-bundle.md`
- `[git-audit-hardening]` → `feat-older-issues-bundle.md`
- `[data-exfiltration]` → `feat-data-exfiltration.md`
- `[shannon-entropy-refinement]` → `feat-data-exfiltration.md`
- `[ts-syntax-fallback]` → `feat-data-exfiltration.md`
- `[context-inflation]` → `feat-context-inflation-20260701.md`
- `[n-gram-performance]` → `feat-context-inflation-20260701.md`
- `[ignore-ssot-centralization]` → `ship-main-pre-mortem-and-expert-hardening-2026-08-14.md`
- `[secrets-extension-blindspot]` → `ship-main-pre-mortem-and-expert-hardening-2026-08-14.md`
- `[pypi-claim-removal]` → `fix-remove-pypi-claim.md`
- `[slim-container-git-hardening]` → `fix-remove-pypi-claim.md`
- `[demo-targeted-exemption]` → `fix-v1.2.10-release-alignment.md`
- `[semver-tag-alignment]` → `fix-v1.2.10-release-alignment.md`
- `[owasp-llm-mapping-sync]` → `ship-v1.2.11-comprehensive-audit-remediation-2026-10-16.md`
- `[plugin-substring-collision-guard]` → `ship-v1.2.11-comprehensive-audit-remediation-2026-10-16.md`
- `[cache-poisoning-guard]` → `ship-v1.2.12-dx-stability-and-fp-overhaul-2026-10-19.md`
- `[pragmatic-sast-defaults]` → `ship-v1.2.12-dx-stability-and-fp-overhaul-2026-10-19.md`
- `[offline-circuit-breaker]` → `ship-v1.2.13-pragmatic-dx-and-circuit-breaker-2026-10-19.md`
- `[global-opener-isolation]` → `ship-v1.2.14-skill-frontmatter-and-ci-fix-2026-10-21.md`
- `[skill-frontmatter-parity]` → `ship-v1.2.14-skill-frontmatter-and-ci-fix-2026-10-21.md`
- `[results-cache-dimension-parity]` → `ship-v1.2.15-tenth-man-audit-and-concurrency-hardening-2026-10-25.md`
- `[threadpool-plugin-state-isolation]` → `ship-v1.2.15-tenth-man-audit-and-concurrency-hardening-2026-10-25.md`
- `[untrusted-asset-ignore-guard]` → `ship-v1.3.0-purple-shield-and-agentic-boundary-guard-2026-10-30.md`
- `[svg-linear-traversal]` → `ship-v1.3.0-purple-shield-and-agentic-boundary-guard-2026-10-30.md`
- `[js-exec-method-disambiguation]` → `ship-v1.3.0-purple-shield-and-agentic-boundary-guard-2026-10-30.md`
- `[plugin-alias-completeness]` → `ship-v1.3.1-core-wiring-and-fp-remediation-2026-11-10.md`
- `[llm-token-parameter-disambiguation]` → `ship-v1.3.1-core-wiring-and-fp-remediation-2026-11-10.md`
- `[defensive-prefix-positioning]` → `ship-v1.3.1-core-wiring-and-fp-remediation-2026-11-10.md`
- `[secret-value-delimiter-precedence]` → `ship-v1.3.2-secret-scanner-hardening-2026-11-19.md`
- `[masking-fallback-guard]` → `ship-v1.3.2-secret-scanner-hardening-2026-11-19.md`
- `[private-field-output-strip]` → `ship-v1.3.3-security-and-audit-remediation-2026-11-26.md`
- `[instance-opener-isolation]` → `ship-v1.3.3-security-and-audit-remediation-2026-11-26.md`
- `[commonpath-binary-guard]` → `ship-v1.3.3-security-and-audit-remediation-2026-11-26.md`
- `[masked-preview-entropy-guard]` → `ship-v1.3.5-comprehensive-audit-remediation-2026-12-24.md`
- `[basename-doc-filter-isolation]` → `ship-v1.3.5-comprehensive-audit-remediation-2026-12-24.md`
- `[baseline-create-no-preload]` → `ship-v1.3.5-comprehensive-audit-remediation-2026-12-24.md`

## By Decision

- `[canary-phrase-update]` → Updated README_zh-TW.md canary phrase to '安全性掃描工具' to align with the rewritten doc structure (`test-antigravity-test-20260605.md`)
- `[multilingual-keywords]` → Loaded dynamically from JSON with fallbacks (`fix-fp-reduction-and-context-intelligence.md`)
- `[regex-negative-lookbehinds]` → Distinguish script files from commands (`fix-fp-reduction-and-context-intelligence.md`)
- `[mcp-json-fallback]` → Line-based scanning fallback on JSON decode failures (`feat-agent-least-privilege-audit.md`)
- `[client-side-api-key-detection]` → Front-end key detection restricted to client paths/extensions to prevent backend false positives (`feat-agent-least-privilege-audit.md`)
- `[plugin-decoupling]` → Scanners and Reporters abstracted to base classes (`feat-shadow-ai-detection.md`)
- `[scoped-package-quote]` → Force URL-encoding with safe='' for NPM scoped packages to prevent 404 registry checks (`fix-bug-bundle.md`)
- `[kebab-case-false-positives]` → Ignore kebab-case strings in entropy scanner if they consist of purely alphabetic/short-numeric words (`fix-bug-bundle.md`)
- `[windows-binary-planting-mitigation]` → Resolved Windows binary planting (CWE-427) via absolute resolved git executable path and `-C` flag (`feat-older-issues-bundle.md`)
- `[spoof-proof-git-delimiter]` → Used ASCII control characters `\x1f` and `\x1e` as separators in git log formatting to prevent commit message spoofing (`feat-older-issues-bundle.md`)
- `[scanner-preset-registration]` → Automatically registered `supply_chain` module in Next.js, Django, FastAPI, and Flutter presets (`feat-older-issues-bundle.md`)
- `[comment-evasion-preprocessor]` → Strip comments while preserving character offsets in APILinter and LogicAuditor to resolve false positives and prevent evasion (`feat-older-issues-bundle.md`)
- `[dynamic-test-key-generation]` → Dynamically construct mock API keys at test runtime to prevent triggering GitHub Advanced Security Secret Scanning alerts (`feat-older-issues-bundle.md`)
- `[shannon-entropy-key-token-filter]` → Run Shannon entropy checking only on regex-filtered key token matches to prevent false positives on CJK natural languages (`feat-data-exfiltration.md`)
- `[typescript-syntax-fallback-scanning]` → Gracefully fallback to text-based scanning on typescript AST parsing failures (`feat-data-exfiltration.md`)
- `[ngram-repetition-optimized-comparison]` → Use index-based sliding comparisons for n-gram checks instead of full list comprehension tuple allocations to ensure O(1) memory complexity (`feat-context-inflation-20260701.md`)
- `[zw-unicode-isolates-expansion]` → Include bidirectional isolates (\u2066–\u2069), word joiners, and Mongolian vowel separators to prevent Trojan Source-style prompt injection bypasses (`feat-context-inflation-20260701.md`)
- `[ignore-ssot-centralization]` → Centralize default directory ignores in IgnoreMatcher SSoT to preserve negation rules (`ship-main-pre-mortem-and-expert-hardening-2026-08-14.md`)
- `[secrets-extension-blindspot]` → Add .tsx, .jsx, .toml, .tf to SecretScanner allowed_exts to close React/Cloud scanning gaps (`ship-main-pre-mortem-and-expert-hardening-2026-08-14.md`)
- `[pypi-removal-to-github-tag]` → Switch default install from unverified PyPI to GitHub tag @v1.2.9 (`fix-remove-pypi-claim.md`)
- `[gitlab-ci-git-dependency]` → Pre-install git via apt-get in python:3.10-slim GitLab CI runner (`fix-remove-pypi-claim.md`)
- `[demo-fixtures-targeted-scan]` → Only exempt demo_fixtures when scanning whole repo, permit detection when explicitly targeted (`fix-v1.2.10-release-alignment.md`)
- `[semver-bump-over-force-tag]` → Prohibit force-updating git tags to protect tag immutability; release new patch v1.2.10 (`fix-v1.2.10-release-alignment.md`)
- `[ci-cd-plugin-matching-guard]` → Map `ci_cd` explicitly to `ciauditor` in `Scanner._process_single_file` to prevent substring collision with `hallucinationchecker` (`ship-v1.2.11-comprehensive-audit-remediation-2026-10-16.md`)
- `[owasp-llm-fallback-resolver]` → Implement `Scanner._resolve_owasp_llm` deterministic fallback alongside exact `owasp_mapping.json` keys so no AI security findings fall through to unmapped categories (`ship-v1.2.11-comprehensive-audit-remediation-2026-10-16.md`)
- `[cache-poisoning-quarantine]` → Isolate online registry cache schema (`hallucination_v2.json`, `osv_cache.json`) and never persist transient HTTP/network errors as `"OK"` (`ship-v1.2.12-dx-stability-and-fp-overhaul-2026-10-19.md`)
- `[non-punitive-dx-defaults]` → Default `--fail-on HIGH`, opt-in `blocked_sdks` for `ShadowAIDetector`, support `disabled_rules` in `ghostcheck.toml`, and allow `# ghostcheck-ignore: <rule_id>` across all severities (`ship-v1.2.12-dx-stability-and-fp-overhaul-2026-10-19.md`)
- `[fast-fail-offline-circuit-breaker]` → Trip `offline = True` after 2 consecutive network/timeout failures in `HallucinationChecker` and `VulnScanner` to avoid air-gapped CI hangs (`ship-v1.2.13-pragmatic-dx-and-circuit-breaker-2026-10-19.md`)
- `[urllib-opener-reset-and-skill-frontmatter]` → Reset `urllib.request.install_opener(None)` when `HallucinationChecker` is initialized with default `proxy=None, ssl_verify=True` and prepend YAML frontmatter to all domain skills in `.agents/skills/*/SKILL.md` (`ship-v1.2.14-skill-frontmatter-and-ci-fix-2026-10-21.md`)
- `[results-cache-meta-isolation]` → Hash `version`, `offline`, `preset`, `checks`, `disabled_rules`, and `exclude_patterns` in `Scanner._get_cache_meta()` so `--offline` scans never poison subsequent online scans (`ship-v1.2.15-tenth-man-audit-and-concurrency-hardening-2026-10-25.md`)
- `[thread-safe-checker-status]` → Use `threading.Lock()` and PID+TID-scoped atomic `os.replace` in `HallucinationChecker` and `VulnScanner`, and default `SecretValidator` live network verification to opt-in (`validate_secrets = True`) (`ship-v1.2.15-tenth-man-audit-and-concurrency-hardening-2026-10-25.md`)
- `[binary-scanner-passthrough]` → Route `supports_binary = True` plugins when `Scanner._read_file_safe` returns `None`, map `"env"` explicitly to `"envscanner"`, and reject bare `ghostcheck-ignore` on untrusted RAG/multimodal rules (`ship-v1.3.0-purple-shield-and-agentic-boundary-guard-2026-10-30.md`)
- `[plugin-alias-and-token-disambiguation]` → Yield both `"ci_auditor"` and `"ciauditor"` in `checks_iter`, default bare CLI invocation to `scan .`, exempt `max_tokens`/`*_tokens` in `DataExfiltrationDetector`, and require defensive words to precede directive matches in `RagMemoryAuditor` (`ship-v1.3.1-core-wiring-and-fp-remediation-2026-11-10.md`)
- `[wave1-security-hardening-and-wave2-backlog]` → Stripped `_raw_value` across post-processing/reports/baselines/cache with unconditional sibling redaction, isolated `PluginLoader`/`HallucinationChecker` state, hardened git subprocess execution, and deferred non-blocking Wave 2 checker refactors to Epic 11 (v1.3.4) (`ship-v1.3.3-security-and-audit-remediation-2026-11-26.md`)
- `[epic11-closure-and-epic12-triage]` → Closed Epic 11 (E11-F3/F5/F6) plus all CRITICAL/HIGH v1.3.4 audit fixes in v1.3.5 while formally recording architectural refactors (plugin content-passing, per-project LRU cache, TS/JSX parser upgrade, secondary checker polish, Windows/3.14 CI matrix) as Epic 12 in `_product-backlog.md` (`ship-v1.3.5-comprehensive-audit-remediation-2026-12-24.md`)
