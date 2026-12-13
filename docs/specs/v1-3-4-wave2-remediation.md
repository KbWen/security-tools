---
status: frozen
version: 1.3.4
created: 2026-12-13
epic: Epic 11 (Wave 2 Audit Remediation — E11-F1, E11-F2, E11-F4)
---

# GhostCheck v1.3.4 — Wave 2 Audit Remediation Spec

## Scope

Remediate three P1 Wave 2 audit items from `docs/specs/_product-backlog.md` Epic 11 with zero regressions across the existing 516-test suite:

1. **E11-F1: SilentInstaller Parser & AST Recursion Defense** (`src/ghostcheck/checks/silent_installer.py`)
2. **E11-F2: Cross-Line/Cross-Rule `re.DOTALL` & O(N²) Regex Hardening** (`src/ghostcheck/checks/ci_auditor.py`, `iac_scanner.py`, `firebase_rules_auditor.py`, `docker.py`)
3. **E11-F4: Multimodal SVG Fallback & DataExfiltration Precision** (`src/ghostcheck/checks/multimodal_polyglot_scanner.py`, `data_exfiltration_detector.py`)

## Acceptance Criteria

### AC-1 (E11-F1 — SilentInstaller)
- **AC-1.1**: HITL indicators (`read -p`, `Read-Host`, `input(`, `readline(`, `confirm(`) MUST NOT exempt the entire file; an install command is only exempted when a HITL prompt appears within the preceding 10 non-comment lines before that install command.
- **AC-1.2**: Long flags such as `--user`, `--no-deps`, `--upgrade`, `--save-dev` MUST NOT trigger silent/auto-yes detection; grouped short-flag detection MUST only inspect standalone single-dash flags (`-q`, `-y`, `-s`, `-qy`, etc.), and `quiet_flags` matching MUST be token/boundary-aware.
- **AC-1.3**: Package extraction after `install`, `add`, or `get` in both `_scan_text` and `PackageInstallVisitor` MUST slice accurately using the matched action span (no hardcoded `+ 7` / `+ 4` offsets that corrupt `poetry add`, `uv add`, or `npm install`).
- **AC-1.4**: `PackageInstallVisitor._resolve_command` MUST guard against cyclic variable references (`a = b; b = a`, `a = a + "x"`) and excessive AST depth (`MAX_RESOLVE_DEPTH = 32`) without raising `RecursionError`.

### AC-2 (E11-F2 — Cross-Line/Cross-Rule Regex & O(N²) Hardening)
- **AC-2.1 (`CIAuditor`)**: Eliminate `re.DOTALL` `.*` / `.*?` cross-file matching for `gha_write_all_permission` and `gha_pull_request_target_risk`. Parse `permissions:` and `on:` YAML blocks linearly (O(N)) respecting indentation and comments so comments or unrelated later lines cannot trigger false positives.
- **AC-2.2 (`IaCScanner`)**: Split Kubernetes YAML by `---` document boundaries before evaluating `hardcoded_secret_in_yaml`, and scan `stringData:` within the same `kind: Secret` document linearly without cross-document `re.DOTALL` `.*?` matching.
- **AC-2.3 (`FirebaseRulesAuditor`)**: Scope `firebase_missing_auth_check` to a single rule statement (never crossing `;`, `{`, `}`) and match explicit null-auth checks (`request.auth == null` / `auth == null`) so safe rules like `allow read: if request.auth != null && resource.data.deletedAt == null;` produce 0 false positives.
- **AC-2.4 (`DockerRiskChecker`)**: Replace `re.DOTALL` `ENV ...` matching in `check_dockerfile` with logical-line continuation parsing (`\` line joins) so a benign `ENV` followed by `RUN` and a later `ENV DB_PASSWORD=...` is never skipped or missed, while multiline `ENV` with secrets is still detected accurately.

### AC-3 (E11-F4 — Multimodal SVG Fallback & DataExfiltration Precision)
- **AC-3.1 (`MultimodalPolyglotScanner`)**: In `_traverse_svg_element`, scan both `elem.text` and every `child.tail` for hidden `<text>`/`<tspan>` elements so payloads placed after nested `<tspan>` children are detected.
- **AC-3.2 (`MultimodalPolyglotScanner`)**: In `_scan_svg_fallback` (triggered by `<!ENTITY` or malformed XML), track inherited hidden state across `<g>`/`<text>`/`<tspan>` open/close tags in linear O(N) time so hidden-parent `<text>`/`<tspan>` payloads and tail text are detected.
- **AC-3.3 (`DataExfiltrationDetector`)**:
  - `is_metadata_ip_or_host` MUST NOT flag bare prose word `"metadata"` unless it appears as a URL host (`http(s)://metadata...`, `metadata.google.internal`, `*.metadata` in host context) or known metadata IP.
  - Plain prose string literals containing `"password"`, `"token"`, `"secret"`, `"api_key"`, `"credentials"` (without high-entropy tokens, metadata SSRF hosts, or key-value secret assignments) MUST NOT trigger `LLM Prompt Leakage` in Python AST, JS AST, or `scan_text` fallback.
  - `scan_text` public directory write check MUST match camelCase JS methods (`fs.writeFileSync`, `fs.writeFile`, `fs.createWriteStream`, `fs.copyFile`) case-insensitively (`line_lower`).

### AC-4 (Verification & Release Alignment)
- All existing 516 pytest tests + new v1.3.4 TDD/adversarial regression tests (`tests/test_v1_3_4_wave2_remediation.py`) pass 100%.
- `ghostcheck scan . --offline` achieves Grade A (100/100).
- Version synchronized to `1.3.4` across `pyproject.toml`, `src/ghostcheck/__init__.py`, `src/ghostcheck/checks/hallucination.py`, `CITATION.cff`, `uv.lock`, `README.md`, `README_zh-TW.md`, `docs/specs/_product-backlog.md`.
- `uv lock --check` passes and independent review returns PASS before commit, tag `v1.3.4`, and push.

## Rollback Plan
- Atomic release commit on `main` (tagged `v1.3.4`); rollback via `git revert <commit>` and tag cleanup if needed.
