import sys
import io
import argparse
import os
import json


# Lazy imports inside functions for performance

from .config import GhostCheckConfig
from .init import GhostCheckInitializer
from .checks.git_diff_scanner import GitDiffScanner
from . import __version__

def get_icon(icon_type, use_unicode=True):
    icons = {
        "ok": ("✅", "[OK]"),
        "warn": ("⚠️", "[WARN]"),
        "stats": ("📊", "[STATS]"),
        "info": ("ℹ️", "[INFO]"),
        "tip": ("💡", "[TIP]"),
    }
    char, fallback = icons.get(icon_type, ("?", "?"))
    return char if use_unicode else fallback

def main():
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()
    # Detect original stdout encoding before reconfiguring to preserve non-UTF8 terminal detection (e.g. CP950, CP437)
    original_encoding = 'ascii'
    if sys.stdout is not None and getattr(sys.stdout, 'encoding', None):
        original_encoding = sys.stdout.encoding.lower()
    elif sys.__stdout__ is not None and getattr(sys.__stdout__, 'encoding', None):
        original_encoding = sys.__stdout__.encoding.lower()

    # Fix: Reconfigure stdout to UTF-8 with replacement to avoid cp950/encoding crashes
    # on non-UTF-8 terminals (e.g., Windows cmd). Falls back gracefully.
    if sys.stdout is not None and hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass
    elif sys.stdout is not None and hasattr(sys.stdout, 'buffer'):
        try:
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        except Exception:
            pass


    # parent parser for common scan arguments
    parent_parser = argparse.ArgumentParser(add_help=False)
    parent_parser.add_argument("--format", choices=["console", "json", "sarif", "html", "owasp-llm"], default="console", help="Output format")
    parent_parser.add_argument("--severity", type=str.upper, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], help="Minimum severity threshold (overrides config)")
    parent_parser.add_argument("--fail-on", type=str.upper, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], default="HIGH", help="Minimum severity threshold to trigger non-zero exit code (default: HIGH)")
    parent_parser.add_argument("--compact", action="store_true", help="Print findings in single-line compact format")
    parent_parser.add_argument("-q", "--quiet", action="store_true", help="Quiet mode: suppress banners and INFO/LOW advisories")
    parent_parser.add_argument("--preset", help="Use a framework-specific scan preset (e.g., next.js, flutter)")
    parent_parser.add_argument("--no-ignore", action="store_true", help="Disable .ghostcheckignore support")
    parent_parser.add_argument("--no-cache", action="store_true", help="Disable reading and writing the results cache")
    parent_parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parent_parser.add_argument("--ascii-only", action="store_true", help="Disable Unicode/Emoji output")
    parent_parser.add_argument("--offline", action="store_true", help="Run in offline mode")
    parent_parser.add_argument("--baseline", help="Path to baseline file to suppress known findings")
    parent_parser.add_argument("--output", help="Path to output file for results")
    parent_parser.add_argument("--soft-fail", action="store_true", help="Do not exit with non-zero code even if findings are present")
    parent_parser.add_argument("--load-local-plugins", action="store_true", help="Enable loading plugins from local workspace .ghostcheck/plugins")
    parent_parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging")
    parent_parser.add_argument("--insecure", action="store_true", help="Skip SSL certificate verification")
    parent_parser.add_argument("--timeout", type=int, default=None, help="Network timeout in seconds (default: 10)")

    parser = argparse.ArgumentParser(
        prog="ghostcheck",
        description="GhostCheck: AI-Era Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick Start:\n"
            "  ghostcheck demo                  Try an instant offline demo on sample AI vulnerabilities\n"
            "  ghostcheck scan .                Scan the current project for security risks\n"
            "  ghostcheck scan --staged         Fast pre-commit scan on Git staged files only\n"
            "  ghostcheck init --hook           Generate ghostcheck.toml and install a Git pre-commit hook\n"
            "  ghostcheck scan . --offline      Run completely offline (zero network calls)\n"
        ),
        parents=[parent_parser]
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # scan command
    scan_parser = subparsers.add_parser("scan", parents=[parent_parser], help="Run scan on target path")
    scan_parser.add_argument("path", nargs="?", default=".", help="Target path to scan (default: .)")
    scan_parser.add_argument("--staged", action="store_true", help="Only scan files staged in Git")
    scan_parser.add_argument("--diff", help="Only scan files changed since specific Git ref (e.g. HEAD~1)")

    # demo command
    subparsers.add_parser("demo", parents=[parent_parser], help="Run an instant offline demo scan on bundled vulnerable fixtures")
    
    # version command
    subparsers.add_parser("version", parents=[parent_parser], help="Show version and environment information")

    # init command
    init_parser = subparsers.add_parser("init", parents=[parent_parser], help="Initialize GhostCheck in the current project")
    init_parser.add_argument("path", nargs="?", default=".", help="Target path to initialize (default: .)")
    init_parser.add_argument("--force", action="store_true", help="Overwrite existing configuration")
    init_parser.add_argument("--ci", choices=["github", "gitlab"], help="Generate CI pipeline configuration")
    init_parser.add_argument("--hook", action="store_true", help="Install Git pre-commit hook")
    
    # baseline command
    baseline_parser = subparsers.add_parser("baseline", parents=[parent_parser], help="Manage security check baselines")
    baseline_sub = baseline_parser.add_subparsers(dest="baseline_cmd")
    create_bl = baseline_sub.add_parser("create", help="Create a baseline from current findings")
    create_bl.add_argument("output", nargs="?", default=".ghostcheck-baseline.json", help="Output file path")
    
    # check-deps command
    deps_parser = subparsers.add_parser("check-deps", parents=[parent_parser], help="Check dependencies for hallucinations")
    deps_parser.add_argument("path", nargs="?", default=".", help="Target path to check (default: .)")
    
    # check-rules command
    rules_parser = subparsers.add_parser("check-rules", parents=[parent_parser], help="Scan for security risks in AI rules")
    rules_parser.add_argument("path", nargs="?", default=".", help="Target path to check (default: .)")
    
    # check-secrets command
    secrets_parser = subparsers.add_parser("check-secrets", parents=[parent_parser], help="Scan for leaked secrets")
    secrets_parser.add_argument("path", nargs="?", default=".", help="Target path to check (default: .)")
    
    # list-checks command
    subparsers.add_parser("list-checks", parents=[parent_parser], help="List all available security checks")
    
    # list-plugins command
    subparsers.add_parser("list-plugins", parents=[parent_parser], help="List all loaded plugins")

    # honeypot command
    honeypot_parser = subparsers.add_parser("honeypot", parents=[parent_parser], help="Manage security honeypots")
    honeypot_parser.add_argument("--url", help="CanaryToken URL (DNS/HTTP) to inject into canary files")
    honeypot_parser.add_argument("--clean", action="store_true", help="Remove deployed decoy canary files")
    honeypot_parser.add_argument("path", nargs="?", default=".", help="Target path to write honeypots (default: .)")

    
    # Version flag
    parser.add_argument("--version", action="version", version=f"GhostCheck {__version__}")
    
    # Two-stage parsing to allow global arguments to be placed anywhere (before or after subcommand)
    global_args, remaining_argv = parent_parser.parse_known_args()
    args = parser.parse_args(remaining_argv)
    
    # Merge global arguments into the main args namespace
    for k, v in vars(global_args).items():
        if v is not None or getattr(args, k, None) is None:
            setattr(args, k, v)
    
    # Determine encoding/unicode support
    # Respect ascii-only flag, and fallback to ASCII if terminal does not natively support UTF-8 (e.g. CP950)
    use_unicode = not args.ascii_only and 'utf-8' in original_encoding

    if args.command is None:
        args.command = "scan"
        args.path = getattr(args, "path", None) or "."
        args.staged = getattr(args, "staged", False)
        args.diff = getattr(args, "diff", None)


    if args.command == "version":
        print(f"GhostCheck version: {__version__}")
        try:
            import platform
            print(f"Python version: {platform.python_version()}")
            print(f"Platform: {platform.platform()}")
        except Exception as e:
            print(f"Environment info unavailable: {e}")
        sys.exit(0)

    if args.command == "init":
        initializer = GhostCheckInitializer(args.path)
        success, msg = initializer.initialize(force=args.force)
        # If already initialized and user explicitly requested --ci or --hook, still allow installing CI/hook
        already_init = (not success and "already" in msg.lower())
        if success or not (args.ci or getattr(args, "hook", False)):
            print(f"{get_icon('ok', use_unicode) if success else get_icon('warn', use_unicode)} {msg}")
        overall_ok = success or (already_init and bool(args.ci or getattr(args, "hook", False)))
        if overall_ok and args.ci:
            success_ci, msg_ci = initializer.generate_ci_pipeline(args.ci)
            print(f"{get_icon('ok', use_unicode) if success_ci else get_icon('warn', use_unicode)} {msg_ci}")
            overall_ok = overall_ok and success_ci
        if overall_ok and getattr(args, "hook", False):
            success_hook, msg_hook = initializer.install_pre_commit_hook(force=args.force)
            print(f"{get_icon('ok', use_unicode) if success_hook else get_icon('warn', use_unicode)} {msg_hook}")
            overall_ok = overall_ok and success_hook
        sys.exit(0 if overall_ok else 1)

    if args.command == "honeypot":
        from .honeypot import GhostCheckHoneypotGenerator
        if getattr(args, "clean", False):
            success, msg = GhostCheckHoneypotGenerator.clean(args.path)
            print(f"{get_icon('ok', use_unicode) if success else get_icon('warn', use_unicode)} {msg}")
            sys.exit(0 if success else 1)
        config = GhostCheckConfig(getattr(args, "path", "."))
        url = args.url or config.get_canary_url()
        if not url:
            print(f"{get_icon('warn', use_unicode)} Error: CanaryToken URL is required. Please specify it via '--url' or configure 'honeypot.canary_url' in ghostcheck.toml.")
            sys.exit(2)
            
        success, msg = GhostCheckHoneypotGenerator.initialize(args.path, url)
        print(f"{get_icon('ok', use_unicode) if success else get_icon('warn', use_unicode)} {msg}")
        sys.exit(0 if success else 1)


    if args.command == "demo":
        from .scanner import Scanner
        from .plugin_manager import PluginManager

        demo_dir = os.path.join(os.path.dirname(__file__), "data", "demo_fixtures")
        if not os.path.isdir(demo_dir):
            print(f"{get_icon('warn', use_unicode)} Error: Bundled demo fixtures directory not found at '{demo_dir}'.")
            sys.exit(2)

        pm = PluginManager()
        pm.load_reporters()

        is_quiet = getattr(args, "quiet", False)
        if not is_quiet and args.format == "console" and not args.output:
            print(f"{get_icon('info', use_unicode)} Running GhostCheck v{__version__} Demo (offline scan on bundled sample vulnerabilities)...")

        demo_scanner = Scanner(
            demo_dir,
            ignore_enabled=False,
            offline=True,
            config={"offline": True, "severity_threshold": "INFO"},
            load_baseline=False,
            use_cache=False,
        )
        demo_findings = demo_scanner.scan()
        grade, score_val = demo_scanner.scoring_engine.calculate_score(demo_findings)

        reporter_cls = pm.get_reporter(args.format) or pm.get_reporter("console")
        try:
            reporter = reporter_cls(
                use_color=not args.no_color and not args.output,
                use_unicode=use_unicode,
                compact=getattr(args, "compact", False),
                quiet=is_quiet,
            )
        except TypeError:
            try:
                reporter = reporter_cls(use_color=not args.no_color and not args.output, use_unicode=use_unicode)
            except TypeError:
                reporter = reporter_cls()

        output_file = None
        if args.output:
            try:
                output_file = open(args.output, "w", encoding="utf-8")
            except IOError as e:
                print(f"Error: Could not open output file {args.output}: {str(e)}")
                sys.exit(2)
        try:
            report_kwargs = {"grade": grade, "score_val": score_val, "quiet": is_quiet}
            if args.output:
                report_kwargs["output_path"] = args.output
            reporter.report(demo_findings, stream=output_file, **report_kwargs)
            footer_stream = output_file if output_file else sys.stdout
            if not is_quiet and args.format == "console" and not getattr(args, "compact", False):
                print(f"{get_icon('stats', use_unicode)} Demo Grade: {grade} ({score_val}/100) | Findings: {len(demo_findings)} across {demo_scanner.files_scanned} sample files ({demo_scanner.scan_duration_s:.2f}s)", file=footer_stream)
                print(f"{get_icon('tip', use_unicode)} Ready for your project? Run: ghostcheck scan .   or   ghostcheck init --hook", file=footer_stream)
        finally:
            if output_file:
                output_file.close()
        sys.exit(0)

    if args.command == "baseline" and not getattr(args, "baseline_cmd", None):
        baseline_parser.print_help()
        sys.exit(2)

    # Determine target and file list
    target_path = getattr(args, "path", ".")
    limit_files = None

    if args.command in ("scan", "check-deps", "check-rules", "check-secrets") and not os.path.exists(target_path):
        print(f"{get_icon('warn', use_unicode)} Error: Target path '{target_path}' does not exist.")
        sys.exit(2)

    # Load configuration
    try:
        config = GhostCheckConfig(target_path)
        config.update_from_args(args)
    except ValueError as e:
        print(f"{get_icon('warn', use_unicode)} Configuration Error: {e}")
        sys.exit(2)
    
    if args.command == "scan":
        git_scanner = GitDiffScanner(target_path)
        if args.staged:
            if not git_scanner.is_git_repo():
                print("Error: Not a git repository.")
                sys.exit(2)
            limit_files = git_scanner.get_staged_files()
            if not limit_files:
                print("No staged files to scan.")
                sys.exit(0)
        elif args.diff:
            if not git_scanner.is_git_repo():
                print("Error: Not a git repository.")
                sys.exit(2)
            limit_files = git_scanner.get_diff_files(args.diff)
            if not limit_files:
                print("No files changed since ref.")
                sys.exit(0)

    if args.debug:
        import logging
        os.environ["GHOSTCHECK_DEBUG"] = "1"
        logging.basicConfig(level=logging.DEBUG, stream=sys.stderr, format="[%(levelname)s] %(name)s: %(message)s")

    if args.command == "list-checks":
        print(f"{get_icon('info', use_unicode)} Available Checks (v{__version__}):")
        checks = [
            ("hallucination",     "Scan for hallucinated packages in requirements.txt/package.json"),
            ("secrets",           "Scan for hardcoded secrets using regex, AST & entropy analysis"),
            ("env",               "Scan .env files for exposed secrets"),
            ("rules",             "Lint AI agent rules (.cursorrules, AGENTS.md, CLAUDE.md)"),
            ("docker",            "Audit Dockerfiles & docker-compose for security risks"),
            ("iac",               "Audit Terraform/CloudFormation/K8s templates"),
            ("ci_cd",             "Scan CI pipeline configs (GitHub Actions/GitLab CI)"),
            ("mcp",               "Audit Model Context Protocol configuration & tool poisoning"),
            ("supply_chain",      "Check AI supply chain & agentic dependencies"),
            ("mobile",            "Audit mobile configs (AndroidManifest.xml, Info.plist)"),
            ("api",               "Lint API endpoints for CORS, auth, and rate-limit issues"),
            ("vuln",              "Query OSV for known vulnerabilities in dependencies"),
            ("logic",             "Detect business logic bypass patterns (subscription, admin, debug)"),
            ("privilege",         "Audit agent least privilege (GITHUB_TOKEN scopes, MCP mounts, CLI keys)"),
            ("shadow_ai",         "Detect unauthorized AI SDKs, local LLM endpoints, and IDE extensions"),
            ("entropy",           "Detect high-entropy secret tokens and credentials"),
            ("tamper",            "Detect scanner evasion, long-line padding, and malformed inline ignores"),
            ("context_inflation", "Detect context window flooding and invisible Unicode padding"),
            ("data_exfiltration", "Detect sensitive data exfiltration via LLM prompts, MCP tools, or SSRF"),
            ("killswitch",        "Verify loop caps, recursion limits, LLM timeouts, and HITL confirmations"),
            ("lethal_trifecta",   "Detect co-occurrence of private data, untrusted input, and command execution"),
            ("silent_install",    "Detect silent or unpinned dynamic background package installations"),
            ("prompt_template",   "Scan prompt templates (.prompt, .jinja2) for injection and missing delimiters"),
            ("ai_marker",         "Track AI-generated code markers and unreviewed AI commit trailers"),
            ("rag_memory",        "Audit RAG corpora, persistent agent memory, and Vector DB metadata for poisoning"),
            ("multimodal_polyglot", "Detect polyglot magic-byte spoofing and PNG/JPEG/SVG hidden prompt injections"),
            ("env_egress",        "Audit subprocess LLM credential leakage and agent container network egress"),
            ("firebase",          "Audit Firebase Firestore/Storage/RTDB security rules"),
            ("agency",            "Audit excessive agency and destructive permissions in workflows and agent rules"),
        ]
        for name, desc in checks:
            print(f"  - {name:<18}: {desc}")
        sys.exit(0)

    if args.command == "list-plugins":
        from .plugin_manager import PluginManager
        pm = PluginManager()
        pm.load_builtins()
        print(f"{get_icon('info', use_unicode)} Loaded Scanners ({len(pm.get_all_scanners())}):")
        for name in pm.get_all_scanners():
            print(f"  - {name}")
        print(f"{get_icon('info', use_unicode)} Loaded Reporters ({len(pm.get_all_reporters())}):")
        for name in pm.get_all_reporters():
            print(f"  - {name}")
        sys.exit(0)

    from .scanner import Scanner
    from .plugin_manager import PluginManager
    
    # Load reporters only here; Scanner loads scanner plugins without duplicating discovery
    pm = PluginManager()
    pm.load_reporters()

    # Initialize scanner (never pre-load existing baseline when creating a new baseline)
    is_baseline_create = (args.command == "baseline" and args.baseline_cmd == "create")
    scanner = Scanner(
        target_path, 
        ignore_enabled=not args.no_ignore, 
        offline=config.get("offline", False),
        config=config,
        baseline_path=None if is_baseline_create else args.baseline,
        load_baseline=not is_baseline_create,
        use_cache=not getattr(args, "no_cache", False),
    )
    
    try:
        findings = []
        if args.command == "scan":
            findings = scanner.scan(limit_files=limit_files)
        elif args.command == "check-deps":
            findings = scanner.scan_dependencies(limit_files=limit_files)
        elif args.command == "check-rules":
            findings = scanner.scan_rules(limit_files=limit_files)
        elif args.command == "check-secrets":
            findings = scanner.scan_secrets(limit_files=limit_files)
            
        # Baseline creation
        if args.command == "baseline" and args.baseline_cmd == "create":
            scan_findings = scanner.scan()
            sanitized_findings = [
                {k: v for k, v in f.items() if not str(k).startswith('_')} if isinstance(f, dict) else f
                for f in scan_findings
            ]
            with open(args.output, "w", encoding='utf-8') as f:
                json.dump({"findings": sanitized_findings}, f, indent=4, ensure_ascii=False)
            print(f"{get_icon('ok', use_unicode)} Baseline created with {len(sanitized_findings)} findings at {args.output}")
            sys.exit(0)

        # Filter by severity (case-insensitive)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        threshold_name = str(args.severity or config.get("severity_threshold", "INFO")).upper()
        threshold = severity_order.get(threshold_name, 4)
        findings = [f for f in findings if severity_order.get(str(f.get('severity') or 'INFO').upper(), 4) <= threshold]
        
        # Calculate score
        grade, score_val = scanner.scoring_engine.calculate_score(findings)
        
        # Report
        output_file = None

        reporter_cls = pm.get_reporter(args.format)
        if not reporter_cls:
            # Fallback to console if not found
            reporter_cls = pm.get_reporter('console')
            if not reporter_cls:
                print(f"Fatal Error: No reporter found for format '{args.format}' and fallback 'console' is missing.")
                sys.exit(2)
        
        # Instantiate reporter (pass common kwargs, some might ignore them)
        try:
            reporter = reporter_cls(
                use_color=not args.no_color and not args.output,
                use_unicode=use_unicode,
                compact=getattr(args, 'compact', False),
                quiet=getattr(args, 'quiet', False)
            )
        except TypeError:
            try:
                reporter = reporter_cls(
                    use_color=not args.no_color and not args.output,
                    use_unicode=use_unicode,
                    compact=getattr(args, 'compact', False)
                )
            except TypeError:
                try:
                    reporter = reporter_cls(use_color=not args.no_color and not args.output, use_unicode=use_unicode)
                except TypeError:
                    reporter = reporter_cls()

        if args.output:
            try:
                output_file = open(args.output, 'w', encoding='utf-8')
            except IOError as e:
                print(f"Error: Could not open output file {args.output}: {str(e)}")
                sys.exit(2)
        
        try:
            files_scanned_val = getattr(scanner, 'files_scanned', None)
            files_ignored_val = getattr(scanner, 'files_ignored', 0)
            scan_dur_val = getattr(scanner, 'scan_duration_s', 0.0)
            cache_hits_val = getattr(scanner, 'cache_hits', 0)
            if not isinstance(files_scanned_val, int):
                files_scanned_val = None
            if not isinstance(files_ignored_val, int):
                files_ignored_val = 0
            if not isinstance(scan_dur_val, (int, float)):
                scan_dur_val = 0.0
            if not isinstance(cache_hits_val, int):
                cache_hits_val = 0

            report_kwargs = {
                "grade": grade,
                "score_val": score_val,
                "quiet": getattr(args, 'quiet', False),
                "files_scanned": files_scanned_val if args.command == "scan" else None,
                "files_ignored": files_ignored_val if args.command == "scan" else 0,
            }
            if args.output:
                report_kwargs["output_path"] = args.output
            reporter.report(findings, stream=output_file, **report_kwargs)
            
            footer_stream = output_file if output_file else sys.stdout
            # Pre-compute fail verdict so human & CI operators see the exact exit judgment
            fail_severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
            fail_on_name = (args.fail_on or "HIGH").upper()
            fail_threshold = fail_severity_order.get(fail_on_name, 4)
            exceeds_fail_on = any(
                fail_severity_order.get((fnd.get('severity') or "INFO").upper(), 1) >= fail_threshold
                for fnd in findings
            )
            should_fail = bool(findings and not args.soft_fail and exceeds_fail_on)

            # Warn explicitly if 0 files were scanned because everything was ignored
            if (
                not getattr(args, 'quiet', False)
                and args.format == "console"
                and args.command == "scan"
                and files_scanned_val == 0
                and files_ignored_val > 0
            ):
                print(
                    f"{get_icon('warn', use_unicode)} Warning: 0 files scanned ({files_ignored_val} ignored by .ghostcheckignore / exclude_patterns). Use --no-ignore to scan ignored paths.",
                    file=footer_stream
                )

            # If console and we have cache hits
            if not getattr(args, 'quiet', False) and args.format == "console" and cache_hits_val > 0:
                print(f"  ({cache_hits_val} files loaded from cache)", file=footer_stream)
            
            # Summary footer for console (skip extra footer in compact or quiet mode as report handles it)
            if not getattr(args, 'quiet', False) and args.format == "console" and not getattr(args, 'compact', False):
                color_func = getattr(reporter, '_color', lambda text, sev: text)
                mode_parts = ["offline" if config.get("offline", False) else "online"]
                if getattr(scanner, 'active_preset', None) and isinstance(scanner.active_preset, dict):
                    mode_parts.append(f"preset: {scanner.active_preset.get('name', 'generic')}")
                if (files_scanned_val is not None and files_scanned_val > 0) or scan_dur_val > 0:
                    print(
                        f"  Scanned {files_scanned_val or 0} files in {scan_dur_val:.2f}s ({', '.join(mode_parts)})",
                        file=footer_stream
                    )
                print(f"\n{get_icon('stats', use_unicode)} {color_func('Project Security Grade:', 'INFO')} {grade} ({score_val}/100)", file=footer_stream)
                print(f"{get_icon('info', use_unicode)} Total findings: {len(findings)}", file=footer_stream)
                if should_fail:
                    print(f"{get_icon('warn', use_unicode)} Verdict: {color_func(f'FAIL (findings >= --fail-on {fail_on_name})', 'CRITICAL')}", file=footer_stream)
                elif exceeds_fail_on and args.soft_fail:
                    print(f"{get_icon('info', use_unicode)} Verdict: {color_func('PASS (soft-fail enabled)', 'MEDIUM')}", file=footer_stream)
                else:
                    print(f"{get_icon('ok', use_unicode)} Verdict: {color_func(f'PASS (no findings >= --fail-on {fail_on_name})', 'INFO')}", file=footer_stream)
                if len(findings) > 15 and (args.fail_on in ("MEDIUM", "INFO", "LOW")):
                    print(f"{get_icon('tip', use_unicode)} Tip: For CI pipelines, use --fail-on HIGH to focus on actionable security risks.", file=footer_stream)

            if should_fail:
                sys.exit(1)
            sys.exit(0)
        finally:
            if output_file:
                output_file.close()

    except Exception as e:
        print(f"Fatal Error: {str(e)}")
        # If debugging, print traceback
        if os.environ.get("GHOSTCHECK_DEBUG") == "1":
            import traceback
            traceback.print_exc()
        sys.exit(2)

if __name__ == "__main__":
    main()
