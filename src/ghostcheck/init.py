import os
import json
import logging
from .presets.manager import PresetManager

logger = logging.getLogger(__name__)

class GhostCheckInitializer:
    DEFAULT_CONFIG_TEMPLATE = """# GhostCheck Configuration File
# For more info: https://github.com/KbWen/security-tools

severity_threshold = "{severity}"
exclude_patterns = {excludes}
# Uncomment enabled_checks to restrict scanning to specific modules (defaults to all checks):
{checks}
disabled_rules = []
offline = false
preset = "{preset}"
# proxy = "http://proxy.example.com:8080"

# [Custom Language Support]
# Add custom negative keywords for documentation (e.g., "don't do this")
# custom_safe_keywords = ["нельзя", "запрещено"]
# Add custom example keywords for documentation (e.g., "for example")
# custom_example_keywords = ["например", "образец"]

[tool.ghostcheck]
project_name = {project_name}
project_type = "{project_type}"
"""

    def __init__(self, project_root: str):
        self.project_root = project_root
        self.preset_manager = PresetManager()

    def detect_project_type(self):
        return self.preset_manager.detect_preset(self.project_root)

    def initialize(self, force=False):
        # Check if already in a project (upward search)
        curr = os.path.abspath(self.project_root)
        while True:
            parent_config = os.path.join(curr, "ghostcheck.toml")
            if os.path.exists(parent_config):
                if curr == os.path.abspath(self.project_root):
                    if not force:
                        return False, f"ghostcheck.toml already exists at {parent_config}. Use --force to overwrite."
                else:
                    if not force:
                        return False, f"Project already initialized at parent directory: {curr}. No need to re-initialize here. Use --force to initialize subproject config."
            
            parent = os.path.dirname(curr)
            if parent == curr:
                break
            curr = parent
            
        config_path = os.path.join(self.project_root, "ghostcheck.toml")

        project_type = self.detect_project_type()
        project_name = os.path.basename(os.path.abspath(self.project_root))

        # Default excludes based on project type
        excludes = [
            ".git", "__pycache__", "venv", "node_modules", ".ghostcheck", 
            "ghostcheck-report*", "*.canary", "*.lock", "package-lock.json",
            ".next", ".firebase", ".antigravity*", "dist", "build"
        ]
        if project_type in ("django", "fastapi"):
            excludes += ["*.pyc", ".pytest_cache"]
        elif project_type == "terraform":
            excludes += [".terraform", "*.tfstate"]

        checks = ["hallucination", "secrets", "rules", "docker"]

        # Default settings based on preset
        preset_info = self.preset_manager.get_preset(project_type)
        if preset_info:
            checks = preset_info.get("scan_modules", checks)
        
        enabled_checks_line = (
            f"enabled_checks = {json.dumps(checks)}"
            if preset_info
            else f"# enabled_checks = {json.dumps(checks)}"
        )
        content = self.DEFAULT_CONFIG_TEMPLATE.format(
            severity="INFO",
            excludes=json.dumps(excludes),
            checks=enabled_checks_line,
            preset=project_type,
            project_name=json.dumps(project_name),
            project_type=project_type
        )

        os.makedirs(self.project_root, exist_ok=True)
        with open(config_path, "w", encoding='utf-8') as f:
            f.write(content)

        # Also ensure .ghostcheckignore exists
        ignore_path = os.path.join(self.project_root, ".ghostcheckignore")
        if not os.path.exists(ignore_path):
            with open(ignore_path, "w", encoding='utf-8') as f:
                f.write("# GhostCheck Ignore File\n")
                for e in excludes:
                    f.write(f"{e}\n")

        print(f"  - Config generated: {config_path}")
        print(f"  - Ignore file generated: {ignore_path}")
        print("  - Next steps: run 'ghostcheck scan .' or 'ghostcheck init --hook'")

        return True, f"GhostCheck initialized for {project_type} project"

    def generate_ci_pipeline(self, provider: str):
        provider = provider.lower()
        if provider == "github":
            return self._generate_github_action()
        elif provider == "gitlab":
            return self._generate_gitlab_ci()
        return False, f"Unsupported CI provider: {provider}"

    def _generate_github_action(self):
        from . import __version__
        workflows_dir = os.path.join(self.project_root, ".github", "workflows")
        os.makedirs(workflows_dir, exist_ok=True)
        
        ci_path = os.path.join(workflows_dir, "ghostcheck.yml")
        content = f"""name: GhostCheck Security Scan

on:
  push:
    branches: [ main, master ]
  pull_request:
    branches: [ main, master ]
  schedule:
    - cron: '0 0 * * *' # Daily scan

jobs:
  scan:
    name: GhostCheck
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # For SARIF upload
    
    steps:
      - name: Checkout Code
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0 # Full history for git-diff scan

      - name: Set up Python
        uses: actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38 # v5.4.0
        with:
          python-version: '3.11'

      - name: Install GhostCheck
        run: |
          python -m pip install --upgrade pip
          pip install git+https://github.com/KbWen/security-tools.git@v{__version__}

      - name: Run GhostCheck Scan
        run: |
          # Scan everything and output SARIF for GitHub Security Tab
          ghostcheck scan . --format sarif --output ghostcheck-results.sarif
        continue-on-error: true # Don't block pipeline by default, but report to Security Tab

      - name: Upload SARIF report
        uses: github/codeql-action/upload-sarif@b56ba49b26e50535fa1e7f7db0f4f7b4bf6da180 # v3
        if: always()
        with:
          sarif_file: ghostcheck-results.sarif
"""
        with open(ci_path, "w", encoding='utf-8') as f:
            f.write(content)
        return True, f"GitHub Action generated at {ci_path}"

    def _generate_gitlab_ci(self):
        from . import __version__
        ci_path = os.path.join(self.project_root, ".gitlab-ci.yml")
        content = f"""stages:
  - test
  - security

ghostcheck-scan:
  stage: security
  image: python:3.11-slim
  script:
    - apt-get update && apt-get install -y --no-install-recommends git
    - pip install git+https://github.com/KbWen/security-tools.git@v{__version__}
    - ghostcheck scan . --format json --output ghostcheck-report.json
  artifacts:
    reports:
      sast: ghostcheck-report.json
    paths:
      - ghostcheck-report.json
  only:
    - main
    - merge_requests
"""
        with open(ci_path, "w", encoding='utf-8') as f:
            f.write(content)
        return True, f"GitLab CI generated at {ci_path}"

    def install_pre_commit_hook(self, force: bool = False):
        git_entry = os.path.join(self.project_root, ".git")
        if not os.path.exists(git_entry):
            return False, f"Not a Git repository: {self.project_root} (missing .git). Run 'git init' first."
        if os.path.isfile(git_entry):
            # Support git worktrees/submodules where .git is a file pointing to gitdir
            try:
                with open(git_entry, "r", encoding="utf-8", errors="ignore") as f:
                    first_line = f.readline().strip()
                if first_line.lower().startswith("gitdir:"):
                    raw_gitdir = first_line.split(":", 1)[1].strip()
                    resolved_gitdir = raw_gitdir if os.path.isabs(raw_gitdir) else os.path.normpath(os.path.join(self.project_root, raw_gitdir))
                    if not os.path.isdir(resolved_gitdir) or not os.path.isfile(os.path.join(resolved_gitdir, "HEAD")):
                        return False, f"Invalid gitdir target in .git file: {resolved_gitdir}"
                    hooks_dir = os.path.join(resolved_gitdir, "hooks")
                else:
                    return False, f"Unsupported .git file format at {git_entry}"
            except OSError as e:
                logger.debug(f"Failed reading .git worktree file: {e}")
                return False, f"Failed to read .git file: {e}"
        else:
            hooks_dir = os.path.join(git_entry, "hooks")

        try:
            os.makedirs(hooks_dir, exist_ok=True)
            hook_path = os.path.join(hooks_dir, "pre-commit")
            if os.path.exists(hook_path) and not force:
                try:
                    with open(hook_path, "r", encoding="utf-8", errors="ignore") as f:
                        existing_hook = f.read()
                except OSError as e:
                    logger.debug("Failed reading existing pre-commit hook %s: %s", hook_path, e)
                    existing_hook = ""
                if "GhostCheck Pre-Commit Security Hook" in existing_hook:
                    return True, f"Git pre-commit hook already installed at {hook_path}"
                return False, f"Pre-commit hook already exists at {hook_path}. Use --force to overwrite."
            content = "#!/bin/sh\n# GhostCheck Pre-Commit Security Hook\nghostcheck scan --staged\n"
            with open(hook_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            try:
                os.chmod(hook_path, 0o755)
            except OSError as e:
                logger.debug(f"Could not chmod pre-commit hook: {e}")
            return True, f"Git pre-commit hook installed at {hook_path}"
        except OSError as e:
            logger.debug(f"Failed to install pre-commit hook: {e}")
            return False, f"Failed to install Git pre-commit hook: {e}"
