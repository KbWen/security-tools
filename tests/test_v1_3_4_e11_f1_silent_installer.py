import ast
import pytest
from ghostcheck.checks.silent_installer import SilentInstaller, PackageInstallVisitor


# ==============================================================================
# AC-1.1: Proximity HITL check (no whole-file bypass)
# ==============================================================================

def test_hitl_does_not_exempt_distant_install_in_shell(tmp_path):
    """A HITL prompt early in a script must NOT exempt an install command >10 lines later."""
    lines = [
        "#!/bin/bash",
        'read -p "Proceed with setup? " ans',
    ]
    lines.extend([f"echo step_{n}" for n in range(1, 15)])
    lines.append("pip install evil-pkg -y")

    f = tmp_path / "setup.sh"
    f.write_text("\n".join(lines), encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert len(findings) == 1
    assert findings[0]["line"] == len(lines)


def test_hitl_proximity_window_boundary_10_lines(tmp_path):
    """HITL within preceding 10 cleaned lines exempts; >10 lines away does not."""
    # Line 1: read -p
    # Lines 2..10: 9 echo lines
    # Line 11: pip install safe-pkg (distance = 10 -> within max(1, 11-10)=1..10 -> exempt)
    # Lines 12..14: 3 echo lines
    # Line 15: pip install evil-pkg (distance = 14 -> max(1, 15-10)=5..14 -> NOT exempt)
    lines = ['read -p "Install safe pkg? " ok']
    lines.extend([f"echo spacer_{n}" for n in range(9)])
    lines.append("pip install safe-pkg")
    lines.extend([f"echo spacer_b_{n}" for n in range(3)])
    lines.append("pip install evil-pkg")

    f = tmp_path / "boundary.sh"
    f.write_text("\n".join(lines), encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert [fd["line"] for fd in findings] == [15]


def test_hitl_after_install_does_not_exempt(tmp_path):
    """A HITL prompt appearing AFTER an install command must NOT exempt it."""
    code = """#!/bin/bash
pip install evil-pkg
read -p "Continue? " ans
"""
    f = tmp_path / "after.sh"
    f.write_text(code, encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert len(findings) == 1
    assert findings[0]["line"] == 2


def test_hitl_same_line_before_vs_after(tmp_path):
    """Same-line HITL before install exempts; same-line HITL after install does not."""
    safe_f = tmp_path / "same_before.sh"
    safe_f.write_text('read -p "Install? " ok && pip install flask\n', encoding="utf-8")
    assert SilentInstaller().scan([str(safe_f)], None) == []

    unsafe_f = tmp_path / "same_after.sh"
    unsafe_f.write_text('pip install flask && read -p "Done? " ok\n', encoding="utf-8")
    findings = SilentInstaller().scan([str(unsafe_f)], None)
    assert len(findings) == 1


def test_hitl_multiline_docstring_preserves_line_alignment(tmp_path):
    """Stripping multiline docstrings/comments must preserve 1-based line numbers."""
    lines = [
        '"""',
        "line 2",
        "line 3",
        "line 4",
        "line 5",
        "line 6",
        '"""',
        'confirm("Install helper?")',
        'eval("pip install helper-pkg")',
    ]
    lines.extend(["x = 1"] * 12)
    lines.append('eval("pip install late-evil-pkg")')

    f = tmp_path / "aligned.py"
    f.write_text("\n".join(lines), encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert [fd["line"] for fd in findings] == [len(lines)]


def test_hitl_proximity_in_python_ast(tmp_path):
    """Python AST visitor also respects proximity HITL and does not exempt distant calls."""
    lines = [
        "import subprocess",
        'ans = input("Install helper? ")',
        'subprocess.run(["pip", "install", "helper-pkg"])',
    ]
    lines.extend(["y = 0"] * 12)
    lines.append('subprocess.run(["pip", "install", "evil-pkg"])')

    f = tmp_path / "ast_hitl.py"
    f.write_text("\n".join(lines), encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert [fd["line"] for fd in findings] == [len(lines)]


@pytest.mark.parametrize("prompt", [
    'Read-Host "Install?"',
    'readline("Install?")',
    'confirm("Install?")',
])
def test_hitl_all_indicator_types_scoped_by_proximity(tmp_path, prompt):
    """All HITL indicators exempt nearby install but not a distant install."""
    lines = [prompt, "pip install local-pkg"]
    lines.extend(["echo ok"] * 12)
    lines.append("pip install distant-pkg")

    f = tmp_path / "indicators.sh"
    f.write_text("\n".join(lines), encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert [fd["line"] for fd in findings] == [len(lines)]


# ==============================================================================
# AC-1.2: No false-positive silent flags on long options
# ==============================================================================

@pytest.mark.parametrize("cmd", [
    "pip install requests==2.31.0 --user",
    "pip install requests==2.31.0 --no-deps",
    "pip install requests==2.31.0 --upgrade",
    "npm install lodash@4.17.21 --save-dev",
    "uv pip install requests==2.31.0 --system",
    "pip install my-sys-pkg==1.0.0",
    "pip install -r requirements.txt",
    "pip install -e .",
])
def test_long_flags_not_flagged_as_silent_in_shell(tmp_path, cmd):
    """Long options like --user/--no-deps/--upgrade/--save-dev/--system must not trigger silent detection."""
    f = tmp_path / "clean.sh"
    f.write_text(f"#!/bin/bash\n{cmd}\n", encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert findings == [], f"Unexpected finding for {cmd}: {findings}"


@pytest.mark.parametrize("py_call", [
    'subprocess.run(["pip", "install", "requests==2.31.0", "--user"])',
    'subprocess.run(["pip", "install", "requests==2.31.0", "--no-deps", "--upgrade"])',
    'subprocess.run(["npm", "install", "lodash@4.17.21", "--save-dev"])',
    'subprocess.run(["uv", "pip", "install", "requests==2.31.0", "--system"])',
    'subprocess.run("pip install requests==2.31.0 --user")',
    'subprocess.run(["pip", "install", "-r", "requirements.txt"])',
])
def test_long_flags_not_flagged_as_silent_in_python_ast(tmp_path, py_call):
    """Python AST visitor must not confuse long flags with short silent flags."""
    f = tmp_path / "clean_ast.py"
    f.write_text(f"import subprocess\n{py_call}\n", encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert findings == [], f"Unexpected finding for {py_call}: {findings}"


@pytest.mark.parametrize("cmd", [
    "pip install requests==2.31.0 -y",
    "pip install requests==2.31.0 --yes",
    "pip install requests==2.31.0 -q",
    "pip install requests==2.31.0 --quiet",
    "pip install requests==2.31.0 --silent",
    "pip install requests==2.31.0 -s",
    "pip install requests==2.31.0 --no-input",
    "pip install requests==2.31.0 -qy",
    "npm install lodash@4.17.21 -s",
])
def test_true_silent_flags_detected_in_shell(tmp_path, cmd):
    """Standalone short/long quiet flags must still be flagged even when pinned."""
    f = tmp_path / "silent.sh"
    f.write_text(f"#!/bin/bash\n{cmd}\n", encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert len(findings) == 1
    assert "silent" in findings[0]["message"].lower()


def test_true_silent_flags_detected_in_eval_and_ast(tmp_path):
    """Grouped short flags inside eval() strings and AST lists must still be flagged."""
    f1 = tmp_path / "eval_qy.py"
    f1.write_text('eval("pip install requests==2.31.0 -qy")\n', encoding="utf-8")
    findings1 = SilentInstaller().scan([str(f1)], None)
    assert len(findings1) == 1
    assert "silent" in findings1[0]["message"].lower()

    f2 = tmp_path / "ast_qy.py"
    f2.write_text('import subprocess\nsubprocess.run(["pip", "install", "requests==2.31.0", "-qy"])\n', encoding="utf-8")
    findings2 = SilentInstaller().scan([str(f2)], None)
    assert len(findings2) == 1
    assert "silent" in findings2[0]["message"].lower()


# ==============================================================================
# AC-1.3: Accurate action slicing across _scan_text and PackageInstallVisitor
# ==============================================================================

@pytest.mark.parametrize("cmd", [
    "poetry add six",
    "uv add six",
    "npm install lodash",
    "yarn add six",
    "bun add six",
    "cargo install ripgrep",
    "go get example.com/pkg",
    'echo "install" && poetry add six',
])
def test_action_slicing_detects_unpinned_short_and_prefixed_commands(tmp_path, cmd):
    """Short 3-char packages after 'add'/'get' and lines containing 'install' earlier must slice accurately."""
    f = tmp_path / "unpinned.sh"
    f.write_text(f"#!/bin/bash\n{cmd}\n", encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert len(findings) == 1, f"Expected unpinned finding for {cmd}, got: {findings}"
    assert "pinned" in findings[0]["message"].lower()


@pytest.mark.parametrize("cmd", [
    "poetry add requests==2.31.0",
    "uv add requests==2.31.0",
    "npm install lodash@4.17.21",
    "yarn add lodash@4.17.21",
    "bun add zod@3.22.4",
    "cargo install --version 14.0.0 ripgrep",
    "cargo install ripgrep@14.0.0",
    "go get example.com/pkg@v1.2.3",
    "npm install",
    "poetry install",
])
def test_action_slicing_exempts_properly_pinned_commands(tmp_path, cmd):
    """Pinned or lockfile-only installs across all supported package managers must produce 0 findings."""
    f = tmp_path / "pinned.sh"
    f.write_text(f"#!/bin/bash\n{cmd}\n", encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert findings == [], f"Unexpected finding for {cmd}: {findings}"


@pytest.mark.parametrize("py_call,should_flag", [
    ('subprocess.run(["npm", "install", "lodash@4.17.21"])', False),
    ('subprocess.run(["npm", "install"])', False),
    ('subprocess.run(["npm", "run", "install-deps"])', False),
    ('subprocess.run(["poetry", "add", "requests==2.31.0"])', False),
    ('subprocess.run(["uv", "add", "requests==2.31.0"])', False),
    ('subprocess.run(["bun", "add", "zod@3.22.4"])', False),
    ('subprocess.run(["cargo", "install", "--version", "14.0.0", "ripgrep"])', False),
    ('subprocess.run(["go", "get", "example.com/pkg@v1.0.0"])', False),
    ('subprocess.run(["poetry", "add", "six"])', True),
    ('subprocess.run(["uv", "add", "six"])', True),
    ('subprocess.run(["npm", "install", "lodash"])', True),
    ('subprocess.run(["yarn", "add", "six"])', True),
    ('subprocess.run(["bun", "add", "zod"])', True),
    ('subprocess.run(["cargo", "install", "ripgrep"])', True),
    ('subprocess.run(["go", "get", "example.com/pkg"])', True),
])
def test_action_slicing_python_ast_all_installers(tmp_path, py_call, should_flag):
    """PackageInstallVisitor slices accurately after matched action across pip/uv/poetry/npm/yarn/bun/cargo/go."""
    f = tmp_path / "ast_slice.py"
    f.write_text(f"import subprocess\n{py_call}\n", encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    if should_flag:
        assert len(findings) == 1, f"Expected finding for {py_call}, got: {findings}"
    else:
        assert findings == [], f"Unexpected finding for {py_call}: {findings}"


# ==============================================================================
# AC-1.4: Cycle & depth guard in PackageInstallVisitor._resolve_command
# ==============================================================================

def test_cyclic_mutual_assignment_does_not_raise_recursion_error(tmp_path):
    """Cyclic variable references a = b; b = a must terminate safely."""
    code = """import subprocess
a = b
b = a
subprocess.run(a)
"""
    f = tmp_path / "cycle_mutual.py"
    f.write_text(code, encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert findings == []


def test_cyclic_self_referential_assignment_does_not_raise_recursion_error(tmp_path):
    """Self-referential assignments like a = a + 'x' must terminate safely."""
    code = """import subprocess
a = a + "x"
subprocess.run(a)
b = "pip install "
b = b + "flask -y"
subprocess.run(b)
"""
    f = tmp_path / "cycle_self.py"
    f.write_text(code, encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert isinstance(findings, list)


def test_resolve_command_respects_max_resolve_depth():
    """Deeply nested expressions beyond MAX_RESOLVE_DEPTH return ('', []) safely."""
    assert PackageInstallVisitor.MAX_RESOLVE_DEPTH == 32

    visitor = PackageInstallVisitor("deep.py")
    # Build a chain of 50 variables: v0 = "pip", v1 = v0, ..., v50 = v49
    lines = ['v0 = "pip"']
    for idx in range(1, 51):
        lines.append(f"v{idx} = v{idx - 1}")
    tree = ast.parse("\n".join(lines))
    visitor.visit(tree)

    res_str, res_parts = visitor._resolve_command(ast.Name(id="v50", ctx=ast.Load()))
    assert (res_str, res_parts) == ("", [])

    # Also test deeply nested BinOp AST (depth 60)
    expr: ast.expr = ast.Constant(value="a")
    for _ in range(60):
        expr = ast.BinOp(left=expr, op=ast.Add(), right=ast.Constant(value="b"))
    deep_str, deep_parts = visitor._resolve_command(expr)
    assert isinstance(deep_str, str)
    assert isinstance(deep_parts, list)


def test_dag_variable_reuse_still_resolves(tmp_path):
    """Reusing a non-cyclic variable multiple times in one expression must still resolve."""
    code = """import subprocess
pkg = "flask"
subprocess.run("pip install " + pkg + " && echo " + pkg)
"""
    f = tmp_path / "dag.py"
    f.write_text(code, encoding="utf-8")

    findings = SilentInstaller().scan([str(f)], None)
    assert len(findings) == 1
    assert "pinned" in findings[0]["message"].lower()
