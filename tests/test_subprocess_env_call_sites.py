"""B09: inventory process creation and require explicit child environments."""
import ast
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("adapters", "core", "scripts", "research")
SUBPROCESS = {"run", "Popen", "check_output", "check_call", "call", "getoutput", "getstatusoutput"}
ASYNCIO = {"create_subprocess_exec", "create_subprocess_shell"}
MODULES = {"subprocess", "asyncio", "os", "adapters.bounded_process"}


def _dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _scan_tree(tree, rel):
    module_aliases = {}
    function_aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in MODULES:
                    module_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module in MODULES:
            for alias in node.names:
                function_aliases[alias.asname or alias.name] = (node.module, alias.name)

    sites = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        kws = {kw.arg for kw in node.keywords}
        fn = node.func
        if isinstance(fn, ast.Name):
            if fn.id == "run_bounded":
                sites.append((rel, node.lineno, "run_bounded", kws))
                continue
            target = function_aliases.get(fn.id)
            if target:
                module, name = target
                if module == "adapters.bounded_process" and name == "run_bounded":
                    sites.append((rel, node.lineno, "run_bounded", kws))
                elif module == "subprocess" and name in SUBPROCESS:
                    sites.append((rel, node.lineno, f"subprocess.{name}", kws))
                elif module == "asyncio" and name in ASYNCIO:
                    sites.append((rel, node.lineno, f"asyncio.{name}", kws))
                elif module == "os" and (
                    name in {"system", "popen"} or name.startswith(("exec", "spawn"))
                ):
                    sites.append((rel, node.lineno, f"os.{name}", kws))
            continue
        if not isinstance(fn, ast.Attribute):
            continue
        owner = _dotted_name(fn.value)
        canonical = module_aliases.get(owner, owner)
        name = fn.attr
        if canonical == "adapters.bounded_process" and name == "run_bounded":
            sites.append((rel, node.lineno, "run_bounded", kws))
        elif canonical == "subprocess" and name in SUBPROCESS:
            sites.append((rel, node.lineno, f"subprocess.{name}", kws))
        elif canonical == "asyncio" and name in ASYNCIO:
            sites.append((rel, node.lineno, f"asyncio.{name}", kws))
        elif canonical == "os" and (
            name in {"system", "popen"} or name.startswith(("exec", "spawn"))
        ):
            sites.append((rel, node.lineno, f"os.{name}", kws))
    return sites


def _call_sites():
    sites = []
    for top in SCANNED:
        root = ROOT / top
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if "/." in "/" + rel or "__pycache__" in rel:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            sites.extend(_scan_tree(tree, rel))
    return sites


def test_scan_finds_the_known_call_sites():
    sites = _call_sites()
    assert len(sites) >= 30, sites


def test_scanner_detects_import_aliases():
    tree = ast.parse("""
import subprocess as sp
from subprocess import Popen as spawn
import os as operating
from asyncio import create_subprocess_exec as create
from adapters.bounded_process import run_bounded as bounded
sp.run(["x"], env={})
spawn(["x"], env={})
operating.system("x")
create("x", env={})
bounded(["x"], env={})
""")
    found = {site[2] for site in _scan_tree(tree, "fixture.py")}
    assert found == {
        "subprocess.run", "subprocess.Popen", "os.system",
        "asyncio.create_subprocess_exec", "run_bounded",
    }


def test_every_subprocess_call_site_passes_an_explicit_environment():
    missing = [
        f"{rel}:{line} {fn}"
        for rel, line, fn, kws in _call_sites()
        if fn.startswith(("subprocess.", "asyncio.", "run_bounded")) and "env" not in kws
    ]
    assert not missing, (
        "child process call site lacks explicit env=child_process_environment(): "
        + ", ".join(missing)
    )


def test_no_os_level_process_launch_that_cannot_take_a_filtered_environment():
    raw = [
        f"{rel}:{line} {fn}"
        for rel, line, fn, _ in _call_sites()
        if fn in ("os.system", "os.popen")
        or (fn.startswith("os.exec") and not fn.endswith("e"))
        or (fn.startswith("os.spawn") and not fn.endswith("e"))
    ]
    assert not raw, raw


@pytest.mark.parametrize("secret", (
    "AIOS_AUTHORITY_ATTESTATION_SECRET",
    "AIOS_EVIDENCE_SIGNING_SECRET",
))
def test_git_head_child_does_not_receive_deployment_secrets(monkeypatch, tmp_path, secret):
    """Keep the original git_head regression check under the stricter policy."""
    from adapters.minimind import adapter
    monkeypatch.setenv(secret, "synthetic-parent-secret")
    seen = {}

    def fake(argv, **kwargs):
        seen["env"] = kwargs.get("env")
        return "0" * 40 + "\n"

    monkeypatch.setattr(adapter.subprocess, "check_output", fake)
    adapter.git_head(tmp_path)
    assert seen["env"] is not None
    assert secret not in seen["env"]


def test_minimind_adapter_still_runs_as_a_script(tmp_path):
    """The capability checker invokes this adapter as a standalone script."""
    import json
    import sys
    from core.process_env import child_process_environment

    env = child_process_environment()
    env["MINIMIND_ROOT"] = str(tmp_path)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "adapters" / "minimind" / "adapter.py")],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["provenance"]["adapter"] == "minimind.model@1"


def test_minimind_isolation_shell_harness_uses_a_clean_child_environment():
    source = (ROOT / "scripts" / "minimind_isolation_e2e.sh").read_text(encoding="utf-8")
    assert "env -i PATH=/usr/bin:/bin HOME=/tmp PYTHONDONTWRITEBYTECODE=1" in source
    assert "AIOS_MINIMIND_ISOLATION_ROLE" in source
