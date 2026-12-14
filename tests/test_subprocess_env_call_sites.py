"""B09: inventory process creation and require explicit child environments."""
import ast
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("adapters", "core", "scripts", "research")
SUBPROCESS = {"run", "Popen", "check_output", "check_call", "call", "getoutput", "getstatusoutput"}
ASYNCIO = {"create_subprocess_exec", "create_subprocess_shell"}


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
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                kws = {kw.arg for kw in node.keywords}
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id == "run_bounded":
                    sites.append((rel, node.lineno, "run_bounded", kws))
                    continue
                if not isinstance(fn, ast.Attribute):
                    continue
                name = fn.attr
                owner = fn.value.id if isinstance(fn.value, ast.Name) else None
                if owner == "subprocess" and name in SUBPROCESS:
                    sites.append((rel, node.lineno, f"subprocess.{name}", kws))
                elif owner == "asyncio" and name in ASYNCIO:
                    sites.append((rel, node.lineno, f"asyncio.{name}", kws))
                elif owner == "os" and (
                    name in {"system", "popen"} or name.startswith(("exec", "spawn"))
                ):
                    sites.append((rel, node.lineno, f"os.{name}", kws))
    return sites


def test_scan_finds_the_known_call_sites():
    sites = _call_sites()
    assert len(sites) >= 30, sites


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


@pytest.mark.parametrize("key", [
    "AIOS_AUTHORITY_ATTESTATION_SECRET",
    "AIOS_EVIDENCE_SIGNING_SECRET",
    "AIOS_AUTHORITY_SIGNING_KEY",
    "AIOS_PROVIDER_SIGNING_KEYS",
    "AIOS_PROVIDER_KEYRING",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "FUTURE_UNKNOWN_CREDENTIAL",
    "FUTURE_ACCESS_KEY",
    "TRY_PROVIDER_TOKEN",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "NODE_OPTIONS",
    "GIT_CONFIG_GLOBAL",
])
def test_sensitive_and_runtime_control_names_are_not_allowlisted(key):
    from core.process_env import child_process_environment
    source = {"PATH": "/usr/bin", key: "synthetic-value"}
    assert child_process_environment(source) == {"PATH": "/usr/bin"}


def test_windows_name_matching_is_case_insensitive():
    from core.process_env import child_process_environment
    result = child_process_environment(
        {
            "Path": r"C:\Windows\System32",
            "SystemRoot": r"C:\Windows",
            "github_token": "synthetic-token",
            "pythonpath": r"C:\attacker",
        },
        platform_name="nt",
    )
    assert result == {
        "Path": r"C:\Windows\System32",
        "SystemRoot": r"C:\Windows",
    }


def test_real_child_process_cannot_read_parent_credentials(monkeypatch):
    import json
    import sys
    from adapters.bounded_process import run_bounded

    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-gh-token")
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", '{"provider-a":"synthetic-signing-secret"}')
    monkeypatch.setenv("PYTHONPATH", "/synthetic/hijack")
    code = "import json,os; print(json.dumps(dict(os.environ)))"
    proc = run_bounded(
        [sys.executable, "-c", code],
        timeout=10,
        max_stdout_bytes=16384,
        max_stderr_bytes=4096,
        env=None,
    )
    assert proc.returncode == 0, proc.stderr
    child = json.loads(proc.stdout.decode("utf-8"))
    assert "GITHUB_TOKEN" not in child
    assert "AIOS_PROVIDER_SIGNING_KEYS" not in child
    assert "PYTHONPATH" not in child


def test_explicit_environment_cannot_reintroduce_credentials():
    import json
    import sys
    from adapters.bounded_process import run_bounded

    supplied = {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "GITHUB_TOKEN": "synthetic-token",
        "FUTURE_UNKNOWN_CREDENTIAL": "synthetic-credential",
        "AIOS_PROVIDER_SIGNING_KEYS": '{"provider-a":"synthetic-secret"}',
        "PYTHONPATH": "/tmp/hijack",
    }
    proc = run_bounded(
        [sys.executable, "-c", "import json,os; print(json.dumps(dict(os.environ)))"],
        timeout=10,
        max_stdout_bytes=16384,
        max_stderr_bytes=4096,
        env=supplied,
    )
    assert proc.returncode == 0, proc.stderr
    child = json.loads(proc.stdout.decode("utf-8"))
    assert child["PATH"] == "/usr/bin"
    assert child["HOME"] == "/tmp"
    assert set(child).issubset({"PATH", "HOME", "LC_CTYPE"})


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
