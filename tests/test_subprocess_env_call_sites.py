"""B09: every child process started by AIOS code gets an explicit environment with the deployment
secrets withheld (core.process_env.child_process_environment). A call site that omits ``env=`` makes the
child inherit the whole os.environ, including AIOS_AUTHORITY_ATTESTATION_SECRET and
AIOS_EVIDENCE_SIGNING_SECRET (git, for one, runs repository-configured commands such as core.fsmonitor)."""
import ast
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("adapters", "core", "scripts", "research", "tests/legacy_reference")
SUBPROCESS = {"run", "Popen", "check_output", "check_call", "call"}
SECRETS = ("AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET")


def _call_sites():
    sites = []
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if "/." in "/" + rel or "__pycache__" in rel:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) \
                        or not isinstance(node.func.value, ast.Name):
                    continue
                mod, fn = node.func.value.id, node.func.attr
                kinds = {"subprocess": fn in SUBPROCESS,
                         "asyncio": fn in ("create_subprocess_exec", "create_subprocess_shell"),
                         "os": fn in ("system", "popen") or fn.startswith(("exec", "spawn"))}
                if kinds.get(mod):
                    sites.append((rel, node.lineno, f"{mod}.{fn}", {k.arg for k in node.keywords}))
    return sites


def test_scan_finds_the_known_call_sites():
    sites = _call_sites()
    # Keep scanning the exact historical fixtures moved out of runtime paths,
    # rather than reducing the prior coverage threshold to manufacture green.
    assert len(sites) >= 30, sites
    active={rel for rel,_,_,_ in sites if not rel.startswith("tests/legacy_reference/")}
    historical={rel for rel,_,_,_ in sites if rel.startswith("tests/legacy_reference/")}
    assert {"core/vnext_timon_stage.py","core/vnext_oracle.py","adapters/bounded_process.py"}<=active
    assert {"tests/legacy_reference/ci_repair_apply.py","tests/legacy_reference/ci_repair_propose.py",
            "tests/legacy_reference/minimind_workload_entry.py","tests/legacy_reference/run_3_workload_conformance.py"}<=historical
    assert not (active & {"scripts/ci_repair_apply.py","scripts/ci_repair_propose.py",
                         "scripts/run_workload_adapter.py","scripts/run_3_workload_conformance.py"})


def test_every_subprocess_call_site_passes_an_explicit_environment():
    missing = [f"{rel}:{line} {fn}" for rel, line, fn, kws in _call_sites()
               if fn.startswith(("subprocess.", "asyncio.")) and "env" not in kws]
    assert not missing, "child process inherits os.environ (pass env=child_process_environment()): " + \
        ", ".join(missing)


def test_no_os_level_process_launch_that_cannot_take_a_filtered_environment():
    raw = [f"{rel}:{line} {fn}" for rel, line, fn, _ in _call_sites()
           if fn in ("os.system", "os.popen") or (fn.startswith("os.exec") and not fn.endswith("e"))
           or (fn.startswith("os.spawn") and not fn.endswith("e"))]
    assert not raw, raw


@pytest.mark.parametrize("secret", SECRETS)
def test_git_head_child_does_not_receive_deployment_secrets(monkeypatch, tmp_path, secret):
    """Behavioural reproducer for one former call site (env=None inherited the secret)."""
    from adapters.minimind import adapter
    monkeypatch.setenv(secret, "TOP-SECRET")
    seen = {}

    def fake(argv, **kw):
        seen["env"] = kw.get("env")
        return "0" * 40 + "\n"
    monkeypatch.setattr(adapter.subprocess, "check_output", fake)
    adapter.git_head(tmp_path)
    assert seen["env"] is not None and secret not in seen["env"], seen


def test_minimind_adapter_still_runs_as_a_script(tmp_path):
    """The capability checker runs adapters/minimind/adapter.py as a script (no package on sys.path)."""
    import json
    import os
    import sys
    from core.process_env import child_process_environment
    env = child_process_environment()
    env["MINIMIND_ROOT"] = str(tmp_path)
    p = subprocess.run([sys.executable, str(ROOT / "adapters" / "minimind" / "adapter.py")], cwd=str(tmp_path),
                       capture_output=True, text=True, env=env, timeout=60)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["provenance"]["adapter"] == "minimind.model@1"
