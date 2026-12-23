"""WS-C (credential & process boundary) adversarial tests.

Base design: v4 default-deny CallerPolicy (48d867d, 7a52fd3 process_env part),
plus B09 parent hardening (8e651b9 core/parent_hardening.py) and caller labels
bound to code locations. OS-level worker containment is NOT claimed here.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

import core.process_env as pe
from adapters.bounded_process import run_bounded
from core.process_env import (
    CALLER_MODULES, CALLERS, CREDENTIAL_GROUPS, CallerIdentityError, UnapprovedEnvironmentError,
    UnknownCallerError, child_process_environment,
)

REPO = Path(__file__).resolve().parents[1]
PROD = ("adapters", "core", "scripts", "research", "cli")
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc semantics")
ALL_CREDENTIALS = sorted(set().union(*CREDENTIAL_GROUPS.values()))


def _canary(name):
    return f"WS_C_CANARY::{name}::0123456789abcdef"


@pytest.fixture
def hostile_parent(monkeypatch):
    for name in ALL_CREDENTIALS + ["DEPLOY_API_TOKEN", "MY_APP_SECRET", "UNRELATED_APP_SETTING"]:
        monkeypatch.setenv(name, _canary(name))


def _spoof(module_rel, caller):
    """Run child_process_environment from code whose file is ``module_rel``."""
    code = compile(f"result = child_process_environment(caller={caller!r})", str(REPO / module_rel), "exec")
    scope = {"child_process_environment": child_process_environment}
    exec(code, scope)
    return scope["result"]


# --- environment allowlist and secret leakage ------------------------------------------------------

@pytest.mark.parametrize("caller", sorted(set(CALLERS) - {"default"}))
def test_no_label_receives_any_credential_or_unknown_variable(hostile_parent, caller):
    env = child_process_environment(caller=caller)
    assert not [k for k, v in env.items() if "WS_C_CANARY" in v], caller


def test_explicit_env_cannot_smuggle_credentials_or_unapproved_names():
    for name in ALL_CREDENTIALS + ["MY_APP_SECRET"]:
        with pytest.raises(UnapprovedEnvironmentError):
            child_process_environment({name: "x"}, caller="adapters.process.provider")
    with pytest.raises(UnapprovedEnvironmentError):
        child_process_environment({"UNRELATED_APP_SETTING": "x"}, caller="adapters.process.provider")


def test_provider_signing_keys_separated_from_deploy_and_ci_groups():
    groups = {k: set(v) for k, v in CREDENTIAL_GROUPS.items()}
    assert "AIOS_PROVIDER_SIGNING_KEYS" in groups["KEY-01"]
    assert not groups["KEY-01"] & groups["DEPLOY-SECRET-01"]
    assert not groups["KEY-01"] & groups["CI-CREDENTIAL-01"]
    assert not groups["DEPLOY-SECRET-01"] & groups["CI-CREDENTIAL-01"]
    for policy in CALLERS.values():  # no label may approve any credential name
        assert not {pe._norm(n) for n in ALL_CREDENTIALS} & (policy.inheritable | policy.suppliable)


# --- unknown caller / policy spoofing --------------------------------------------------------------

def test_unregistered_label_refused():
    with pytest.raises(UnknownCallerError):
        child_process_environment(caller="core.made_up.label")


def test_default_label_refused_by_name():
    with pytest.raises(UnknownCallerError):
        child_process_environment(caller="default")


def test_unidentified_launch_from_production_code_refused():
    code = compile("child_process_environment()", str(REPO / "core" / "orchestrator.py"), "exec")
    with pytest.raises(UnknownCallerError, match="default deny"):
        exec(code, {"child_process_environment": child_process_environment})


@pytest.mark.parametrize("module_rel,caller", [
    ("core/effect_authority.py", "adapters.process.provider"),           # wrong module, UNTRUSTED label
    ("core/orchestrator.py", "core.gateway_effect_adapter.cli"),         # borrow a TRUSTED_TOOL label
    ("adapters/process.py", "core.trusted_test_evidence.launcher"),      # UNTRUSTED site claims launcher
    ("scripts/ci_repair_apply.py", "scripts.ci_repair_run_trusted_tests.sudo_chown"),
])
def test_label_spoofing_from_another_module_refused(module_rel, caller):
    with pytest.raises(CallerIdentityError):
        _spoof(module_rel, caller)


def test_label_from_code_outside_repository_refused(tmp_path):
    code = compile("child_process_environment(caller='adapters.process.provider')", str(tmp_path / "x.py"), "exec")
    with pytest.raises(CallerIdentityError):
        exec(code, {"child_process_environment": child_process_environment})


def test_bound_module_is_accepted():
    assert isinstance(_spoof("adapters/process.py", "adapters.process.provider"), dict)


def test_frame_name_cannot_be_forged_through_globals():
    code = compile("child_process_environment(caller='core.gateway_effect_adapter.cli')",
                   str(REPO / "core" / "orchestrator.py"), "exec")
    with pytest.raises(CallerIdentityError):
        exec(code, {"child_process_environment": child_process_environment,
                    "__name__": "core.gateway_effect_adapter", "__file__": str(REPO / "core/gateway_effect_adapter.py")})


# --- static gates: every launch site, every label literal --------------------------------------------

LAUNCH = {("subprocess", f) for f in ("run", "Popen", "check_output", "check_call", "call")} | \
    {("asyncio", "create_subprocess_exec"), ("asyncio", "create_subprocess_shell"), ("os", "system"),
     ("os", "popen")}
# Reviewed sites whose env= is not a direct policy call: (file, reason)
REVIEWED_ENV = {
    "core/process_env.py": "internal Git helpers build env through _build_environment/git_environment",
    "adapters/bounded_process.py": "forwarder: env=child_process_environment(env, caller=caller)",
    "adapters/minimind/isolation.py": "child-side workload isolation: fixed minimal env, no parent copy",
    "adapters/minimind/workload_entry.py": "child-side workload entry: fixed minimal env, no parent copy",
    "core/agent_repair_worker.py": "test_env = child_process_environment(..., caller='core.agent_repair_worker.tests')",
    "scripts/check_minimind_capability.py": "env = child_process_environment(..., caller=...adapter)",
    "scripts/ci_repair_run_trusted_tests.py": "git_env = git_environment(..., caller=...git)",
    "scripts/run_workload_adapter.py": "env = child_process_environment(..., caller=...workload)",
}


def _module(rel):
    return rel[:-3].replace("/", ".")


def _prod_files():
    for top in PROD:
        root = REPO / top
        if root.is_dir():
            for path in sorted(root.rglob("*.py")):
                rel = path.relative_to(REPO).as_posix()
                if "__pycache__" not in rel:
                    yield rel, ast.parse(path.read_text(encoding="utf-8"), filename=rel)


def _launch_sites():
    for rel, tree in _prod_files():
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and (node.func.value.id, node.func.attr) in LAUNCH):
                yield rel, node


def test_inventory_of_launch_sites_is_complete_and_policy_bound():
    sites = list(_launch_sites())
    assert len(sites) >= 30, len(sites)
    problems = []
    for rel, node in sites:
        fn = f"{node.func.value.id}.{node.func.attr}"
        if fn in ("os.system", "os.popen"):
            problems.append(f"{rel}:{node.lineno} {fn} cannot take a filtered environment")
            continue
        env = next((k.value for k in node.keywords if k.arg == "env"), None)
        if env is None:
            problems.append(f"{rel}:{node.lineno} {fn} inherits os.environ")
            continue
        if isinstance(env, ast.Call) and getattr(env.func, "id", getattr(env.func, "attr", "")) in (
                "child_process_environment", "git_environment", "_build_environment"):
            continue
        if rel not in REVIEWED_ENV:
            problems.append(f"{rel}:{node.lineno} {fn} env={ast.unparse(env)} is not a policy call")
    assert not problems, problems


def test_every_label_literal_is_used_only_from_its_bound_module():
    misuse, seen = [], set()
    for rel, tree in _prod_files():
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "caller" and isinstance(node.value, ast.Constant):
                label = node.value.value
                seen.add(label)
                if label not in CALLER_MODULES or _module(rel) not in CALLER_MODULES[label]:
                    misuse.append(f"{rel}: caller={label!r}")
    assert not misuse, misuse
    unused = set(CALLERS) - seen - {"default"}
    assert not unused, f"registered labels with no launch site: {sorted(unused)}"


def test_no_fd_passing_to_children_in_production_code():
    """No provider signing key (or any secret) is delivered over an inherited FD."""
    found = [f"{rel}:{n.lineno}" for rel, tree in _prod_files() for n in ast.walk(tree)
             if isinstance(n, ast.keyword) and n.arg == "pass_fds"]
    found += [f"{rel}:{n.lineno}" for rel, tree in _prod_files() for n in ast.walk(tree)
              if isinstance(n, ast.keyword) and n.arg == "close_fds"
              and isinstance(n.value, ast.Constant) and n.value.value is False]
    assert not found, found


# --- inherited FD leakage, same-UID /proc, process lifecycle -----------------------------------------

@linux_only
def test_inherited_fd_is_not_visible_to_child(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("WS_C_CANARY")
    fd = os.open(secret, os.O_RDONLY)
    os.set_inheritable(fd, True)  # simulate a leaked inheritable descriptor
    try:
        result = run_bounded([sys.executable, "-I", "-c", "import os,json;print(json.dumps(sorted(map(int,os.listdir('/proc/self/fd')))))"],
                             timeout=30, max_stdout_bytes=4096, max_stderr_bytes=4096,
                             caller="adapters.process.provider")
    finally:
        os.close(fd)
    child_fds = set(json.loads(result.stdout))
    assert fd not in child_fds
    assert child_fds - {0, 1, 2} <= {max(child_fds)}  # only the listing descriptor itself


def _probe(mode):
    """Run the probe parent+child as one unprivileged UID. As root the boundary
    cannot hold (root/CAP_SYS_PTRACE read any /proc entry), so drop to nobody."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "WS_C_CANARY_SECRET": _canary("parent")}
    probe = str(REPO / "tests" / "helpers" / "ws_c_parent_probe.py")
    argv = [sys.executable, "-B", probe, mode]
    if os.geteuid() == 0:
        if not shutil.which("setpriv"):
            pytest.skip("running as root without setpriv: cannot run the probe as an unprivileged UID")
        argv = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", *argv]
    proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


@linux_only
def test_same_uid_child_cannot_read_hardened_parent_environ():
    control = _probe("control")
    hardened = _probe("harden")
    assert control["proc_has_canary"] is True, control  # the probe really can read an unhardened parent
    assert hardened["child_env_has_canary"] is False
    assert hardened["proc_has_canary"] is False and hardened["proc_error"] == "PermissionError", hardened


@linux_only
def test_parent_is_non_dumpable_after_building_any_child_environment():
    child_process_environment(caller="core.gateway_effect_adapter.cli")
    assert pe.PARENT_HARDENING_STATUS["last"] == "LINUX_NONDUMPABLE"
    assert pe.ensure_parent_environ_confidential() == "LINUX_NONDUMPABLE"


def test_non_linux_untrusted_spawn_requires_explicit_risk_acceptance(monkeypatch):
    monkeypatch.setattr(pe, "is_linux", lambda: False)
    import core.parent_hardening as ph
    monkeypatch.setattr(ph, "is_linux", lambda platform=None: False)
    monkeypatch.delenv(ph.RISK_ACCEPT_ENV, raising=False)
    with pytest.raises(ph.ParentEnvironExposureError):
        child_process_environment(caller="adapters.process.provider")
    assert isinstance(child_process_environment(caller="core.gateway_effect_adapter.cli"), dict)
    assert pe.PARENT_HARDENING_STATUS["last"] == "UNPROTECTED_NON_LINUX"


@linux_only
def test_timeout_kills_child_and_grandchild(tmp_path):
    marker = tmp_path / "grandchild_alive"
    grandchild = f"import time, pathlib; time.sleep(3); pathlib.Path({str(marker)!r}).write_text('x')"
    script = f"import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', {grandchild!r}])\ntime.sleep(60)\n"
    with pytest.raises(subprocess.TimeoutExpired):
        run_bounded([sys.executable, "-c", script], timeout=1, max_stdout_bytes=4096, max_stderr_bytes=4096,
                    caller="adapters.process.provider")
    import time
    time.sleep(4)
    assert not marker.exists(), "grandchild survived the timeout"


# --- documented residuals (need OS containment on a qualified runner) -------------------------------

@linux_only
@pytest.mark.xfail(strict=True, reason="WS-C residual: without OS containment (worker namespaces) a "
                                       "same-UID child can connect to a writable Unix socket of the user")
def test_untrusted_child_cannot_reach_writable_unix_socket(tmp_path):
    path = str(tmp_path / "agent.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, 0o777)
    server.listen(1)
    try:
        result = run_bounded([sys.executable, "-I", "-c",
                              f"import socket;s=socket.socket(socket.AF_UNIX);s.connect({path!r});print('CONNECTED')"],
                             timeout=10, max_stdout_bytes=4096, max_stderr_bytes=4096,
                             caller="adapters.process.provider")
        connected = "CONNECTED" in result.stdout
    finally:
        server.close()
    assert not connected


@linux_only
@pytest.mark.xfail(strict=True, reason="WS-C residual: non-dumpable protects only the AIOS parent; another "
                                       "same-UID process that holds secrets stays readable without containment")
def test_untrusted_child_cannot_read_other_same_uid_process_environ(tmp_path):
    holder = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"],
                              env={"PATH": os.environ.get("PATH", ""), "WS_C_CANARY_OTHER": "x"})
    try:
        result = run_bounded([sys.executable, "-I", "-c",
                              f"print(open('/proc/{holder.pid}/environ','rb').read().decode())"],
                             timeout=10, max_stdout_bytes=1 << 16, max_stderr_bytes=4096,
                             caller="adapters.process.provider")
        readable = "WS_C_CANARY_OTHER" in result.stdout
    finally:
        holder.kill()
        holder.wait()
    assert not readable
