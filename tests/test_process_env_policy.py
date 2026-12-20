"""Default-deny child environment policy (core.process_env).

Threat groups are tested separately: KEY-01 (provider signing authority), DEPLOY-SECRET-01
(deployment / retry credentials), CI-CREDENTIAL-01 (CI job credentials), plus other sensitive
material. All credential values here are synthetic, test-only strings.
"""
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from core import process_env as pe
from core.process_env import (
    CALLERS, CallerPolicy, UnapprovedEnvironmentError, UnknownCallerError, UnknownProfileError,
    child_process_environment,
)

ROOT = Path(__file__).resolve().parent.parent

KEY_01 = ("AIOS_PROVIDER_SIGNING_KEYS", "AIOS_PROVIDER_KEYRING", "AIOS_PROVIDER_ED25519_KEYRING",
          "AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET",
          "AIOS_TEST_RUNNER_ED25519_KEY_PATH")
DEPLOY_SECRET_01 = ("AIOS_RETRY_ISSUER_KEYRING", "TRY_PROVIDER_TOKEN", "TRY_REPAIR_WORKER_URL",
                    "TRY_DISPATCH_TOKEN", "DEPLOY_API_TOKEN")
CI_CREDENTIAL_01 = ("GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
                    "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_URL")
OTHER = ("DEEPSEEK_API_KEY", "AIOS_LEDGER_PRIVATE_KEY", "SSH_AUTH_SOCK", "AWS_SECRET_ACCESS_KEY",
         # Not credential-shaped by name: must still be withheld by the allowlist.
         "PLUGIN_INJECTED_BLOB", "MY_DB_URL", "PYTEST_ADDOPTS", "LD_PRELOAD", "PYTHONSTARTUP")
GIT_INJECTION = {
    "GIT_CONFIG_PARAMETERS": "'core.fsmonitor'='/tmp/evil'",
    "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "/tmp/evil",
    "GIT_CONFIG_GLOBAL": "/tmp/evil.gitconfig", "GIT_CONFIG_SYSTEM": "/tmp/evil.gitconfig",
    "GIT_DIR": "/tmp/elsewhere/.git", "GIT_WORK_TREE": "/tmp/elsewhere", "GIT_EXEC_PATH": "/tmp/evil-exec",
    "GIT_EXTERNAL_DIFF": "/tmp/evil", "GIT_SSH_COMMAND": "/tmp/evil", "GIT_ASKPASS": "/tmp/evil",
    "GIT_PAGER": "/tmp/evil", "GIT_EDITOR": "/tmp/evil", "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/tmp/x",
}
ALL_SECRETS = KEY_01 + DEPLOY_SECRET_01 + CI_CREDENTIAL_01 + OTHER


def _synthetic(name):
    return f"synthetic-test-only-{name.lower()}-0123456789abcdef"


@pytest.fixture()
def hostile_parent(monkeypatch):
    for name in ALL_SECRETS:
        monkeypatch.setenv(name, _synthetic(name))
    for name, value in GIT_INJECTION.items():
        monkeypatch.setenv(name, value)
    return dict(os.environ)


def _leaks(env):
    return sorted(n for n in ALL_SECRETS if n in env)


def _git_leaks(env):
    forced = pe.git_hardening_environment()
    return sorted(k for k in env if k.startswith("GIT_") and env[k] != forced.get(k))


# --- registry / profile / caller -----------------------------------------------------------------

def test_unknown_profile_is_rejected():
    with pytest.raises(UnknownProfileError):
        CallerPolicy("root_shell", "x", "per-invocation")


def test_unknown_caller_is_rejected():
    with pytest.raises(UnknownCallerError):
        child_process_environment(caller="scripts.not_registered")
    with pytest.raises(UnknownCallerError):
        child_process_environment(caller="")


@pytest.mark.parametrize("name", ["GITHUB_TOKEN", "AIOS_PROVIDER_SIGNING_KEYS", "GIT_DIR", "SOME_API_KEY"])
def test_a_policy_cannot_approve_credentials_or_git_variables(name):
    with pytest.raises(pe.EnvironmentPolicyError):
        CallerPolicy("trusted_tool", "x", "per-invocation", inherit=frozenset({name}))
    with pytest.raises(pe.EnvironmentPolicyError):
        CallerPolicy("untrusted", "x", "per-invocation", accept=frozenset({name}))


def test_missing_caller_is_least_privilege_not_inheritance(hostile_parent):
    env = child_process_environment()
    allowed = set(pe.PROFILES["untrusted"]) | set(pe.git_hardening_environment())
    assert set(env) <= allowed, sorted(set(env) - allowed)


def test_unapproved_variable_is_rejected():
    with pytest.raises(UnapprovedEnvironmentError):
        child_process_environment({"MINIMIND_ROOT": "/x"})  # approved only for the capability probe
    with pytest.raises(UnapprovedEnvironmentError):
        child_process_environment({"HOME": "/x"}, caller="adapters.process.provider")
    assert child_process_environment({"MINIMIND_ROOT": "/x"},
                                     caller="scripts.check_minimind_capability.adapter")["MINIMIND_ROOT"] == "/x"


def test_non_string_values_are_rejected():
    with pytest.raises(TypeError):
        child_process_environment({"PATH": 1})
    with pytest.raises(TypeError):
        child_process_environment([("PATH", "/bin")])


# --- credential non-inheritance, per threat group --------------------------------------------------

@pytest.mark.parametrize("caller", sorted(CALLERS))
@pytest.mark.parametrize("group", [KEY_01, DEPLOY_SECRET_01, CI_CREDENTIAL_01, OTHER],
                         ids=["KEY-01", "DEPLOY-SECRET-01", "CI-CREDENTIAL-01", "OTHER"])
def test_no_caller_inherits_any_credential_group(hostile_parent, caller, group):
    env = child_process_environment(caller=caller)
    assert not [n for n in group if n in env]
    assert not _git_leaks(env), _git_leaks(env)


@pytest.mark.parametrize("name", KEY_01 + DEPLOY_SECRET_01 + CI_CREDENTIAL_01 + ("DEEPSEEK_API_KEY",))
def test_explicit_environment_cannot_smuggle_a_credential(name):
    for caller in ("core.trusted_test_evidence.candidate_pytest", "scripts.run_workload_adapter.workload",
                   "core.agent_repair_worker.tests", None):
        with pytest.raises(UnapprovedEnvironmentError):
            child_process_environment({name: _synthetic(name)}, caller=caller)


@pytest.mark.parametrize("name,value", [("GIT_CONFIG_GLOBAL", "/tmp/evil"), ("GIT_CONFIG_COUNT", "0"),
                                        ("GIT_CONFIG_KEY_0", "core.pager"), ("GIT_DIR", "/tmp/x"),
                                        ("GIT_CONFIG_NOSYSTEM", "0")])
def test_explicit_environment_cannot_override_git_policy(name, value):
    with pytest.raises(UnapprovedEnvironmentError):
        child_process_environment({name: value}, caller="core.agent_repair_worker.tests")


def test_supplying_the_policy_value_for_a_git_key_is_tolerated():
    env = child_process_environment({"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"},
                                    caller="core.agent_repair_worker.tests")
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"


def test_parent_and_supplied_mappings_are_not_mutated(hostile_parent):
    supplied = {"HOME": "/sandbox/home", "TMPDIR": "/sandbox/tmp"}
    before_supplied = dict(supplied)
    env = child_process_environment(supplied, caller="core.agent_repair_worker.tests")
    env["INJECTED_AFTER"] = "x"
    strip = lambda m: {k: v for k, v in m.items() if k != "PYTEST_CURRENT_TEST"}  # noqa: E731
    assert strip(os.environ) == strip(hostile_parent)
    assert supplied == before_supplied
    assert child_process_environment(supplied, caller="core.agent_repair_worker.tests") is not env


def test_inherit_versus_accept_semantics(monkeypatch):
    monkeypatch.setenv("HOME", "/parent/home")
    monkeypatch.setenv("JAVA_HOME", "/opt/jdk")
    env = child_process_environment(caller="core.agent_repair_worker.tests")
    assert "HOME" not in env, "accept-only keys are supplied by the caller, never inherited"
    assert env["JAVA_HOME"] == "/opt/jdk"
    assert child_process_environment(caller="adapters.kicad.cli")["HOME"] == "/parent/home"


# --- real child / grandchild ---------------------------------------------------------------------

GRANDPARENT = r"""
import json, os, subprocess, sys
child = subprocess.run([sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
                       capture_output=True, text=True, check=True)  # inherits the child's environment
print(json.dumps({"child": dict(os.environ), "grandchild": json.loads(child.stdout)}))
"""


@pytest.mark.parametrize("caller", [None, "adapters.process.provider", "core.trusted_test_evidence.launcher",
                                    "scripts.run_workload_adapter.workload", "research.absorption.pytest"])
def test_child_and_grandchild_receive_no_credentials(hostile_parent, caller):
    proc = subprocess.run([sys.executable, "-c", GRANDPARENT], capture_output=True, text=True, timeout=60,
                          env=child_process_environment(caller=caller))
    assert proc.returncode == 0, proc.stderr
    seen = json.loads(proc.stdout)
    for level in ("child", "grandchild"):
        assert not _leaks(seen[level]), (level, _leaks(seen[level]))
        assert not _git_leaks(seen[level]), (level, _git_leaks(seen[level]))


def test_run_bounded_child_receives_no_credentials(hostile_parent):
    from adapters.bounded_process import run_bounded
    done = run_bounded([sys.executable, "-c", GRANDPARENT], timeout=60, max_stdout_bytes=1 << 20,
                       max_stderr_bytes=1 << 16)
    seen = json.loads(done.stdout)
    assert not _leaks(seen["child"]) and not _leaks(seen["grandchild"])


def test_run_bounded_rejects_unknown_caller_before_spawning(tmp_path):
    from adapters.bounded_process import run_bounded
    marker = tmp_path / "ran"
    with pytest.raises(UnknownCallerError):
        run_bounded([sys.executable, "-c", f"open({str(marker)!r}, 'w')"], timeout=10,
                    max_stdout_bytes=10, max_stderr_bytes=10, caller="nope")
    assert not marker.exists()


# --- adapters keep working ----------------------------------------------------------------------

def test_minimind_runner_child_environment_is_untrusted_profile(hostile_parent, monkeypatch):
    from adapters.minimind.runner import UNISOLATED_FOR_TESTS, MiniMindAdapter
    monkeypatch.delenv("AIOS_PROVIDER_SIGNING_KEYS")  # the runner refuses a parent holding its key
    env = MiniMindAdapter(command=["x"], isolation=UNISOLATED_FOR_TESTS).child_environment()
    assert not _leaks(env) and not _git_leaks(env)
    assert set(env) <= set(pe.PROFILES["untrusted"]) | set(pe.git_hardening_environment())


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable fixture")
def test_kicad_cli_runs_with_trusted_tool_profile(hostile_parent, tmp_path):
    from adapters.kicad.adapter import KicadAdapter
    dump = tmp_path / "env.json"
    cli = tmp_path / "fake-kicad-cli"
    cli.write_text("#!" + sys.executable + "\nimport json, os, pathlib, sys\nargs = sys.argv[1:]\n"
                   f"pathlib.Path({str(dump)!r}).write_text(json.dumps(dict(os.environ)))\n"
                   "pathlib.Path(args[args.index('--output') + 1]).write_text('No violations\\n')\n")
    cli.chmod(0o755)
    (tmp_path / "d.kicad_sch").write_text("(kicad_sch (version 20250114))")
    adapter = KicadAdapter(executable=str(cli), workspace_root=str(tmp_path), project_path="d.kicad_sch",
                           timeout_seconds=10)
    effect = {"effect_id": "k", "attempt_id": "k:attempt:1", "operation": "erc_check"}
    receipt = adapter.execute(contract={}, effect=effect, attempt_id=effect["attempt_id"])
    assert receipt.outcome == "OBSERVED_SUCCESS"
    seen = json.loads(dump.read_text())
    assert not _leaks(seen) and not _git_leaks(seen)
    assert "PATH" in seen


# --- every production call site goes through a registered policy --------------------------------

SCANNED = ("adapters", "core", "scripts", "research", "cli")
SPAWN = {"run", "Popen", "check_output", "check_call", "call"}
# Literal, non-inheriting minimal environments inside the MiniMind signer boundary (PATH/LANG only,
# asserted below). They do not read os.environ, so there is nothing to inherit.
LITERAL_ENV_SITES = {("adapters/minimind/isolation.py", "dict(_MINIMAL_ENV)"),
                     ("adapters/minimind/workload_entry.py", "dict(_ENV)")}
# The policy module itself (preflight git config read / run_git).
POLICY_MODULE = "core/process_env.py"
# The Git boundary implementation (v4) builds its environments from the policy internally.
BOUNDARY_MODULES = {POLICY_MODULE, "core/git_boundary.py"}


def _caller_literal(call):
    for kw in call.keywords:
        if kw.arg == "caller" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _policy_calls(node):
    return [n for n in ast.walk(node) if isinstance(n, ast.Call)
            and ast.unparse(n.func).split(".")[-1] in ("child_process_environment", "git_environment",
                                                          "git_invocation", "run_git", "dirty_paths",
                                                          "export_tree")]


def _with_bound_calls(owner, name):
    """Policy calls bound by ``with git_invocation(...) as <name>`` in the same function."""
    return [item.context_expr for w in ast.walk(owner) if isinstance(w, (ast.With, ast.AsyncWith))
            for item in w.items if isinstance(item.optional_vars, ast.Name) and item.optional_vars.id == name
            and isinstance(item.context_expr, ast.Call)
            and ast.unparse(item.context_expr.func).split(".")[-1] == "git_invocation"]


def _sites():
    out = []
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if "__pycache__" in rel:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = ast.unparse(node.func)
                last = fn.split(".")[-1]
                spawn = (fn.startswith("subprocess.") and last in SPAWN) or last in (
                    "create_subprocess_exec", "create_subprocess_shell") or fn in ("os.system", "os.popen")
                if spawn or last == "run_bounded":
                    owner = next((f for f in funcs if f.lineno <= node.lineno <= (f.end_lineno or f.lineno)
                                  and any(c is node for c in ast.walk(f))), tree)
                    out.append((rel, node, owner, last))
    return out


def test_every_production_spawn_uses_a_registered_caller():
    problems, used = [], set()
    for rel, node, owner, kind in _sites():
        if rel in BOUNDARY_MODULES or rel == "adapters/bounded_process.py" and kind == "Popen":
            continue  # policy module; run_bounded's own Popen (caller threaded through, checked below)
        if kind == "run_bounded":
            caller = _caller_literal(node)
            if caller not in CALLERS or caller == "default":
                problems.append(f"{rel}:{node.lineno} run_bounded without a registered caller")
            used.add(caller)
            continue
        env = next((kw.value for kw in node.keywords if kw.arg == "env"), None)
        if env is None:
            problems.append(f"{rel}:{node.lineno} no env=")
            continue
        text = ast.unparse(env)
        if (rel, text) in LITERAL_ENV_SITES:
            continue
        candidates = _policy_calls(env)
        if not candidates and isinstance(env, ast.Attribute) and isinstance(env.value, ast.Name) \
                and env.attr == "env":
            candidates = _with_bound_calls(owner, env.value.id)
        if not candidates and isinstance(env, ast.Name):
            # env built earlier in the same function: env = child_process_environment(..., caller=...)
            candidates = [c for a in ast.walk(owner) if isinstance(a, ast.Assign)
                          and any(isinstance(t, ast.Name) and t.id == env.id for t in a.targets)
                          for c in _policy_calls(a.value)]
        callers = {_caller_literal(c) for c in candidates}
        if not callers or not callers <= set(CALLERS) or "default" in callers:
            problems.append(f"{rel}:{node.lineno} env={text} is not built for a registered caller")
        used |= callers
    assert not problems, problems
    # Policies used to build an environment that is then handed on (e.g. the env -i payload).
    for top in SCANNED:
        for path in (ROOT / top).rglob("*.py"):
            if path.relative_to(ROOT).as_posix() not in BOUNDARY_MODULES:
                used |= {_caller_literal(c) for c in _policy_calls(ast.parse(path.read_text(encoding="utf-8")))}
    unused = set(CALLERS) - used - {"default"}
    assert not unused, f"registered callers no production site uses: {sorted(unused)}"


def test_literal_minimal_environments_hold_no_more_than_path_and_lang():
    from adapters.minimind import isolation
    assert set(isolation._MINIMAL_ENV) <= {"PATH", "LANG"}
    source = (ROOT / "adapters/minimind/workload_entry.py").read_text(encoding="utf-8")
    assert re.search(r'^_ENV = \{"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"\}$', source, re.M)


def test_no_production_code_still_uses_the_old_name_denylist():
    for top in SCANNED:
        for path in (ROOT / top).rglob("*.py"):
            assert "_CHILD_SECRET_ENV" not in path.read_text(encoding="utf-8"), path
