"""P0 verification: authority/evidence secrets must not cross child-process boundaries.

This test module injects only FAKE secrets. It never reads or sets real secrets.

Coverage:
  - shared run_bounded boundary: inherited and explicit environments;
  - site 1 SubprocessAdapter, site 4 gateway adapter, site 7 MiniMind;
  - site 8 repair worker's explicit test-command allowlist;
  - workload/conformance/capability scripts and selected internal utility spawns;
  - live KiCad CLI and PCB-EDA kit child-process probes using fake executables/fixtures.

These tests verify the adapter-to-child runtime boundary without requiring KiCad or
an external EDA-kit checkout. They do not certify the external tools themselves.

Run: python -m pytest tests/wip/test_audit_p0_secret_leakage.py -v
"""

from __future__ import annotations

import importlib
import inspect
import json
import re
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SECRET_ENVS = (
    "AIOS_AUTHORITY_ATTESTATION_SECRET",
    "AIOS_EVIDENCE_SIGNING_SECRET",
)
FAKE = {name: "wip-audit-fake-" + name.lower() + "-0123456789abcdef" for name in SECRET_ENVS}

# Child probe: dump the environment it actually received, then behave well.
PROBE_SRC = """
import json, os, sys
# The dump path must not depend on inheriting a parent variable (children get a default-deny
# environment), so fall back to the file next to this probe.
dump = next((arg for arg in sys.argv[1:] if arg.endswith("env_dump.json")), os.environ.get("AIOS_TEST_ENV_DUMP")) \
    or os.path.join(os.path.dirname(os.path.abspath(__file__)), "env_dump.json")
if dump:
    with open(dump, "w", encoding="utf-8") as fh:
        json.dump(dict(os.environ), fh)
print(json.dumps({"provider": "probe", "outcome": "OBSERVED_SUCCESS"}))
"""


@pytest.fixture()
def sandbox(tmp_path, monkeypatch):
    for name, value in FAKE.items():
        monkeypatch.setenv(name, value)
    probe = tmp_path / "env_probe.py"
    probe.write_text(PROBE_SRC, encoding="utf-8")
    dump = tmp_path / "env_dump.json"
    # The child probe writes its environment only when this path is provided.
    # Set it in the parent fixture so every instrumented spawn site can be observed.
    monkeypatch.setenv("AIOS_TEST_ENV_DUMP", str(dump))
    return {"tmp": tmp_path, "probe": str(probe), "dump": str(dump)}



def test_process_table_probe_scrubs_child_environment(sandbox, monkeypatch):
    """The internal ps probe must not inherit deployment-held authority secrets."""
    import adapters.bounded_process as bounded_process

    captured = {}

    class Result:
        stdout = b"1 0 1 S\\n"

    def fake_run(*args, **kwargs):
        captured["env"] = kwargs.get("env")
        return Result()

    monkeypatch.setattr(subprocess, "run", fake_run)
    table = bounded_process._ps_table()

    assert table == {1: ("S", 0, 1)}
    child_env = captured["env"]
    assert isinstance(child_env, dict)
    _assert_no_secrets(child_env, "bounded_process._ps_table")
    assert all(name in os.environ for name in SECRET_ENVS), "parent environment was mutated"



def _read_dump(sandbox) -> dict:
    with open(sandbox["dump"], "r", encoding="utf-8") as fh:
        return json.load(fh)


def _assert_no_secrets(env: dict, site: str):
    leaked = [name for name in SECRET_ENVS if name in env]
    assert not leaked, f"[{site}] leaked secret env vars to child: {leaked}"


# ---------------------------------------------------------------------------
# Root cause: run_bounded default env
# ---------------------------------------------------------------------------

def test_run_bounded_inherits_secrets(sandbox):
    from adapters.bounded_process import run_bounded

    run_bounded(
        [sys.executable, sandbox["probe"]],
        input=b"{}",
        timeout=30,
        max_stdout_bytes=65536,
        max_stderr_bytes=65536,
        env=None,  # <-- current default path under audit
    )
    _assert_no_secrets(_read_dump(sandbox), "root-cause run_bounded(env=None)")


# ---------------------------------------------------------------------------
# Site 1: adapters/process.py SubprocessAdapter (untrusted provider)
# ---------------------------------------------------------------------------

def test_run_bounded_scrubs_explicit_environment(sandbox):
    from adapters.bounded_process import run_bounded

    from core.process_env import UnapprovedEnvironmentError

    explicit = dict(os.environ)
    explicit.update(FAKE)
    # Default-deny: an explicit environment carrying unapproved/credential keys is refused before
    # any child starts (it is no longer silently filtered).
    with pytest.raises(UnapprovedEnvironmentError):
        run_bounded(
            [sys.executable, sandbox["probe"]],
            input=b"{}",
            timeout=30,
            max_stdout_bytes=65536,
            max_stderr_bytes=65536,
            env=explicit,
        )
    assert not Path(sandbox["dump"]).exists(), "child started despite the rejected environment"


def test_site1_subprocess_adapter(sandbox):
    from adapters.process import SubprocessAdapter

    adapter = SubprocessAdapter(
        name="probe",
        command=[sys.executable, sandbox["probe"]],
        timeout_seconds=30,
    )
    contract = {"task_id": "T-audit", "actor": "audit"}
    adapter.execute(contract=contract, effect={"effect_id": "EF-audit"}, attempt_id="a1")
    _assert_no_secrets(_read_dump(sandbox), "site1 SubprocessAdapter")


# ---------------------------------------------------------------------------
# Site 4: core/gateway_effect_adapter.py (external harness CLI)
# ---------------------------------------------------------------------------

def test_site4_gateway_effect_adapter(sandbox):
    mod = importlib.import_module("core.gateway_effect_adapter")
    # Locate the adapter class by shape (cli_path/state_path/governance + request()).
    candidates = [
        obj for _, obj in inspect.getmembers(mod, inspect.isclass)
        if "request" in vars(obj) or any("request" in vars(base) for base in obj.__mro__[1:])
    ]
    assert candidates, "gateway effect adapter class not found; re-check inventory"
    cls = candidates[0]

    adapter = cls(
        cli_path=sandbox["probe"],
        state_path=str(sandbox["tmp"] / "state.json"),
        human_identity="audit",
        governance={
            "policy": "p", "evidence_criteria": "e", "promotion_criteria": "pc",
            "terminal_conditions": "t", "trust_roots": "r",
        },
    )
    try:
        adapter.request("ping")
    except Exception:
        pass  # probe output may not satisfy the adapter's protocol; dump is what matters
    _assert_no_secrets(_read_dump(sandbox), "site4 gateway_effect_adapter")


# ---------------------------------------------------------------------------
# Site 7: adapters/minimind/runner.py WITHHELD_ENV gap
# ---------------------------------------------------------------------------

def test_site7_minimind_child_environment(sandbox, monkeypatch):
    from adapters.minimind.runner import MiniMindAdapter, UNISOLATED_FOR_TESTS

    # Parent env must not hold a provider signing key, else child_environment
    # fails closed for the wrong reason.
    monkeypatch.delenv("AIOS_PROVIDER_SIGNING_KEYS", raising=False)
    parent = dict(os.environ)

    child = MiniMindAdapter(
        name="minimind",
        isolation=UNISOLATED_FOR_TESTS,
    ).child_environment(parent)

    # Documented scrub set for reference (should grow to cover the 2 secrets):
    from adapters.minimind.runner import WITHHELD_ENV
    withheld_missing = {
        name for name in SECRET_ENVS
        if name in parent and name not in WITHHELD_ENV and name in child
    }
    assert not withheld_missing, (
        f"[site7 minimind] WITHHELD_ENV ({sorted(WITHHELD_ENV)}) does not cover "
        f"authority/evidence secrets reaching the workload child: {sorted(withheld_missing)}"
    )


# ---------------------------------------------------------------------------
# Site 8: core/agent_repair_worker.py run_trusted_tests (whitelist, must PASS)
# ---------------------------------------------------------------------------

def test_site8_repair_worker_whitelist(sandbox):
    from core.agent_repair_worker import AgentRepairWorker

    # A real worker instance executes only the explicitly allowlisted probe.
    # Its PatchAuthority is not consulted by the test() path.
    # PROC-TREE-01: the worker sandbox discards worktree writes and hides every other host path,
    # so the child reports the environment it received on stdout instead of a dump file.
    worker = AgentRepairWorker(
        sandbox["tmp"],
        authority=object(),
        allowed_test_commands=((sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"),),
        timeout_seconds=30,
    )
    evidence = worker.test()
    assert evidence.status == "PASS", evidence
    child_env = json.loads(evidence.details["results"][0]["stdout_tail"])
    assert child_env.get("PATH"), "child environment was not observed"
    _assert_no_secrets(child_env, "site8 AgentRepairWorker.test allowlist")


# ---------------------------------------------------------------------------
# Remaining spawn inventory: shared-boundary guards
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("relative,marker", [
    # Default-deny policy: each site names its registered caller (core.process_env.CALLERS).
    ("scripts/run_workload_adapter.py", 'caller="scripts.run_workload_adapter.workload"'),
    ("scripts/run_3_workload_conformance.py", 'caller="scripts.run_3_workload_conformance.runner"'),
    ("scripts/check_minimind_capability.py", 'caller="scripts.check_minimind_capability.adapter"'),
    ("core/agent_repair_worker.py", 'caller="core.agent_repair_worker.tests"'),
    ("adapters/pcb_eda/adapter.py", "run_bounded("),
])
def test_remaining_spawn_sites_use_scrubbed_boundary(relative, marker):
    source = (REPO_ROOT / relative).read_text(encoding="utf-8")
    if relative in {"adapters/kicad/adapter.py", "adapters/pcb_eda/adapter.py"}:
        assert "adapters.bounded_process" in source
    else:
        assert "core.process_env" in source, (
            f"{relative} no longer imports the shared core process environment policy"
        )
    assert marker in source, f"{relative} no longer routes spawn through the scrubbed boundary"


# ---------------------------------------------------------------------------
# Internal Git / runner subprocesses: scrub deployment-held secrets too
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(("relative", "spawn_count"), [
    ("scripts/ci_repair_apply.py", 1),
    ("scripts/ci_repair_apply_attempt.py", 1),
    ("scripts/ci_repair_propose.py", 3),
    ("scripts/ci_repair_publish.py", 1),
    ("scripts/test_audit_gate.py", 1),
    ("scripts/run_pcb_eda_schematic_durable.py", 2),
    ("scripts/product_e2e_durable_crash_recovery.py", 1),
])
def test_internal_subprocesses_use_scrubbed_environment(relative, spawn_count):
    source = (REPO_ROOT / relative).read_text(encoding="utf-8")
    calls = source.count("subprocess.run(") + source.count("subprocess.check_output(")
    assert calls == spawn_count, f"{relative} spawn inventory changed: expected {spawn_count}, found {calls}"
    assert "from core.process_env import" in source or "from core.git_boundary import git_invocation" in source
    # v4: Git launches take argv+env from core.git_boundary.git_invocation (inv.env).
    policed = len(re.findall(r"env=(?:child_process_environment\([^)]*caller=|git_environment\(|inv\.env\b)", source))
    if "env=inv.env" in source:
        assert "with git_invocation(" in source
    assert policed == spawn_count, (
        f"{relative} has a subprocess that does not scrub authority/evidence secrets"
    )



# ---------------------------------------------------------------------------
# Live adapter child-process probes: KiCad and PCB-EDA
# ---------------------------------------------------------------------------

def _write_executable(path: Path, source: str) -> Path:
    path.write_text("#!" + sys.executable + "\n" + source, encoding="utf-8")
    path.chmod(0o755)
    return path


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable fixture; Windows adapter process boundary is covered separately")
def test_kicad_cli_child_environment_is_scrubbed(sandbox):
    from adapters.kicad.adapter import KicadAdapter

    project = Path(sandbox["tmp"]) / "design.kicad_sch"
    project.write_text("(kicad_sch (version 20250114))", encoding="utf-8")
    cli = _write_executable(
        Path(sandbox["tmp"]) / "fake-kicad-cli",
        """import json, os, pathlib, sys
args = sys.argv[1:]
dump = __DUMP__
pathlib.Path(dump).write_text(json.dumps(dict(os.environ)), encoding="utf-8")
report = pathlib.Path(args[args.index("--output") + 1])
report.write_text("No violations\\n", encoding="utf-8")
print("fake kicad cli completed")
""".replace("__DUMP__", repr(sandbox["dump"])),
    )
    adapter = KicadAdapter(
        executable=str(cli), workspace_root=str(sandbox["tmp"]),
        project_path=project.name, timeout_seconds=10,
    )
    effect = {"effect_id": "kicad-p0", "attempt_id": "kicad-p0:attempt:1", "operation": "erc_check"}
    receipt = adapter.execute(contract={}, effect=effect, attempt_id=effect["attempt_id"])

    assert receipt.outcome == "OBSERVED_SUCCESS"
    _assert_no_secrets(_read_dump(sandbox), "KiCad CLI runtime")


@pytest.mark.skipif(not getattr(os, "O_DIRECTORY", None) or not getattr(os, "O_NOFOLLOW", None),
                    reason="PCB-EDA receipt boundary requires dir_fd/O_NOFOLLOW support")
def test_pcb_eda_kit_child_environment_is_scrubbed(sandbox):
    from adapters.pcb_eda.adapter import run_kit
    from core.pcb_eda import PcbEdaRequest

    kit = Path(sandbox["tmp"]) / "kit"
    entrypoint = kit / "tools/altium-audit/e2e_phase.py"
    entrypoint.parent.mkdir(parents=True)
    _write_executable(
        entrypoint,
        """import json, os, pathlib, sys
args = sys.argv[1:]
dump = __DUMP__
pathlib.Path(dump).write_text(json.dumps(dict(os.environ)), encoding="utf-8")
output = pathlib.Path(args[args.index("--output") + 1])
(output / "phase_receipt.json").write_text(json.dumps({
  "schema": "altium-audit-e2e-phase/v2",
  "phase": "SCHEMATIC",
  "status": "PASS",
  "evidence": {
    "required_gates": {"G0_INTAKE": "VERIFIED", "G1_PARSE": "VERIFIED",
                       "G2_COMPILE": "VERIFIED", "G3_CONNECTIVITY": "VERIFIED"},
    "finding_inventory": {"errors": [], "blocking": [],
                          "deferred_non_gating": [], "unknown": []},
    "required_unknown_findings": []
  }
}), encoding="utf-8")
""".replace("__DUMP__", repr(sandbox["dump"])),
    )
    input_dir = Path(sandbox["tmp"]) / "pcb-input"
    output_dir = Path(sandbox["tmp"]) / "pcb-output"
    input_dir.mkdir()
    output_dir.mkdir()
    request = PcbEdaRequest(
        task_id="pcb-p0-runtime", input_dir=str(input_dir),
        output_dir=str(output_dir), kit_root=str(kit), phase="SCHEMATIC",
    )
    code, receipt = run_kit(request, timeout_seconds=10)
    assert code == 0
    assert receipt["status"] == "PASS"
    _assert_no_secrets(_read_dump(sandbox), "PCB-EDA kit runtime")


# ---------------------------------------------------------------------------
# UNKNOWN sites: reported, never PASS
# ---------------------------------------------------------------------------

