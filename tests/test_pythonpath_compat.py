"""PYTHONPATH compatibility of the two callers that no longer inherit it.

* core.gateway_effect_adapter.cli runs ``python <harness-gateway>/gateway_cli.py``; the CLI imports
  its sibling ``gateway`` module through the script directory, so no PYTHONPATH is needed. The
  real CLI (pinned in ci.yml) reads AIOS_GATEWAY_RETRY_PUBLIC_KEYS, which the policy passes as
  validated public material for this caller only.
* scripts.run_pcb_eda_schematic_durable.e2e_phase runs the Audit Kit ``e2e_phase.py``; the kit
  imports its own siblings (script directory) and pip-installed packages (site-packages).

The stubs below reproduce those import structures and the exact production invocation (the real
transport / Executor class). A hostile parent PYTHONPATH must not reach the child. The real
external CLIs are exercised when HARNESS_GATEWAY_CLI / AIOS_PCB_KIT_ROOT point at them.
"""
import argparse
import json
import os
import sys
from pathlib import Path

import pytest

from core.process_env import UnapprovedEnvironmentError, child_process_environment

GOVERNANCE = {k: "sha256:" + k for k in ("policy", "evidence_criteria", "promotion_criteria",
                                         "terminal_conditions", "trust_roots")}
PUBLIC_KEYS = json.dumps({"ed25519:test-key-1": "ab" * 32})


@pytest.fixture()
def hostile_pythonpath(tmp_path, monkeypatch):
    shadow = tmp_path / "shadow"
    shadow.mkdir()
    hijack = tmp_path / "HIJACKED"
    for mod in ("gateway", "gateway_stub", "audit_lib", "altium_monkey"):
        (shadow / f"{mod}.py").write_text(f"open({str(hijack)!r}, 'w').write('{mod}')\n")
    monkeypatch.setenv("PYTHONPATH", str(shadow))
    return hijack


def _gateway_stub(root: Path) -> Path:
    root.mkdir()
    (root / "gateway.py").write_text(
        "import os, sys\n"
        "def handle(req):\n"
        "    return {'ok': True, 'echo': req['command'], 'pythonpath': os.environ.get('PYTHONPATH'),\n"
        "            'public_keys': os.environ.get('AIOS_GATEWAY_RETRY_PUBLIC_KEYS'),\n"
        "            'signing': os.environ.get('AIOS_PROVIDER_SIGNING_KEYS')}\n")
    cli = root / "gateway_cli.py"
    cli.write_text("import json, sys\nfrom gateway import handle  # sibling import, as in harness-gateway\n"
                   "print(json.dumps(handle(json.loads(sys.stdin.readline()))))\n")
    return cli


def test_gateway_cli_runs_without_pythonpath_under_production_policy(tmp_path, monkeypatch, hostile_pythonpath):
    from core.gateway_effect_adapter import GatewayCLITransport
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", PUBLIC_KEYS)
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", "synthetic-test-only-signing-keys-0123456789")
    cli = _gateway_stub(tmp_path / "harness-gateway")
    t = GatewayCLITransport(cli_path=cli, state_path=tmp_path / "state.json", human_identity="human:test",
                            governance=GOVERNANCE)
    response = t.request("PING")
    assert response["echo"] == "PING"
    assert response["pythonpath"] is None and not hostile_pythonpath.exists()
    assert response["public_keys"] == PUBLIC_KEYS
    assert response["signing"] is None


@pytest.mark.parametrize("bad", ["not-json", json.dumps({"ed25519:k": "zz" * 32}), json.dumps(["ab" * 32]),
                                 json.dumps({"rsa:k": "ab" * 32}), json.dumps({"ed25519:k": "ab" * 48})])
def test_gateway_public_key_material_is_validated_fail_closed(monkeypatch, bad):
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", bad)
    with pytest.raises(UnapprovedEnvironmentError):
        child_process_environment(caller="core.gateway_effect_adapter.cli")


def test_gateway_public_keys_are_scoped_to_the_gateway_caller(monkeypatch):
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", PUBLIC_KEYS)
    for caller in ("adapters.process.provider", "scripts.run_workload_adapter.workload", None,
                   "scripts.run_pcb_eda_schematic_durable.e2e_phase"):
        assert "AIOS_GATEWAY_RETRY_PUBLIC_KEYS" not in child_process_environment(caller=caller)
    with pytest.raises(UnapprovedEnvironmentError):  # never caller-supplied
        child_process_environment({"AIOS_GATEWAY_RETRY_PUBLIC_KEYS": PUBLIC_KEYS},
                                  caller="core.gateway_effect_adapter.cli")


def _fake_kit(kit: Path) -> None:
    tools = kit / "tools" / "altium-audit"
    tools.mkdir(parents=True)
    (tools / "audit_lib.py").write_text("GATES = {k: 'VERIFIED' for k in ['G0_INTAKE', 'G1_PARSE', 'G2_COMPILE', "
                                        "'G3_CONNECTIVITY']}\n")
    (tools / "audit_runner.py").write_text(
        "import json, os, sys\nfrom pathlib import Path\nfrom audit_lib import GATES  # sibling import\n"
        "out = Path(sys.argv[sys.argv.index('--out') + 1]); out.mkdir(parents=True, exist_ok=True)\n"
        "(out / 'summary.json').write_text(json.dumps({'gates': GATES, 'findings': [],\n"
        "    'pythonpath': os.environ.get('PYTHONPATH')}))\n")
    # Same structure as the real e2e_phase.py: HERE-relative siblings run with sys.executable.
    (tools / "e2e_phase.py").write_text(
        "import json, subprocess, sys\nfrom pathlib import Path\nHERE = Path(__file__).resolve().parent\n"
        "a = sys.argv; out = Path(a[a.index('--output') + 1]); out.mkdir(parents=True, exist_ok=True)\n"
        "rc = subprocess.run([sys.executable, str(HERE / 'audit_runner.py'), '--out', str(out / 'audit')]).returncode\n"
        "x = json.loads((out / 'audit' / 'summary.json').read_text())\n"
        "inv = {'total': 0, 'deferred_non_gating': [], 'errors': [], 'warnings': [], 'informational': [],\n"
        "       'blocking': [], 'unknown': []}\n"
        "ok = rc == 0 and all(v == 'VERIFIED' for v in x['gates'].values()) and x['pythonpath'] is None\n"
        "(out / 'phase_receipt.json').write_text(json.dumps({'schema': 'altium-audit-e2e-phase/v2',\n"
        "  'phase': 'SCHEMATIC', 'status': 'PASS' if ok else 'BLOCKED', 'evidence': {'runner_rc': rc,\n"
        "  'required_gates': x['gates'], 'finding_inventory': inv, 'required_unknown_findings': []},\n"
        "  'finding_inventory': inv}))\n"
        "sys.exit(0 if ok else 1)\n")


def _executor(kit: Path, tmp_path: Path, input_root: Path, config: Path):
    from scripts import run_pcb_eda_schematic_durable as pcb
    return pcb.Executor(argparse.Namespace(kit_root=kit, input=input_root, output=tmp_path / "out",
                                           config=config))


def test_e2e_phase_runs_without_pythonpath_under_production_policy(tmp_path, hostile_pythonpath):
    kit = tmp_path / "kit"
    _fake_kit(kit)
    (tmp_path / "input").mkdir()
    cfg = tmp_path / "cfg.json"
    cfg.write_text("{}")
    result = _executor(kit, tmp_path, tmp_path / "input", cfg).act({"logical_operation_id": "pcb.eda.schematic"},
                                                                    {"step": 0})
    assert result["returncode"] == 0, result["stderr_tail"]
    assert result["receipt"]["status"] == "PASS"
    assert not hostile_pythonpath.exists()


def test_real_audit_kit_e2e_phase_imports(tmp_path):
    """Real kit (pcb-eda-durable.yml checkout) when provided; needs its pip requirements installed."""
    root = os.environ.get("AIOS_PCB_KIT_ROOT")
    if not root:
        pytest.skip("AIOS_PCB_KIT_ROOT not set: real Audit Kit checkout not available")
    pytest.importorskip("altium_monkey", reason="Audit Kit requirement altium-monkey not installed (UNKNOWN)")
    kit = Path(root)
    result = _executor(kit, tmp_path, kit / "audit-input-2605", kit / "altium-audit-2605.config.json").act(
        {"logical_operation_id": "pcb.eda.schematic"}, {"step": 0})
    assert "ModuleNotFoundError" not in result["stderr_tail"], result["stderr_tail"]
    assert result["receipt"]["status"] in ("PASS", "BLOCKED")
