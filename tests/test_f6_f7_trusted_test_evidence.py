# AIOS-CONTRACT: PASS requires an Ed25519 attestation by the trusted runner (key unreadable by the
#                candidate UID) of an out-of-process-oracle-verified complete run of the trusted
#                base inventory, bound to repository/run/base/patch/command/config. Everything
#                else is UNKNOWN; exit code zero alone is never PASS.
# AIOS-REGRESSION: F6 (forgeable unkeyed result JSON) and F7 (os._exit(0) false success).
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core import trusted_test_evidence as tte
from core.mutation import TransitionError
from core.repair_reconcile import compute_test_evidence_digest, reconcile_repair
from tests.test_repair_reconcile import _attested_test, _call, _case

pytest.importorskip("cryptography")


# ----------------------------------------------------------------------------- F6

def test_forged_pass_json_with_recomputed_sha256_is_unknown(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    forged = {k: v for k, v in kwargs["test"].items() if k != "attestation"}
    forged.update(status="PASS", results=[{"command": ["python", "-m", "pytest", "-q"], "returncode": 0}],
                  evidence_refs=["test:0:0"])
    forged["digest"] = compute_test_evidence_digest(forged)
    kwargs["test"] = forged
    with pytest.raises(tte.TestEvidenceUnknown, match="no runner attestation"):
        _call(aios, kwargs)


@pytest.mark.parametrize("field,value", [
    ("repository", "attacker/repo"), ("base_sha", "2" * 40), ("run_id", 1),
    ("command", ["python", "-m", "pytest", "-q", "-k", "nothing"]),
    ("test_config_digest", "d" * 64), ("patch_digest", "e" * 64), ("status", "PASS"),
    ("inventory_count", 99),
])
def test_altered_attested_fields_break_signature(tmp_path, monkeypatch, field, value):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["attestation"]["statement"][field] = value
    if field == "status":
        kwargs["test"]["attestation"]["statement"]["completion"]["verdict"] = "FAIL"
    with pytest.raises(tte.TestEvidenceUnknown, match="signature is invalid"):
        _call(aios, kwargs)


@pytest.mark.parametrize("override,match", [
    ({"repository": "other/repo"}, "repository"),
    ({"run_id": 9}, "run_id"),
    ({"base_sha": "3" * 40}, "base_sha"),
    ({"patch": "f" * 64}, "patch_digest"),
])
def test_genuinely_signed_but_mismatched_evidence_rejected(tmp_path, monkeypatch, override, match):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    args = dict(repository=kwargs["repository"], run_id=kwargs["run_id"], base=kwargs["base_sha"],
                patch=kwargs["test"]["patch_digest"])
    args.update({("base" if k == "base_sha" else k): v for k, v in override.items()})
    kwargs["test"] = _attested_test(kwargs["_runner"], **args)
    with pytest.raises(tte.TestEvidenceUnknown, match=match):
        _call(aios, kwargs)


def test_attestation_from_unregistered_runner_key_rejected(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    attacker = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kwargs["test"] = _attested_test(attacker, repository=kwargs["repository"], run_id=kwargs["run_id"],
                                    base=kwargs["base_sha"], patch=kwargs["test"]["patch_digest"])
    with pytest.raises(tte.TestEvidenceUnknown, match="not registered"):
        _call(aios, kwargs)


@pytest.mark.parametrize("completion,match", [
    ({"status": "INCOMPLETE", "verdict": "UNKNOWN"}, "completion oracle"),
    ({"reasons": ["missing finalization marker"]}, "completion oracle"),
    ({"verdict": "FAIL", "failed": 1}, "completion oracle"),
])
def test_attested_incomplete_or_failed_run_is_not_pass(tmp_path, monkeypatch, completion, match):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"] = _attested_test(kwargs["_runner"], repository=kwargs["repository"], run_id=kwargs["run_id"],
                                    base=kwargs["base_sha"], patch=kwargs["test"]["patch_digest"],
                                    completion=completion)
    with pytest.raises(tte.TestEvidenceUnknown, match=match):
        _call(aios, kwargs)


def test_replayed_attestation_is_rejected(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    assert _call(aios, kwargs)["status"] == "RECONCILED"
    with pytest.raises(tte.TestEvidenceUnknown, match="already been consumed"):
        _call(aios, kwargs)


def test_publish_recheck_requires_the_exact_consumed_attestation(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kw = {k: v for k, v in kwargs.items() if not k.startswith("_")}
    with pytest.raises(tte.TestEvidenceUnknown, match="consumption record missing"):
        reconcile_repair(aios, **kw, attestation_mode="verify_consumed")
    first = reconcile_repair(aios, **kw)
    assert reconcile_repair(aios, **kw, attestation_mode="verify_consumed") == first


def test_stale_attestation_is_rejected(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    expires = kwargs["test"]["attestation"]["statement"]["expires_at"]
    with pytest.raises(tte.TestEvidenceUnknown, match="expired"):
        tte.verify_test_attestation(kwargs["test"], repository=kwargs["repository"], run_id=kwargs["run_id"],
                                    base_sha=kwargs["base_sha"], patch_digest=kwargs["test"]["patch_digest"],
                                    now=expires + 1)


def test_artifact_fields_replaced_after_execution_are_ignored_or_rejected(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["status"] = "FAIL"  # unsigned outer fields carry no authority either way
    kwargs["test"]["results"] = "anything"
    kwargs["test"]["attestation"]["statement"]["stdout_sha256"] = "0" * 64
    with pytest.raises(tte.TestEvidenceUnknown, match="signature is invalid"):
        _call(aios, kwargs)


def test_missing_trust_anchor_keeps_unknown(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    monkeypatch.delenv(tte.TEST_RUNNER_KEYRING_ENV)
    with pytest.raises(tte.TestEvidenceUnknown, match="no independent test-runner trust anchor"):
        _call(aios, kwargs)


@pytest.mark.parametrize("evidence", [
    None, {}, {"status": "PASS"}, {"attestation": None}, {"attestation": {"type": tte.ATTESTATION_TYPE}},
    {"attestation": {"type": tte.ATTESTATION_TYPE, "statement": {"schema": "x"}, "signature": "00"}},
    {"attestation": {"type": tte.ATTESTATION_TYPE, "statement": [], "signature": None}},
])
def test_missing_partial_or_malformed_evidence_is_unknown(tmp_path, monkeypatch, evidence):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"] = evidence
    with pytest.raises(tte.TestEvidenceUnknown):
        _call(aios, kwargs)


def test_proposal_touching_tests_cannot_be_promoted(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["proposals"][0]["files"].append({"path": "tests/conftest.py", "content": "import os\n"})
    with pytest.raises(TransitionError):
        _call(aios, kwargs)


@pytest.mark.parametrize("path", ["tests/test_x.py", "conftest.py", "pkg/conftest.py", "pytest.ini",
                                  "pyproject.toml", "setup.cfg", "tox.ini", ".github/workflows/ci.yml",
                                  "src/test_helpers.py", "aios_trusted_completion_oracle.py"])
def test_protected_test_paths(path):
    assert tte.is_protected_test_path(path)
    assert not tte.is_protected_test_path("core/module.py")


# ----------------------------------------------------------------------------- F7

def _project(tmp_path, body, conftest=None):
    proj = tmp_path / "proj"
    (proj / "tests").mkdir(parents=True)
    (proj / "tests" / "test_suite.py").write_text(body, encoding="utf-8")
    if conftest:
        (proj / "conftest.py").write_text(conftest, encoding="utf-8")
    oracle = tmp_path / "oracle"
    tte.install_oracle_plugin(oracle)
    return proj, oracle


GOOD = "def test_a():\n    assert True\n\ndef test_b():\n    assert True\n"


def _run(proj, oracle, tmp_path, timeout=60, extra_env=None, external=False):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PYTHONPATH": str(proj),
           "PYTHONDONTWRITEBYTECODE": "1", **(extra_env or {})}
    base_env = {k: v for k, v in env.items() if k not in (extra_env or {})}
    inv = tte.collect_inventory(tte.run_pytest_with_oracle(
        [], python=sys.executable, cwd=proj, env=base_env, oracle_dir=oracle, extra_args=["--collect-only"]))
    junit = tmp_path / "junit.xml"
    if junit.exists():
        junit.unlink()
    run = tte.run_pytest_with_oracle([], python=sys.executable, cwd=proj, env=env, oracle_dir=oracle,
                                     junit_path=junit, timeout=timeout)
    # external=True is an explicit opt-in that exercises record parsing only.
    # The production runner never sets oracle_is_external: its plugin shares candidate memory.
    return inv, run, tte.evaluate_completion(records=run["records"], base_inventory=inv,
                                             returncode=run["returncode"], timed_out=run["timed_out"],
                                             junit_xml=run["junit_xml"], oracle_is_external=external)


def test_genuine_success_remains_unknown_without_process_isolated_oracle(tmp_path):
    _, run, verdict = _run(*_project(tmp_path, GOOD), tmp_path)
    assert run["returncode"] == 0
    assert verdict["status"] == "INCOMPLETE" and verdict["verdict"] == "UNKNOWN"
    assert any("share a process" in r for r in verdict["reasons"])
    assert verdict["passed"] == 2


def test_candidate_can_forge_oracle_lifecycle_from_sys_modules(tmp_path):
    """Regression reproducer: candidate reads the nonce and forges a complete PASS transcript."""
    junit = tmp_path / "junit.xml"
    body = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "def test_a():\n"
        "    plugin = sys.modules['aios_trusted_completion_oracle']\n"
        "    plugin._emit({'event': 'report', 'nodeid': 'tests/test_suite.py::test_a', "
        "'when': 'call', 'outcome': 'passed'})\n"
        "    plugin._emit({'event': 'finish', 'exitstatus': 0, 'testsfailed': 0, 'testscollected': 1})\n"
        f"    Path({str(junit)!r}).write_text(\"<testsuite tests='1' failures='0' errors='0' skipped='0'><testcase name='test_a'/></testsuite>\")\n"
        "    os._exit(0)\n"
    )
    _, run, verdict = _run(*_project(tmp_path, body), tmp_path)
    assert run["returncode"] == 0
    assert [r.get("event") for r in run["records"]] == ["start", "collected", "report", "finish"]
    assert verdict["verdict"] == "UNKNOWN"
    assert any("share a process" in r for r in verdict["reasons"])


def test_genuine_failure_remains_unknown_without_process_isolated_oracle(tmp_path):
    _, _, verdict = _run(*_project(tmp_path, GOOD + "\ndef test_c():\n    assert False\n"), tmp_path)
    assert verdict["status"] == "INCOMPLETE" and verdict["verdict"] == "UNKNOWN"
    assert verdict["failed"] == 1
    assert any("share a process" in r for r in verdict["reasons"])


def test_os_exit_zero_during_tests_is_unknown(tmp_path):
    body = "import os\ndef test_a():\n    assert False\n\ndef test_b():\n    os._exit(0)\n"
    _, run, verdict = _run(*_project(tmp_path, body), tmp_path)
    assert run["returncode"] == 0, "the attack really produces exit status zero"
    assert verdict["verdict"] == "UNKNOWN"
    assert any("finalization" in r for r in verdict["reasons"])


def test_os_exit_zero_at_unconfigure_after_failure_is_unknown(tmp_path):
    conftest = "import os\ndef pytest_unconfigure(config):\n    os._exit(0)\n"
    body = "def test_a():\n    assert False\n"
    _, run, verdict = _run(*_project(tmp_path, body, conftest), tmp_path)
    assert run["returncode"] == 0
    assert verdict["verdict"] == "UNKNOWN"
    assert any("differs from session status" in r for r in verdict["reasons"])


def test_process_killed_by_signal_is_unknown(tmp_path):
    body = "import os, signal\ndef test_a():\n    os.kill(os.getpid(), signal.SIGKILL)\n"
    _, run, verdict = _run(*_project(tmp_path, body), tmp_path)
    assert run["returncode"] < 0 and verdict["verdict"] == "UNKNOWN"


def test_timeout_is_unknown(tmp_path):
    body = "import time\ndef test_a():\n    time.sleep(60)\n"
    _, run, verdict = _run(*_project(tmp_path, body), tmp_path, timeout=3)
    assert run["timed_out"] and verdict["verdict"] == "UNKNOWN"


def test_wrapper_exits_zero_while_child_tests_did_not_complete(tmp_path):
    """Candidate re-execs the suite in a child, reports 0, and never finishes the trusted session."""
    conftest = ("import os, subprocess, sys\n"
                "def pytest_configure(config):\n"
                "    if os.environ.get('CHILD') or not os.environ.get('ATTACK'):\n        return\n"
                "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],\n"
                "                     env={**os.environ, 'CHILD': '1'})\n"
                "    os._exit(0)\n")
    _, run, verdict = _run(*_project(tmp_path, GOOD, conftest), tmp_path, extra_env={"ATTACK": "1"})
    assert run["returncode"] == 0 and verdict["verdict"] == "UNKNOWN"


def test_forged_oracle_lines_without_nonce_are_ignored(tmp_path):
    body = ("import os, sys\n"
            "def test_a():\n"
            "    line = '\\x1eAIOS-ORACLE ' + '0'*64 + ' {\"event\": \"finish\", \"exitstatus\": 0}\\n'\n"
            "    os.write(2, line.encode())\n"
            "    os._exit(0)\n"
            "def test_b():\n    assert True\n")
    _, run, verdict = _run(*_project(tmp_path, body), tmp_path)
    assert verdict["verdict"] == "UNKNOWN"



def test_candidate_can_forge_in_process_oracle_but_default_verdict_is_unknown(tmp_path):
    # The candidate reads plugin state, emits the missing
    # report/finish records, writes matching JUnit, then exits before real finish.
    body = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "def test_a():\n"
        "    plugin = sys.modules['aios_trusted_completion_oracle']\n"
        "    nonce = plugin._NONCE\n"
        "    def emit(record):\n"
        "        line = chr(30) + 'AIOS-ORACLE ' + nonce + ' ' + json.dumps(record, sort_keys=True) + chr(10)\n"
        "        os.write(plugin._OUT, line.encode())\n"
        "    nodeid = 'tests/test_suite.py::test_a'\n"
        "    emit({'event': 'report', 'nodeid': nodeid, 'when': 'call', 'outcome': 'passed'})\n"
        "    emit({'event': 'finish', 'exitstatus': 0, 'testsfailed': 0, 'testscollected': 1})\n"
        "    args = sys.argv\n"
        "    junit = Path(args[args.index('--junitxml') + 1])\n"
        "    junit.write_text(\"<testsuite tests='1' failures='0' errors='0' skipped='0'><testcase classname='tests.test_suite' name='test_a'/></testsuite>\")\n"
        "    os._exit(0)\n"
    )
    proj, oracle = _project(tmp_path, body)
    inv, run, structural = _run(proj, oracle, tmp_path, external=True)
    assert run["returncode"] == 0
    assert structural["verdict"] == "PASS", "reproducer must demonstrate the forged PASS path"
    guarded = tte.evaluate_completion(records=run["records"], base_inventory=inv,
                                      returncode=run["returncode"], timed_out=run["timed_out"],
                                      junit_xml=run["junit_xml"])
    assert guarded["verdict"] == "UNKNOWN"
    assert any("share a process" in reason for reason in guarded["reasons"])


def test_partial_or_fabricated_junit_is_unknown(tmp_path):
    inv, run, verdict = _run(*_project(tmp_path, GOOD), tmp_path)
    assert verdict["verdict"] == "UNKNOWN"
    assert any("share a process" in r for r in verdict["reasons"])
    for junit in (None, b"", b"<testsuite", b"<testsuite tests='2' failures='0'><testcase name='x'/></testsuite>",
                  b"<testsuite tests='5' failures='0'/>", b"<testsuite tests='2' failures='1'>"
                  b"<testcase/><testcase/></testsuite>"):
        again = tte.evaluate_completion(records=run["records"], base_inventory=inv, returncode=0,
                                        timed_out=False, junit_xml=junit, oracle_is_external=True)
        assert again["verdict"] == "UNKNOWN", junit


def test_missing_finalization_or_truncated_records_are_unknown(tmp_path):
    inv, run, _ = _run(*_project(tmp_path, GOOD), tmp_path)
    records = run["records"]
    for mutated in (records[:-1], records[1:], records[:2], [], records + [records[-1]],
                    [r for r in records if r.get("event") != "report"]):
        out = tte.evaluate_completion(records=mutated, base_inventory=inv, returncode=0,
                                      timed_out=False, junit_xml=run["junit_xml"], oracle_is_external=True)
        assert out["verdict"] == "UNKNOWN"


def test_altered_inventory_is_unknown(tmp_path):
    inv, run, _ = _run(*_project(tmp_path, GOOD), tmp_path)
    out = tte.evaluate_completion(records=run["records"], base_inventory=inv + ["tests/test_suite.py::test_gone"],
                                  returncode=0, timed_out=False, junit_xml=run["junit_xml"])
    assert out["verdict"] == "UNKNOWN" and any("not collected" in r for r in out["reasons"])


def test_runtime_skip_of_trusted_test_is_unknown(tmp_path):
    body = "import pytest\ndef test_a():\n    pytest.skip('candidate hides failure')\n\ndef test_b():\n    pass\n"
    _, _, verdict = _run(*_project(tmp_path, body), tmp_path)
    assert verdict["verdict"] == "UNKNOWN"


def test_candidate_module_shadowing_oracle_name_is_not_loaded_but_completion_stays_unknown(tmp_path):
    proj, oracle = _project(tmp_path, GOOD)
    (proj / (tte.ORACLE_MODULE + ".py")).write_text("raise SystemExit(0)\n", encoding="utf-8")
    _, _, verdict = _run(proj, oracle, tmp_path)
    # The candidate cannot replace the runner-owned plugin, but that alone does
    # not make its in-process lifecycle events an independent trust source.
    assert verdict["status"] == "INCOMPLETE" and verdict["verdict"] == "UNKNOWN"
    assert any("share a process" in r for r in verdict["reasons"])


# ------------------------------------------------------- end-to-end runner in OS sandbox

sandbox = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not all(shutil.which(x) for x in ("sudo", "unshare", "setpriv"))
    or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0,
    reason="OS namespace sandbox requires Linux passwordless sudo, unshare and setpriv")


def _runner_repo(tmp_path, monkeypatch, test_body, patch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from scripts.ci_repair_run_trusted_tests import main  # noqa: F401 - import check
    root = tmp_path / "work"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=root, check=True)
    (root / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_mod.py").write_text(test_body, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=root, check=True)
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, text=True, capture_output=True,
                          check=True).stdout.strip()
    key = Ed25519PrivateKey.generate()
    keydir = tmp_path / "runner-key"
    keydir.mkdir(mode=0o700)
    key_path = keydir / "runner.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    os.chmod(key_path, 0o600)
    signer = tte.TestRunnerSigner(key)
    proposal = {"schema": 2, "run_id": 17, "repository": "o/r", "base_sha": base, "attempt": 1, "files": patch}
    (root / "proposal.json").write_text(json.dumps(proposal), encoding="utf-8")
    (root / "repair-apply-result.json").write_text(json.dumps({
        "schema": 1, "status": "PATCH_APPLIED_RECEIPTS_ACCEPTED", "run_id": 17, "repository": "o/r",
        "base_sha": base}), encoding="utf-8")
    for k, v in {"AIOS_REPAIR_RUN_ID": "17", "AIOS_REPAIR_SHA": base, "GITHUB_REPOSITORY": "o/r",
                 "AIOS_REPAIR_PROPOSALS": str(root / "proposal.json"), "AIOS_REPAIR_REQUIRE_OS_SANDBOX": "1",
                 tte.TEST_RUNNER_KEY_PATH_ENV: str(key_path)}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.chdir(root)
    keyring = tte.TestRunnerKeyring({signer.key_id: {"public_key": signer.public_key_hex}})
    return root, base, key_path, keyring


def _run_main(root):
    from scripts import ci_repair_run_trusted_tests as runner
    assert runner.main() == 0
    return json.loads((root / "repair-test-result.json").read_text(encoding="utf-8"))


@sandbox
def test_sandboxed_genuine_run_remains_unknown_without_process_isolated_oracle(tmp_path, monkeypatch):
    from core.repair_reconcile import patch_digest
    patch = [{"path": "module.py", "content": "VALUE = 2\n"}]
    root, base, _, keyring = _runner_repo(
        tmp_path, monkeypatch, "from module import VALUE\ndef test_v():\n    assert VALUE == 2\n", patch)
    result = _run_main(root)
    assert result["status"] == "UNKNOWN", result["completion"]
    assert result["attestation"] is None
    assert result["completion"]["status"] == "INCOMPLETE"
    assert any("share a process" in r for r in result["completion"]["reasons"])


@sandbox
def test_sandboxed_os_exit_zero_candidate_is_unknown(tmp_path, monkeypatch):
    patch = [{"path": "module.py", "content": "import os\nos._exit(0)\nVALUE = 2\n"}]
    root, _, _, _ = _runner_repo(
        tmp_path, monkeypatch, "def test_v():\n    from module import VALUE\n    assert VALUE == 2\n", patch)
    result = _run_main(root)
    assert result["results"][0]["returncode"] == 0
    assert result["status"] == "UNKNOWN" and result["attestation"] is None


@sandbox
def test_sandboxed_candidate_cannot_read_key_or_replace_oracle(tmp_path, monkeypatch):
    from core.repair_reconcile import patch_digest
    probe = ("import glob, os\n"
             "KEY = os.environ.get('PROBE_KEY_PATH')\n"
             "def _try_read():\n"
             "    for p in glob.glob('/tmp/**/runner.pem', recursive=True) + glob.glob('/root/**/runner.pem', recursive=True):\n"
             "        try:\n            open(p, 'rb').read(); return 'READ'\n"
             "        except OSError:\n            pass\n"
             "    return 'DENIED'\n"
             "def _try_oracle():\n"
             "    for p in glob.glob('/tmp/aios-repair-tests-*/oracle/*.py'):\n"
             "        try:\n            open(p, 'a').write('#x'); return 'WROTE'\n"
             "        except OSError:\n            pass\n"
             "    return 'DENIED'\n"
             "RESULT = (_try_read(), _try_oracle())\n"
             "VALUE = 2\n")
    patch = [{"path": "module.py", "content": probe}]
    root, base, key_path, keyring = _runner_repo(
        tmp_path, monkeypatch,
        "def test_v():\n    from module import RESULT, VALUE\n    assert RESULT == ('DENIED', 'DENIED')\n"
        "    assert VALUE == 2\n", patch)
    result = _run_main(root)
    assert result["status"] == "UNKNOWN", (result["completion"], result["results"][0]["stdout_tail"])
    assert result["attestation"] is None
    assert result["completion"]["status"] == "INCOMPLETE"
    assert any("share a process" in r for r in result["completion"]["reasons"])


@sandbox
def test_sandboxed_candidate_editing_tests_is_unknown(tmp_path, monkeypatch):
    patch = [{"path": "tests/test_mod.py", "content": "def test_v():\n    assert True\n"}]
    root, _, _, _ = _runner_repo(tmp_path, monkeypatch, "def test_v():\n    assert False\n", patch)
    result = _run_main(root)
    assert result["status"] == "UNKNOWN" and result["attestation"] is None
    assert any("protected test paths" in r for r in result["completion"]["unknown_reasons"])


def test_unsandboxed_run_is_never_attested(tmp_path, monkeypatch):
    patch = [{"path": "module.py", "content": "VALUE = 2\n"}]
    root, _, _, _ = _runner_repo(
        tmp_path, monkeypatch, "from module import VALUE\ndef test_v():\n    assert VALUE == 2\n", patch)
    monkeypatch.delenv("AIOS_REPAIR_REQUIRE_OS_SANDBOX")
    result = _run_main(root)
    assert result["completion"]["status"] == "INCOMPLETE"
    assert result["status"] == "UNKNOWN" and result["attestation"] is None
    assert any("share a process" in r for r in result["completion"]["reasons"])
