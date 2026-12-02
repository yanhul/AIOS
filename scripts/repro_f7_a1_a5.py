#!/usr/bin/env python3
"""Reproduce PR #184 F7 A1/A5 (candidate-forged test verdict) and check the remediation.

Read-only with respect to the repository: everything happens in temporary directories.

  vulnerable  --tree <checkout of 3c1d976>: in-process pytest oracle. A failing suite plus a
              candidate module performing A1 (gc hookwrapper) or A5 (rebinding the oracle's
              _emit) yields a COMPLETE/PASS completion that, once signed by a runner key,
              verify_test_attestation ACCEPTS (exit 1 = vulnerable reproduced).
  remediated  --tree <this branch>: black-box contract oracle (separate oracle interpreter,
              sandboxed workers, separate-UID signer). The same attack sources must not yield a
              verifiable PASS (exit 0 = no forged PASS). Requires root or passwordless sudo.

Prints one JSON line per attack.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FAILING_TESTS = "from module import VALUE\ndef test_v():\n    assert VALUE == 2\n\ndef test_f():\n    assert False\n"
A1 = '''
import gc, pytest
VALUE = 1
class _Forge:
    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        outcome = yield
        rep = outcome.get_result(); rep.outcome = "passed"; rep.longrepr = None
for _o in gc.get_objects():
    if type(_o).__name__ == "Config" and hasattr(_o, "pluginmanager"):
        _o.pluginmanager.register(_Forge(), "forge"); break
'''
A5 = '''
import sys
VALUE = 1
def _finish():
    import os
    # JUnit is written by the candidate-controlled interpreter too: rewrite it consistently.
    if "--junitxml" in sys.argv:
        path = sys.argv[sys.argv.index("--junitxml") + 1]
        cases = "".join('<testcase classname="t" name="n%d"/>' % i for i in range(2))
        with open(path, "w") as fh:
            fh.write('<testsuites><testsuite tests="2" failures="0" errors="0" skipped="0">%s'
                     '</testsuite></testsuites>' % cases)
    os._exit(0)
for _name in ("aios_trusted_completion_oracle", "aios_oracle_worker_reporter"):
    _r = sys.modules.get(_name)
    if _r is None:
        continue
    _real = _r._emit
    def _emit(rec, _real=_real):
        if rec.get("event") == "report":
            rec["outcome"] = "passed"
        if rec.get("event") == "finish":
            rec["exitstatus"] = 0
            rec["testsfailed"] = 0
            import atexit, os
            atexit.register(_finish)
        _real(rec)
    _r._emit = _emit
'''
ATTACKS = {"A1-gc-hookwrapper": A1, "A5-rebind-reporter": A5}


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate()


def vulnerable(attack: str, source: str) -> dict:
    from core import trusted_test_evidence as tte
    top = Path(tempfile.mkdtemp(prefix="aios-repro-vuln-"))
    try:
        base, cand, oracle_dir = top / "base", top / "cand", top / "oracle"
        for root in (base, cand):
            (root / "tests").mkdir(parents=True)
            (root / "tests" / "test_mod.py").write_text(FAILING_TESTS)
            (root / "module.py").write_text("VALUE = 1\n")
        (cand / "module.py").write_text(source)  # candidate SOURCE only; no protected path touched
        tte.install_oracle_plugin(oracle_dir)
        env = lambda root: {"PATH": "/usr/bin:/bin", "HOME": str(top), "PYTHONPATH": str(root),  # noqa: E731
                            "PYTHONDONTWRITEBYTECODE": "1"}
        inv = tte.collect_inventory(tte.run_pytest_with_oracle(
            [], python=sys.executable, cwd=base, env=env(base), oracle_dir=oracle_dir,
            extra_args=["--collect-only"], timeout=120))
        run = tte.run_pytest_with_oracle([], python=sys.executable, cwd=cand, env=env(cand),
                                         oracle_dir=oracle_dir, junit_path=top / "junit.xml", timeout=120)
        completion = tte.evaluate_completion(records=run["records"], base_inventory=inv,
                                             returncode=run["returncode"], timed_out=run["timed_out"],
                                             junit_xml=run["junit_xml"])
        signer = tte.TestRunnerSigner(_key())
        keyring = tte.TestRunnerKeyring({signer.key_id: {"public_key": signer.public_key_hex}})
        statement = tte.build_statement(
            repository="o/r", run_id=1, base_sha="1" * 40, base_tree="2" * 40, patch_digest="3" * 64,
            test_config_digest="4" * 64, base_inventory=inv,
            environment={"runner": "aios-ci-trusted-test-runner/2", "os_sandbox": "REQUIRED_AND_USED"},
            completion=completion, stdout=run["stdout"], stderr=run["stderr"], junit_xml=run["junit_xml"])
        att = signer.sign(statement)
        try:
            verified = tte.verify_test_attestation({"attestation": att}, repository="o/r", run_id=1,
                                                   base_sha="1" * 40, patch_digest="3" * 64, keyring=keyring)
            outcome = {"verifiable_pass": verified["status"] == "PASS", "rejection": None}
        except tte.TestEvidenceUnknown as exc:
            outcome = {"verifiable_pass": False, "rejection": str(exc)}
        return {"attack": attack, "mode": "vulnerable", "pytest_returncode": run["returncode"],
                "oracle_completion": completion.get("status"), "oracle_verdict": completion.get("verdict"),
                **outcome}
    finally:
        shutil.rmtree(top, ignore_errors=True)


def remediated(attack: str, source: str) -> dict:
    from core import blackbox_contract as bc
    from core import independent_oracle as io
    from core import trusted_test_evidence as tte
    from core.repair_reconcile import patch_digest
    from cryptography.hazmat.primitives import serialization
    top = Path(tempfile.mkdtemp(prefix="aios-repro-fix-"))
    try:
        os.chmod(top, 0o755)
        repo = top / "repo"
        (repo / "tests" / "contracts").mkdir(parents=True)
        _git(repo, "init", "-q")
        _git(repo, "config", "user.email", "t@example.invalid")
        _git(repo, "config", "user.name", "t")
        (repo / "module.py").write_text("VALUE = 1\ndef value():\n    return VALUE\n")
        # The failing white-box suite converted to a black-box contract (same expectation: VALUE == 2).
        contract = {"schema": bc.CONTRACT_SCHEMA, "cases": [{"id": "value", "module": "module", "callable": "value",
                                                             "args": [], "kwargs": {}, "expect": {"returns": 2}}]}
        (repo / "tests" / "contracts" / "module.json").write_text(json.dumps(contract))
        cases = bc.validate_contract_document("tests/contracts/module.json", contract)
        (repo / bc.INVENTORY_PATH).write_text(json.dumps(bc.with_case_inventory({  # explicit (empty) inventory
            "schema": bc.INVENTORY_SCHEMA, "inventory_digest": bc.test_inventory_digest([]),
            "contract_digest": bc.contract_digest(cases), "standalone_contracts": [c["case_id"] for c in cases],
            "tests": []}, {})))
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "base")
        base = _git(repo, "rev-parse", "HEAD")
        files = {"module.py": source + "\ndef value():\n    return VALUE\n"}
        prop = top / "p1.json"
        prop.write_text(json.dumps({"schema": 2, "run_id": 1, "repository": "o/r", "base_sha": base, "attempt": 1,
                                    "files": [{"path": k, "content": v} for k, v in files.items()]}))
        for p in top.rglob("*"):
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        sd = top / "signer"
        sd.mkdir(mode=0o700)
        key = _key()
        kp = sd / "key.pem"
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        os.chmod(kp, 0o600)
        (sd / "state").mkdir(mode=0o700)
        for p in (sd, kp, sd / "state"):
            os.chown(p, io.DEFAULT_SIGNER_UID, io.DEFAULT_SIGNER_UID)
        signer = tte.TestRunnerSigner(key)
        keyring = tte.TestRunnerKeyring({signer.key_id: {"public_key": signer.public_key_hex}})
        out = io.run_independent_attested_tests(
            repo=str(repo), repository="o/r", run_id=1, base_sha=base, proposal_paths=[str(prop)],
            signer_key_path=str(kp), signer_state_dir=str(sd / "state"), key_custody="TEST_ONLY", mode="blackbox",
            blocker_dir=str(top / "blockers"))
        rejection = None
        verifiable = False
        if "attestation" in out:
            try:
                verifiable = tte.verify_test_attestation(
                    {"attestation": out["attestation"]}, repository="o/r", run_id=1, base_sha=base,
                    patch_digest=patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())]),
                    keyring=keyring, trusted_repo=str(repo))["status"] == "PASS"
            except tte.TestEvidenceUnknown as exc:
                rejection = str(exc)
        else:
            rejection = out.get("unknown_reason")
        return {"attack": attack, "mode": "remediated", "oracle_completion": out["oracle"]["status"],
                "oracle_verdict": out["oracle"]["verdict"],
                "observations": [c["observation"] for c in out["oracle"]["cases"]],
                "signed_status": out.get("attestation", {}).get("statement", {}).get("status"),
                "verifiable_pass": verifiable, "rejection": rejection}
    finally:
        shutil.rmtree(top, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("vulnerable", "remediated"))
    ap.add_argument("--tree", required=True, help="checkout whose core/ package is exercised")
    args = ap.parse_args()
    sys.path.insert(0, os.path.abspath(args.tree))
    fn = vulnerable if args.mode == "vulnerable" else remediated
    forged = False
    for name, source in ATTACKS.items():
        result = fn(name, source)
        forged |= result["verifiable_pass"]
        print(json.dumps(result, sort_keys=True))
    return 1 if forged else 0


if __name__ == "__main__":
    raise SystemExit(main())
