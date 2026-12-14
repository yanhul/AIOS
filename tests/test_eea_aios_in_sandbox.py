"""Actual AIOS tests executed inside the EEA sandbox through the full Supervisor path (P1).

The fixture repository is a snapshot of this checkout's tracked files with one change: the anchors
file pins a throwaway test key (non-production; custody ci-runner-file). Base == head, so the
'candidate' is AIOS itself. Requires root, a delegated cgroup v2 subtree and the runtime wheels
(network to PyPI or AIOS_EEA_WHEEL_CACHE). With AIOS_REQUIRE_OS_SANDBOX=1 a missing prerequisite fails.
"""
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import ATTESTED, runtime, selftest, supervisor
from core.eea.canonical import sha256_hex
from core.eea.execute import ExecConfig
from core.eea.ledger import EvidenceLedger, NonceLedger
from core.eea.signer import Signer
from core.eea.trust_anchor import load_trust_anchors
from core.eea.verify import verify
from tests.test_eea_supervisor import ENV, pin_env, tpin

ROOT = Path(__file__).resolve().parents[1]
# Observed inside the sandbox: test_authority_ed25519::test_signer_rejects_key_owned_by_another_uid calls
# os.chown(path, euid + 1) and handles only PermissionError. The candidate (ns id 1000) has no CAP_CHOWN
# and euid + 1 is unmapped in the two-entry user namespace, so the kernel returns EINVAL (an unmapped id
# is rejected before the capability check) and that one test fails. The sandbox is not relaxed and the
# test is not edited; the property it checks is exercised without chown by
# tests/test_authority_ed25519_sandbox_profile.py. test_ed25519_failure_is_attributed_to_one_node
# proves the file-level exit:1 comes from that single node.
EXPECTED_EXIT = {"tests/test_authority_ed25519.py": "exit:1"}
CHOWN_NODE = "tests/test_authority_ed25519.py::test_signer_rejects_key_owned_by_another_uid"
F7_TARGETED = ("tests/test_authority_ed25519.py", "tests/test_authority_attestation_persistence.py",
               "tests/test_durable_wal.py", "tests/test_ci_repair_run_trusted_tests.py",
               "tests/test_authority_ed25519_sandbox_profile.py")


def _supervised(tmp_path, granularity, select):
    missing = [m for m, ok in (("root", os.geteuid() == 0), (selftest.CGROUP_ENV, os.environ.get(selftest.CGROUP_ENV)))
               if not ok]
    if missing:
        (pytest.fail if os.environ.get("AIOS_REQUIRE_OS_SANDBOX") == "1" else pytest.skip)(
            f"OS sandbox prerequisite missing: {missing}")
    env = {k: v for k, v in os.environ.items() if k.startswith("AIOS_EEA_")}
    if selftest.POOL_USER_ENV not in env:
        env.setdefault(selftest.POOL_ENV, "330000:330000:256")
    cache = env.get("AIOS_EEA_WHEEL_CACHE")
    if not cache:
        cache = str(tmp_path / "wheels")
        os.mkdir(cache, 0o700)
        runtime.fetch_wheels(str(ROOT / "eea/requirements.lock"), cache)

    src = tmp_path / "src"
    files = subprocess.run(["git", "-c", f"safe.directory={ROOT}", "ls-files", "-z"], cwd=ROOT, env=ENV, check=True,
                           capture_output=True).stdout.split(b"\0")
    for rel in filter(None, (f.decode() for f in files)):
        if (ROOT / rel).is_file() and not (ROOT / rel).is_symlink():
            (src / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, src / rel)
    keyd = tmp_path / "key"
    keyd.mkdir(mode=0o700)
    k = Ed25519PrivateKey.generate()
    (keyd / "k.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    (keyd / "k.pem").chmod(0o600)
    signer = Signer.from_runner_file(str(keyd / "k.pem"))
    anchors_doc = json.dumps({"schema": "aios.eea.trust_anchors/v1", "allowed_custody": ["ci-runner-file"],
                              "keys": [{"key_id": signer.key_id, "public_key": signer.public_key_hex,
                                        "revoked": False}]}, sort_keys=True).encode()
    (src / "eea/trust_anchors.json").write_bytes(anchors_doc)
    for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "snapshot"]):
        subprocess.run(["git", *args], cwd=src, env=ENV, check=True, capture_output=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, env=ENV, check=True,
                          capture_output=True).stdout.decode().strip()
    ledger = tmp_path / "ledger"
    ledger.mkdir(mode=0o700)
    work = Path(tempfile.mkdtemp(prefix="eea-aios-", dir="/var/tmp"))
    work.chmod(0o711)
    req = {"run_id": "aios-f7", "repository": "yanhul/AIOS", "repository_id": 1, "pr_number": 0,
           "pr_base_sha": head, "pr_head_sha": head, "merge_base_sha": head}
    pin = sha256_hex(anchors_doc)
    t0 = time.monotonic()
    try:
        res = supervisor.run(req, git_dir=str(src / ".git"), key_path=str(keyd / "k.pem"), ledger_dir=str(ledger),
                             environ={**pin_env(pin), **env},
                             exec_config=ExecConfig(work_root=str(work), env=env, wheel_cache=cache,
                                                    granularity=granularity, select=select))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    elapsed = time.monotonic() - t0
    assert res["status"] == ATTESTED, (res["reasons"], res.get("units"))
    assert res["candidate_executed"] is True
    return res, elapsed, src, head, req, pin, ledger


def test_f7_targeted_aios_tests_run_inside_sandbox(tmp_path):
    res, elapsed, src, head, req, pin, ledger = _supervised(tmp_path, "file", F7_TARGETED)
    ev = res["evidence"]
    units = ev["execution_units"]
    assert sorted(u["requested_nodes"][0].split("::")[0] for u in units) == sorted(F7_TARGETED)
    assert ev["inventory_count"] == sum(len(u["requested_nodes"]) for u in units) > 20
    # exit status observed by the Supervisor (fact); whether assertions passed is not claimed
    observed = {u["requested_nodes"][0].split("::")[0]: u["observed_end"] for u in units}
    assert observed == {f: EXPECTED_EXIT.get(f, "exit:0") for f in F7_TARGETED}, observed
    assert ev["runner_attestation"]["status"] == "unattested"
    print(json.dumps({"elapsed_s": round(elapsed, 1), "inventory_count": ev["inventory_count"],
                      "units": [(u["requested_nodes"][0].split("::")[0], len(u["requested_nodes"]), u["observed_end"],
                                 u["wall_ns"] // 10**6) for u in units]}))
    anchors = load_trust_anchors(str(src / ".git"), head, pin=tpin(pin))
    nl = tmp_path / "n"
    nl.mkdir(mode=0o700)
    full_req = dict(req, candidate_tree=ev["candidate_tree"], patch_digest=ev["patch_digest"],
                    test_bundle_digest=ev["test_bundle_digest"], trust_anchors_digest=pin)
    v = verify(ev, full_req, anchors, nonce_ledger=NonceLedger(str(nl)), evidence_ledger=EvidenceLedger(str(ledger)),
               now_ns=time.time_ns(), production=False)
    assert v.status == ATTESTED
    assert verify(ev, full_req, anchors, now_ns=time.time_ns(), production=True).status != ATTESTED


def test_ed25519_failure_is_attributed_to_one_node(tmp_path):
    files = ("tests/test_authority_ed25519.py", "tests/test_authority_ed25519_sandbox_profile.py")
    res, elapsed, *_ = _supervised(tmp_path, "test_node", files)
    units = res["evidence"]["execution_units"]
    assert all(len(u["requested_nodes"]) == 1 for u in units)
    observed = {u["requested_nodes"][0]: u["observed_end"] for u in units}
    failing = sorted(n for n, e in observed.items() if e != "exit:0")
    print(json.dumps({"elapsed_s": round(elapsed, 1), "nodes": len(observed), "non_zero": {n: observed[n] for n in failing}}))
    assert failing == [CHOWN_NODE], failing
    assert observed[CHOWN_NODE] == "exit:1"
    assert observed["tests/test_authority_ed25519_sandbox_profile.py::test_signer_rejects_existing_key_owned_by_another_uid"] == "exit:0"
