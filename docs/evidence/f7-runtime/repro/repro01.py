"""F7-01: does the verifier accept execution attestation asserted by the runner key itself?"""
import copy, json, os, sys, tempfile
sys.path.insert(0, "/home/user/AIOS")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core import blackbox_contract as bc, independent_oracle as io, trusted_test_evidence as tte
from core.attestation_signer import recompute_base
from tests.f7_audit_support import Repo

def statement(repo, signer, obs, **over):
    contracts = bc.load_from_git(str(repo.repo), repo.base)
    ids = [c["case_id"] for c in contracts["cases"]]
    tree, cfg, _ = recompute_base(str(repo.repo), repo.base)
    comp = {"status": "COMPLETE", "verdict": "PASS", "reasons": [], "base_inventory_count": len(ids),
            "base_inventory_digest": tte.inventory_digest(ids), "collected": len(ids), "passed": len(ids), "failed": 0, "skipped": 0}
    env = {"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": tte.ORACLE_ISOLATION_REQUIRED,
           "verdict_engine": "TRUSTED_ORACLE_INTERPRETER", "key_custody": over.pop("custody", "PRODUCTION")}
    kw = {"command": bc.BLACKBOX_COMMAND, "blackbox_evidence": {"contract_digest": contracts["digest"],
          "cases": [{"case_id": i, "observation": o} for i, o in zip(ids, obs)]},
          "contract_digest": contracts["digest"], "test_inventory_digest": contracts["inventory"]["digest"],
          "execution_attestation": over.pop("execution_attestation", tte.EXECUTION_ATTESTATION_REQUIRED)}
    return {"attestation": signer.sign(tte.build_statement(repository="o/r", run_id=5, base_sha=repo.base, base_tree=tree,
            patch_digest="3" * 64, test_config_digest=cfg, base_inventory=ids, environment=env, completion=comp,
            stdout="", stderr="", junit_xml=b"", verdict_provenance=tte.VERDICT_PROVENANCE_REQUIRED,
            oracle_identity=io.ORACLE_IDENTITY, **kw))}

good = [{"kind": "returned", "value": 5}, {"kind": "raised", "exc_type": "ZeroDivisionError"},
        {"kind": "returned", "value": {"ok": True, "n": [1, 2.5, None]}}]
res = {}
repo = Repo()
try:
    runner = tte.TestRunnerSigner(Ed25519PrivateKey.generate())   # the runner/signer key (same trust domain as execution)
    kr = tte.TestRunnerKeyring({runner.key_id: {"public_key": runner.public_key_hex}})
    kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, keyring=kr, trusted_repo=str(repo.repo))
    def verdict(att, **k):
        try:
            return "PASS:" + tte.verify_test_attestation(att, **{**kw, **k})["status"]
        except tte.TestEvidenceUnknown as e:
            return "UNKNOWN:" + str(e)
    # 1. runner key self-asserts independent execution attestation + production custody, no worker ran at all
    v = verdict(statement(repo, runner, good))
    res["self_asserted_execution_attestation"] = {"verifier": v, "result": "FAIL" if v.startswith("PASS") else "PASS"}
    # 2. same, custody string set to anything but TEST_ONLY
    v = verdict(statement(repo, runner, good, custody="ANYTHING"))
    res["self_declared_key_custody"] = {"verifier": v, "result": "FAIL" if v.startswith("PASS") else "PASS"}
    # 3. honest runner claim
    v = verdict(statement(repo, runner, good, execution_attestation=tte.EXECUTION_ATTESTATION_RUNNER_CLAIM))
    res["runner_claim"] = {"verifier": v, "result": "PASS" if v.startswith("UNKNOWN") else "FAIL"}
    # 4. modified result after signing
    att = statement(repo, runner, good, execution_attestation=tte.EXECUTION_ATTESTATION_RUNNER_CLAIM)
    t = copy.deepcopy(att); t["attestation"]["statement"]["blackbox_evidence"]["cases"][0]["observation"]["value"] = 6
    v = verdict(t); res["modified_after_signing"] = {"verifier": v, "result": "PASS" if "signature is invalid" in v else "FAIL"}
    # 5. key substitution: attacker key not in keyring
    other = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    v = verdict(statement(repo, other, good)); res["key_substitution"] = {"verifier": v, "result": "PASS" if "not registered" in v else "FAIL"}
    # 6. replay into another run id
    v = verdict(att, run_id=6); res["replay_other_run"] = {"verifier": v, "result": "PASS" if v.startswith("UNKNOWN") else "FAIL"}
    # 7. forged worker output (wrong observation) signed by runner with self-asserted attestation
    bad = copy.deepcopy(good); bad[0]["value"] = -1
    v = verdict(statement(repo, runner, bad)); res["forged_failing_output"] = {"verifier": v, "result": "PASS" if v.startswith("UNKNOWN") else "FAIL"}
finally:
    repo.cleanup()
print(json.dumps(res, indent=1))
