"""F6 attestation signer: a separate process under its own UID.

The signer accepts exactly one input per run: the oracle result envelope,
authenticated with a per-run session key that only the orchestrator, the
oracle and the signer hold (never a worker). Every other attested fact is
recomputed here from trusted inputs:

* base commit and tree: ``git rev-parse`` in the trusted repository;
* test configuration digest: blob ids of protected paths from ``git ls-tree``;
* patch digest and protected-path policy: the proposal files;
* inventory: checked against test files present in the base commit;
* environment: composed by the signer, not copied from any artefact.

Replay / duplicates are refused through create-once ledger entries for the run
nonce and for (repository, run, base, patch), written durably BEFORE signing:
a crash after the ledger write leaves the run unsigned and unsignable (UNKNOWN).

Key custody: only ``TEST_ONLY`` is implemented. The verifier rejects test-only
custody, so nothing this signer produces is production trust.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import time

from .mutation import canonical_json
from . import blackbox_contract as bc
from . import independent_oracle as io
from . import trusted_test_evidence as tte

_SHA40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_EXPECTED_WORKER = {"uid": io.WORKER_UID, "namespaces": ["pid", "net", "mount"], "kill_child": True,
                    "no_new_privs": True, "tree": "READ_ONLY_RUNNER_OWNED", "python_flags": "-I"}


class SignerRefusal(Exception):
    pass


def _git(repo, *args) -> str:
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "HOME": os.devnull, "LANG": "C"}
    proc = subprocess.run(["git", "-c", "safe.directory=*", "-C", repo, *args], env=env,
                          capture_output=True, check=False)
    if proc.returncode != 0:
        raise SignerRefusal(f"git {args[0]} failed in trusted repository")
    return proc.stdout.decode("utf-8")


def _private(path, *, directory):
    info = os.lstat(path)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 \
            or (not directory and info.st_nlink != 1):
        raise SignerRefusal(f"signer {'state directory' if directory else 'key'} is not private to the signer UID")


def _create_once(path, record):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(canonical_json(record) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def recompute_base(repo, base_sha):
    if not isinstance(base_sha, str) or not _SHA40.fullmatch(base_sha):
        raise SignerRefusal("base SHA is malformed")
    if _git(repo, "rev-parse", "--verify", "--end-of-options", base_sha + "^{commit}").strip() != base_sha:
        raise SignerRefusal("base SHA is not a commit in the trusted repository")
    tree = _git(repo, "rev-parse", "--verify", "--end-of-options", base_sha + "^{tree}").strip()
    blobs = {}
    for entry in _git(repo, "ls-tree", "-r", "-z", "--full-tree", base_sha).split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, kind, oid = meta.split()
        if kind == "blob":
            blobs[path] = oid
    config = [[p, oid] for p, oid in sorted(blobs.items()) if tte.is_protected_test_path(p)]
    digest = hashlib.sha256(canonical_json({"files": config, "command": list(tte.TRUSTED_TEST_COMMAND),
                                            "oracle": io.ORACLE_IDENTITY}).encode("utf-8")).hexdigest()
    return tree, digest, blobs


def recompute_patch(proposal_paths, *, repository, run_id, base_sha):
    from .repair_reconcile import patch_digest
    proposals = []
    for path in proposal_paths:
        with open(path, "r", encoding="utf-8") as fh:
            proposals.append(json.load(fh))
    if not proposals or [p.get("attempt") for p in proposals] != list(range(1, len(proposals) + 1)):
        raise SignerRefusal("proposals are not a contiguous attempt sequence")
    files = {}
    for p in proposals:
        if (p.get("schema") != 2 or p.get("run_id") != run_id or p.get("repository") != repository
                or p.get("base_sha") != base_sha or not isinstance(p.get("files"), list) or not p["files"]):
            raise SignerRefusal("proposal lineage does not match the run")
        for item in p["files"]:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str) \
                    or not isinstance(item.get("content"), str):
                raise SignerRefusal("proposal file entry is malformed")
            if tte.is_protected_test_path(item["path"]):
                raise SignerRefusal(f"proposal modifies protected test path: {item['path']}")
            files[item["path"]] = item["content"]
    return patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])


def validate_oracle_result(envelope, session_key: bytes, run_nonce: str, blobs, *, base_sha, patch) -> dict:
    if not isinstance(envelope, dict) or set(envelope) != {"type", "result", "mac"} \
            or envelope["type"] != io.ENVELOPE_TYPE or not isinstance(envelope["result"], dict) \
            or not isinstance(envelope["mac"], str):
        raise SignerRefusal("oracle envelope is malformed")
    r = envelope["result"]
    if not hmac.compare_digest(envelope["mac"], io.mac(session_key, r)):
        raise SignerRefusal("oracle result is not authenticated by this run's session key")
    if r.get("run_nonce") != run_nonce:
        raise SignerRefusal("oracle result is bound to another run (replay or nonce substitution)")
    expected_keys = {"schema", "run_nonce", "oracle", "worker", "verdict_provenance", "tested", "inventory",
                     "tests", "status", "verdict", "reasons"}
    if set(r) != expected_keys or r["schema"] != io.ORACLE_RESULT_SCHEMA:
        raise SignerRefusal("oracle result schema mismatch")
    if r["tested"] != {"base_sha": base_sha, "patch_digest": patch}:
        raise SignerRefusal("tested base/patch differs from the independently recomputed base/patch")
    oracle = r["oracle"]
    if (not isinstance(oracle, dict) or oracle.get("identity") != io.ORACLE_IDENTITY
            or oracle.get("isolation") != tte.ORACLE_ISOLATION_REQUIRED
            or oracle.get("uid") in (io.WORKER_UID, os.geteuid())):
        raise SignerRefusal("oracle identity or isolation is not the trusted oracle")
    if r["worker"] != _EXPECTED_WORKER:
        raise SignerRefusal("worker sandbox metadata is not the trusted policy")
    if r["verdict_provenance"] != tte.VERDICT_PROVENANCE_CANDIDATE:
        raise SignerRefusal("oracle claims a verdict provenance this oracle cannot provide")
    if r["status"] != "COMPLETE" or r["reasons"] != [] or r["verdict"] not in ("PASS", "FAIL"):
        raise SignerRefusal("oracle did not establish a complete run")
    inv = r["inventory"]
    if (not isinstance(inv, list) or not inv or inv != sorted(set(inv))
            or not all(isinstance(n, str) and "::" in n for n in inv)):
        raise SignerRefusal("oracle inventory is malformed")
    for nodeid in inv:
        path = nodeid.split("::", 1)[0]
        if path not in blobs or not tte.is_protected_test_path(path):
            raise SignerRefusal(f"inventory test is not a test file of the base commit: {nodeid}")
    tests = r["tests"]
    if not isinstance(tests, list) or [t.get("nodeid") if isinstance(t, dict) else None for t in tests] != inv:
        raise SignerRefusal("oracle per-test records do not match the inventory")
    for t in tests:
        if (set(t) != {"nodeid", "verdict", "reasons", "channel_sha256", "stderr_sha256"}
                or t["verdict"] not in ("PASS", "FAIL") or t["reasons"] != []
                or not all(isinstance(t[k], str) and _HEX64.fullmatch(t[k])
                           for k in ("channel_sha256", "stderr_sha256"))):
            raise SignerRefusal("oracle per-test record is incomplete")
    verdicts = [t["verdict"] for t in tests]
    if r["verdict"] != ("FAIL" if "FAIL" in verdicts else "PASS"):
        raise SignerRefusal("oracle overall verdict is inconsistent with per-test outcomes")
    return r


def validate_blackbox_result(envelope, session_key: bytes, run_nonce: str, contracts, *, base_sha, patch) -> dict:
    """Black-box oracle result: the signer re-evaluates every observation against contracts it
    loaded itself from git; the oracle's per-case verdicts must agree with that re-evaluation."""
    if not isinstance(envelope, dict) or set(envelope) != {"type", "result", "mac"} \
            or envelope["type"] != io.ENVELOPE_TYPE or not isinstance(envelope["result"], dict) \
            or not isinstance(envelope["mac"], str):
        raise SignerRefusal("oracle envelope is malformed")
    r = envelope["result"]
    if not hmac.compare_digest(envelope["mac"], io.mac(session_key, r)):
        raise SignerRefusal("oracle result is not authenticated by this run's session key")
    if r.get("run_nonce") != run_nonce:
        raise SignerRefusal("oracle result is bound to another run (replay or nonce substitution)")
    expected_keys = {"schema", "run_nonce", "oracle", "worker", "verdict_provenance", "tested", "contract_digest",
                     "inventory", "cases", "white_box", "status", "verdict", "reasons"}
    if set(r) != expected_keys or r["schema"] != io.BLACKBOX_RESULT_SCHEMA:
        raise SignerRefusal("oracle result schema mismatch")
    if r["tested"] != {"base_sha": base_sha, "patch_digest": patch}:
        raise SignerRefusal("tested base/patch differs from the independently recomputed base/patch")
    oracle = r["oracle"]
    if (not isinstance(oracle, dict) or oracle.get("identity") != io.ORACLE_IDENTITY
            or oracle.get("isolation") != tte.ORACLE_ISOLATION_REQUIRED
            or oracle.get("verdict_engine") != "TRUSTED_ORACLE_INTERPRETER"
            or oracle.get("uid") in (io.WORKER_UID, os.geteuid())):
        raise SignerRefusal("oracle identity or isolation is not the trusted oracle")
    if r["worker"] != io.BLACKBOX_WORKER_POLICY:
        raise SignerRefusal("worker sandbox metadata is not the trusted policy")
    if r["verdict_provenance"] != tte.VERDICT_PROVENANCE_REQUIRED:
        raise SignerRefusal("black-box oracle result has the wrong verdict provenance")
    if r["white_box"] != [] or contracts["white_box"] != []:
        raise SignerRefusal("white-box tests are present and UNKNOWN; the run cannot be attested")
    if r["status"] != "COMPLETE" or r["reasons"] != [] or r["verdict"] not in ("PASS", "FAIL"):
        raise SignerRefusal("oracle did not establish a complete run")
    if r["contract_digest"] != contracts["digest"]:
        raise SignerRefusal("oracle evaluated contracts other than the base commit's contracts")
    ids = [c["case_id"] for c in contracts["cases"]]
    if not ids or r["inventory"] != ids:
        raise SignerRefusal("oracle inventory is not the base commit's contract inventory")
    cases = r["cases"]
    if not isinstance(cases, list) or [c.get("case_id") if isinstance(c, dict) else None for c in cases] != ids:
        raise SignerRefusal("oracle per-case records do not match the inventory")
    for case in cases:
        if (set(case) != {"case_id", "verdict", "reasons", "observation", "channel_sha256", "stderr_sha256"}
                or case["verdict"] not in ("PASS", "FAIL") or case["reasons"] != []
                or not all(isinstance(case[k], str) and _HEX64.fullmatch(case[k])
                           for k in ("channel_sha256", "stderr_sha256"))):
            raise SignerRefusal("oracle per-case record is incomplete")
    evidence = {"contract_digest": contracts["digest"],
                "cases": [{"case_id": c["case_id"], "observation": c["observation"]} for c in cases]}
    try:
        verdicts = bc.reevaluate(contracts, evidence)
    except bc.ContractError as exc:
        raise SignerRefusal(f"black-box evidence does not re-evaluate: {exc}") from exc
    if verdicts != [c["verdict"] for c in cases]:
        raise SignerRefusal("oracle per-case verdicts differ from the signer's independent re-evaluation")
    if r["verdict"] != ("FAIL" if "FAIL" in verdicts else "PASS"):
        raise SignerRefusal("oracle overall verdict is inconsistent with per-case outcomes")
    return {**r, "blackbox_evidence": evidence}


def sign_run(req: dict) -> dict:
    session_key = bytes.fromhex(req["session_key"])
    run_nonce = req["run_nonce"]
    if not isinstance(run_nonce, str) or not _HEX64.fullmatch(run_nonce):
        raise SignerRefusal("run nonce is malformed")
    if req.get("key_custody") != tte.KEY_CUSTODY_TEST_ONLY:
        raise SignerRefusal("only TEST_ONLY key custody is implemented; production custody is not configured")
    state_dir, key_path = req["state_dir"], req["key_path"]
    _private(state_dir, directory=True)
    _private(key_path, directory=False)
    repository, run_id, base_sha = req["repository"], req["run_id"], req["base_sha"]
    if not isinstance(run_id, int) or isinstance(run_id, bool) or not isinstance(repository, str):
        raise SignerRefusal("repository/run identity is malformed")
    base_tree, config_digest, blobs = recompute_base(req["repo"], base_sha)
    patch = recompute_patch(req["proposal_paths"], repository=repository, run_id=run_id, base_sha=base_sha)
    envelope = req["envelope"]
    blackbox = isinstance(envelope, dict) and isinstance(envelope.get("result"), dict) \
        and envelope["result"].get("schema") == io.BLACKBOX_RESULT_SCHEMA
    if blackbox:
        try:
            contracts = bc.load_from_git(req["repo"], base_sha)
        except bc.ContractError as exc:
            raise SignerRefusal(f"signer could not load base contracts: {exc}") from exc
        r = validate_blackbox_result(envelope, session_key, run_nonce, contracts, base_sha=base_sha, patch=patch)
    else:
        r = validate_oracle_result(envelope, session_key, run_nonce, blobs, base_sha=base_sha, patch=patch)
    binding = hashlib.sha256(canonical_json([repository, run_id, base_sha, patch]).encode()).hexdigest()
    record = {"run_nonce": run_nonce, "binding": binding, "time": time.time()}
    try:
        _create_once(os.path.join(state_dir, f"nonce-{run_nonce}.json"), record)
        _create_once(os.path.join(state_dir, f"run-{binding}.json"), record)
    except FileExistsError as exc:
        raise SignerRefusal("run was already signed or is being signed (duplicate/replay)") from exc
    dfd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    tests = r["cases"] if blackbox else r["tests"]
    failed = sum(1 for t in tests if t["verdict"] == "FAIL")
    completion = {"status": "COMPLETE", "verdict": r["verdict"], "reasons": [],
                  "base_inventory_count": len(r["inventory"]),
                  "base_inventory_digest": tte.inventory_digest(r["inventory"]),
                  "collected": len(tests), "passed": len(tests) - failed, "failed": failed, "skipped": 0}
    environment = {"runner": "aios-independent-oracle/1", "os_sandbox": "REQUIRED_AND_USED",
                   "oracle_isolation": tte.ORACLE_ISOLATION_REQUIRED, "worker_uid": io.WORKER_UID,
                   "oracle_uid": r["oracle"]["uid"], "signer_uid": os.geteuid(),
                   "key_custody": req["key_custody"], "python": sys.version.split()[0], "platform": sys.platform,
                   "verdict_engine": "TRUSTED_ORACLE_INTERPRETER" if blackbox else "CANDIDATE_INTERPRETER"}
    statement = tte.build_statement(
        repository=repository, run_id=run_id, base_sha=base_sha, base_tree=base_tree, patch_digest=patch,
        test_config_digest=config_digest, base_inventory=r["inventory"], environment=environment,
        completion=completion,
        stdout=canonical_json([[t["case_id" if blackbox else "nodeid"], t["channel_sha256"]] for t in tests]),
        stderr=canonical_json([[t["case_id" if blackbox else "nodeid"], t["stderr_sha256"]] for t in tests]),
        junit_xml=b"",
        verdict_provenance=tte.VERDICT_PROVENANCE_REQUIRED if blackbox else tte.VERDICT_PROVENANCE_CANDIDATE,
        oracle_identity=io.ORACLE_IDENTITY, now=req.get("now"),
        command=bc.BLACKBOX_COMMAND if blackbox else tte.TRUSTED_TEST_COMMAND,
        blackbox_evidence=r["blackbox_evidence"] if blackbox else None)
    return tte.TestRunnerSigner.from_pem_file(key_path).sign(statement)


def signer_main() -> int:
    try:
        req = json.loads(sys.stdin.readline())
        attestation = sign_run(req)
    except SignerRefusal as exc:
        sys.stdout.write(json.dumps({"refused": str(exc)}) + "\n")
        return 3
    except (KeyError, TypeError, ValueError, OSError) as exc:
        sys.stdout.write(json.dumps({"refused": f"malformed signing request: {type(exc).__name__}"}) + "\n")
        return 3
    sys.stdout.write(json.dumps({"attestation": attestation}) + "\n")
    return 0


__all__ = ["SignerRefusal", "validate_blackbox_result", "recompute_base", "recompute_patch", "sign_run", "signer_main",
           "validate_oracle_result"]
