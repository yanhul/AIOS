"""L6 bounded independent review result contract; never an effect or publish grant."""
import hashlib
import json
from core.vnext_authority import Denied,digest,exact,hex_digest,identifier,integer
from core.vnext_migration import decode

ORCHESTRA_COMMIT="777e41dd52edbf01456f7438d4d7dbb56ad7b375"
ORCHESTRA_TREE="a023a30dae01b58da8a3f187a2ce7216a11941e0"
ORACLE_DIGEST="4f0c9601cb227be23392558513f65460685ec9a58f87b1622bb3396493cfe2eb"
MAX_SUITE=24*1024
MAX_CASES=32
ORACLE_RUN_MODE="one-shot-oracle-v1"


def _pairs(pairs):
    obj={}
    for k,v in pairs:
        if k in obj:raise Denied("duplicate suite key")
        obj[k]=v
    return obj


def _constant(_):
    raise Denied("nonfinite suite")


def suite_cases(raw):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_SUITE:
        raise Denied("invalid review suite size")
    try:doc=json.loads(raw.decode("utf-8"),object_pairs_hook=_pairs,parse_constant=_constant)
    except (ValueError,UnicodeError,RecursionError) as exc:raise Denied("invalid review suite") from exc
    exact(doc,"cases")
    cases=doc["cases"]
    if type(cases) is not list or not 1<=len(cases)<=MAX_CASES:
        raise Denied("bounded nonempty review cases required")
    seen=set()
    for c in cases:
        exact(c,"id argv expected_stdout timeout_s")
        identifier(c["id"])
        if c["id"] in seen:raise Denied("duplicate review case")
        seen.add(c["id"])
        argv=c["argv"]
        if type(argv) is not list or not 1<=len(argv)<=32 or any(
                type(x) is not str or "\0" in x or len(x.encode())>16000 for x in argv):
            raise Denied("invalid review argv")
        if not argv[0].startswith(("/usr/bin/","/usr/local/bin/","/bin/")):
            raise Denied("review executable not from system image")
        if type(c["expected_stdout"]) is not str or len(c["expected_stdout"].encode())>16384:
            raise Denied("invalid expected output")
        integer(c["timeout_s"],1)
        if c["timeout_s"]>120:raise Denied("review case timeout exceeds budget")
    return cases


def runner_manifest(r):
    exact(r,"orchestra_commit orchestra_tree oracle_sha256 dependency_inventory_sha256 adapter_sha256 python_sha256")
    if (r["orchestra_commit"],r["orchestra_tree"],r["oracle_sha256"])!=(ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST):
        raise Denied("unsupported review verifier identity")
    for k in ("dependency_inventory_sha256","adapter_sha256","python_sha256"):hex_digest(r[k])
    return r


def validate_decision(b,plan,observed):
    run_mode=plan.get("execution_mode")==ORACLE_RUN_MODE
    # The legacy pinned verifier produces the same preliminary body. The
    # kernel, not the pure case checker, mandates admission for an accepted
    # one-shot decision. This preserves historical runner byte identity.
    has_admission=run_mode and type(b) is dict and "run_admission" in b
    exact(b,"store plan observation base_commit candidate_commit candidate_tree suite runner evidence_id report_sha256 snapshot_sha256 source_read_only source_unchanged cases verdict"+(" run_admission" if has_admission else ""))
    if has_admission:hex_digest(b["run_admission"])
    obs=observed["observation"]
    for k in ("store","plan","observation","report_sha256","snapshot_sha256"):hex_digest(b[k])
    identifier(b["evidence_id"])
    if (b["store"],b["plan"],b["observation"],b["base_commit"],b["candidate_commit"],b["candidate_tree"])!=(
            plan["store"],digest(plan),observed["proof"],obs["base_commit"],obs["candidate_commit"],obs["candidate_tree"]):
        raise Denied("review decision subject mismatch")
    try:raw=decode(b["suite"],MAX_SUITE)
    except ValueError as exc:raise Denied("invalid review suite encoding") from exc
    cases=suite_cases(raw)
    if hashlib.sha256(raw).hexdigest()!=plan["suite"] or digest(runner_manifest(b["runner"]))!=plan["runner"]:
        raise Denied("review suite or runner differs from signed plan")
    if b["source_read_only"] is not True or b["source_unchanged"] is not True:
        raise Denied("unproven immutable source")
    results=b["cases"]
    if type(results) is not list or len(results)!=len(cases):
        raise Denied("incomplete review result inventory")
    passed=True
    for c,r in zip(cases,results):
        exact(r,"id exit stdout_sha256 sandboxed")
        if r["id"]!=c["id"] or r["sandboxed"] is not True:
            raise Denied("wrong case identity or isolation")
        integer(r["exit"])
        if r["exit"]>255 or r["exit"]==77:
            raise Denied("unknown or skipped case")
        hex_digest(r["stdout_sha256"])
        passed &= r["exit"]==0 and r["stdout_sha256"]==hashlib.sha256(c["expected_stdout"].encode()).hexdigest()
    verdict="PASS" if passed else "FAIL"
    if b["verdict"]!=verdict:raise Denied("false review verdict")
    return verdict
