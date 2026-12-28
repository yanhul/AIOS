"""L6 immutable fixture oracle decision contract. No candidate execution."""
import hashlib
import json
import re


def hash_bytes(data: bytes):
    return hashlib.sha256(data).hexdigest()


def hash_json(value):
    return hash_bytes(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                                 allow_nan=False).encode())


def artifact_tree(data):
    # Content-tree identity for the one-file synthetic artifact, not a Git SHA.
    return hash_json([{"path":"candidate.py","sha256":hash_bytes(data),"bytes":len(data)}])


def _sha(s):
    return type(s) is str and re.fullmatch("[0-9a-f]{64}",s) is not None


def validate_suite(suite):
    if type(suite) is not dict or set(suite)!={"version","cases"} or suite["version"]!="fixture-v1":
        raise ValueError("invalid trusted suite")
    cases=suite["cases"]
    if type(cases) is not list or not 1<=len(cases)<=32:
        raise ValueError("empty or oversized trusted suite")
    seen=set()
    for case in cases:
        if type(case) is not dict or set(case)!={"id","input","expected"}:
            raise ValueError("invalid case")
        cid=case["id"]
        if type(cid) is not str or not re.fullmatch("[a-zA-Z0-9_.-]{1,64}",cid) or cid in seen:
            raise ValueError("duplicate or invalid test id")
        seen.add(cid)
        if type(case["input"]) is not str or len(case["input"].encode())>1024 or not _sha(case["expected"]):
            raise ValueError("invalid test fixture")
    return cases


def check_decision(decision,tree,suite_digest,runner_digest):
    if decision["tree"]!=tree or hash_json(decision["suite"])!=suite_digest or hash_json(decision["runner"])!=runner_digest:
        raise ValueError("wrong artifact tree, suite, or runner")
    cases=validate_suite(decision["suite"])
    results=decision["results"]
    if type(results) is not list or len(results)!=len(cases):
        raise ValueError("missing test inventory")
    passed=True
    for case,result in zip(cases,results):
        if type(result) is not dict or set(result)!={"id","exit","stdout","stderr","status"} or result["id"]!=case["id"]:
            raise ValueError("wrong case result")
        if result["status"] not in ("COMPLETED","TIMEOUT"):
            raise ValueError("unsupported or skipped test outcome")
        if result["status"]=="COMPLETED":
            if type(result["exit"]) is not int or not _sha(result["stdout"]) or not _sha(result["stderr"]):
                raise ValueError("malformed process observation")
            passed &= result["exit"]==0 and result["stdout"]==case["expected"]
        else:
            if any(result[k] is not None for k in ("exit","stdout","stderr")):
                raise ValueError("invalid timeout observation")
            passed=False
    actual="PASS" if passed else "FAIL"
    if decision["result"]!=actual:
        raise ValueError("false oracle verdict")
    return actual
