"""Black-box test contracts (F7 remediation): data-only protocol + trusted evaluator.

Why this exists
---------------
A pytest verdict is computed inside the interpreter that imports candidate
code, so candidate code can rewrite it (A1: hook wrapper via ``gc``; A5:
rebinding the reporter). No observer outside that interpreter can tell a
forged ``passed`` from a real one. The fix is to never let the candidate
interpreter compute or report a verdict at all.

Protocol
--------
* A contract case is DATA in the trusted base commit (``tests/contracts/*.json``,
  a protected path): ``module``/``callable`` to invoke, JSON ``args``/``kwargs``
  and an ``expect`` clause (``{"returns": <json>}`` or ``{"raises": "<Name>"}``).
* The expected outcome never leaves the trusted side: contracts are read from
  git objects by the oracle, removed from every tree a worker can see, and the
  trusted repository is hidden from the worker by an empty tmpfs mount.
* The worker (UID 65534, own namespaces) receives only
  ``{nonce, case_id, module, callable, args, kwargs}`` and may answer with
  exactly ONE record ``{nonce, case_id, kind, value | exc_type}``: an
  observation, not a verdict. There is no field for verdict, assertion status,
  test count or completion; any extra key makes the case UNKNOWN.
* The trusted oracle (a separate ``python -I`` interpreter that never imports
  candidate code) parses the record with a strict bounded parser and
  evaluates ``expect`` against the observation with typed equality. Test count
  and completion are the oracle's own: one worker per contract case and the
  oracle's own observation of that worker's termination.
* Signer and verifier re-run the same pure evaluation over the recorded
  observations against contracts each of them loads independently.

What a candidate can still do: produce the expected output for the given
input. At the black-box level that is indistinguishable from being correct
for that input (special-casing inputs is test overfitting, not verdict
forgery; see docs, residual risks).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from typing import Any, Iterable, Mapping

from .mutation import canonical_json

CONTRACT_SCHEMA = "aios.blackbox-contract/v1"
CONTRACT_DIR = "tests/contracts/"
BLACKBOX_COMMAND = ("aios-blackbox-contract", "v1")
WHITE_BOX_REASON = "WHITE_BOX_NOT_CONVERTIBLE"
MAX_CONTRACT_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 60 * 1024  # < pipe capacity: the oracle's stdin write never blocks
MAX_RESPONSE_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_CASES = 4096

_IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
_IDENT_RE = re.compile(_IDENT + r"\Z")
_MODULE_RE = re.compile(_IDENT + r"(?:\." + _IDENT + r"){0,15}\Z")
_CASE_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RESPONSE_KINDS = {"returned": {"value"}, "raised": {"exc_type"}, "unserializable": set()}


class ContractError(ValueError):
    """Contract or IPC data is not acceptable: the affected case is UNKNOWN."""


# --- strict, bounded JSON -----------------------------------------------------

def _reject_constant(name):
    raise ContractError(f"non-finite JSON constant {name}")


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ContractError("duplicate JSON object key")
        out[key] = value
    return out


def _check_depth(value, limit=MAX_JSON_DEPTH):
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > limit:
            raise ContractError("JSON nesting exceeds depth limit")
        if isinstance(item, dict):
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, depth + 1) for v in item)


def strict_loads(data: bytes, *, max_bytes: int) -> Any:
    """Parse untrusted JSON: size-bounded, UTF-8, no NaN/Infinity, no duplicate keys, bounded depth."""
    if not isinstance(data, (bytes, bytearray)):
        raise ContractError("JSON input must be bytes")
    if len(data) > max_bytes:
        raise ContractError("JSON input exceeds size limit")
    # Cheap pre-check so the recursive decoder never sees pathological nesting.
    depth = peak = 0
    for byte in data:
        if byte in (0x5B, 0x7B):
            depth += 1
            peak = max(peak, depth)
        elif byte in (0x5D, 0x7D):
            depth -= 1
    if peak > MAX_JSON_DEPTH + 2:  # brackets inside strings only make this conservative
        raise ContractError("JSON nesting exceeds depth limit")
    try:
        text = bytes(data).decode("utf-8")
        value = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_no_duplicates)
    except ContractError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ContractError(f"malformed JSON: {type(exc).__name__}") from exc
    _check_depth(value)
    return value


def strict_equal(a, b) -> bool:
    """Typed structural equality over JSON values (True != 1, 1 != 1.0, no custom __eq__)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(strict_equal(a[k], b[k]) for k in a)
    if a is None or isinstance(a, (bool, int, float, str)):
        return a == b
    return False


def _json_value(value) -> bool:
    if value is None or isinstance(value, (bool, int, str)):
        return True
    if isinstance(value, float):
        return value == value and value not in (float("inf"), float("-inf"))
    if isinstance(value, list):
        return all(_json_value(v) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _json_value(v) for k, v in value.items())
    return False


# --- contracts (trusted side only) -------------------------------------------

def validate_contract_document(path: str, doc) -> list[dict]:
    if not isinstance(doc, dict) or set(doc) != {"schema", "cases"} or doc["schema"] != CONTRACT_SCHEMA \
            or not isinstance(doc["cases"], list) or not doc["cases"]:
        raise ContractError(f"contract {path} schema mismatch")
    cases = []
    for case in doc["cases"]:
        if not isinstance(case, dict) or set(case) != {"id", "module", "callable", "args", "kwargs", "expect"}:
            raise ContractError(f"contract {path}: case schema mismatch")
        if not isinstance(case["id"], str) or not _CASE_ID_RE.fullmatch(case["id"]):
            raise ContractError(f"contract {path}: bad case id")
        if not isinstance(case["module"], str) or not _MODULE_RE.fullmatch(case["module"]) \
                or not isinstance(case["callable"], str) or not _IDENT_RE.fullmatch(case["callable"]):
            raise ContractError(f"contract {path}: bad target")
        if not isinstance(case["args"], list) or not isinstance(case["kwargs"], dict) \
                or not _json_value(case["args"]) or not _json_value(case["kwargs"]):
            raise ContractError(f"contract {path}: bad arguments")
        expect = case["expect"]
        if not isinstance(expect, dict) or len(expect) != 1:
            raise ContractError(f"contract {path}: bad expect clause")
        if "returns" in expect:
            if not _json_value(expect["returns"]):
                raise ContractError(f"contract {path}: bad expected value")
        elif "raises" in expect:
            if not isinstance(expect["raises"], str) or not _IDENT_RE.fullmatch(expect["raises"]):
                raise ContractError(f"contract {path}: bad expected exception")
        else:
            raise ContractError(f"contract {path}: bad expect clause")
        cases.append({**case, "case_id": f"{path}::{case['id']}"})
    return cases


def contract_digest(cases: Iterable[Mapping]) -> str:
    body = [{k: c[k] for k in ("case_id", "module", "callable", "args", "kwargs", "expect")}
            for c in sorted(cases, key=lambda c: c["case_id"])]
    return hashlib.sha256(canonical_json({"schema": CONTRACT_SCHEMA, "cases": body}).encode("utf-8")).hexdigest()


def is_contract_path(path: str) -> bool:
    return path.startswith(CONTRACT_DIR) and path.endswith(".json")


def is_white_box_test_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def _git(repo, *args) -> bytes:
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "HOME": os.devnull, "LANG": "C"}
    proc = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(repo), *args], env=env,
                          capture_output=True, check=False)
    if proc.returncode != 0:
        raise ContractError(f"git {args[0]} failed in trusted repository")
    return proc.stdout


def load_from_git(repo, base_sha: str) -> dict:
    """Independently load contracts and the white-box test inventory from git objects of ``base_sha``.

    Returns ``{"cases", "digest", "white_box"}``. Reads only git objects, never a working tree."""
    if not isinstance(base_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", base_sha):
        raise ContractError("base SHA is malformed")
    blobs = {}
    for entry in _git(repo, "ls-tree", "-r", "-z", "--full-tree", base_sha).split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind == b"blob":
            blobs[path.decode("utf-8")] = (mode.decode(), oid.decode())
    cases = []
    for path in sorted(p for p in blobs if is_contract_path(p)):
        mode, oid = blobs[path]
        if mode not in ("100644", "100755"):
            raise ContractError(f"contract {path} is not a regular file")
        doc = strict_loads(_git(repo, "cat-file", "blob", oid), max_bytes=MAX_CONTRACT_BYTES)
        cases.extend(validate_contract_document(path, doc))
    ids = [c["case_id"] for c in cases]
    if len(set(ids)) != len(ids) or len(ids) > MAX_CASES:
        raise ContractError("contract case ids are duplicated or too many")
    cases.sort(key=lambda c: c["case_id"])
    return {"cases": cases, "digest": contract_digest(cases),
            "white_box": sorted(p for p in blobs if is_white_box_test_path(p))}


# --- IPC (worker side is candidate-controlled) --------------------------------

def worker_request(case: Mapping, nonce: str) -> bytes:
    """The only data a worker receives. Contains no expected outcome."""
    data = (canonical_json({"nonce": nonce, "case_id": case["case_id"], "module": case["module"],
                            "callable": case["callable"], "args": case["args"],
                            "kwargs": case["kwargs"]}) + "\n").encode("utf-8")
    if len(data) > MAX_REQUEST_BYTES:
        raise ContractError("worker request exceeds size limit")
    return data


def parse_response(channel: bytes, *, nonce: str, case_id: str) -> dict:
    """Exactly one record bound to this worker's nonce and case. Returns the observation only."""
    if len(channel) > MAX_RESPONSE_BYTES:
        raise ContractError("worker response exceeds size limit")
    if not channel:
        raise ContractError("worker sent no response")
    if not channel.endswith(b"\n") or channel.count(b"\n") != 1:
        raise ContractError("worker response must be exactly one complete record")
    rec = strict_loads(channel[:-1], max_bytes=MAX_RESPONSE_BYTES)
    if not isinstance(rec, dict) or not {"nonce", "case_id", "kind"} <= set(rec):
        raise ContractError("worker response schema mismatch")
    if rec["nonce"] != nonce:
        raise ContractError("worker response bound to another nonce (replay or substitution)")
    if rec["case_id"] != case_id:
        raise ContractError("worker response is for another case (replay or substitution)")
    kind = rec["kind"]
    if kind not in _RESPONSE_KINDS or set(rec) != {"nonce", "case_id", "kind"} | _RESPONSE_KINDS[kind]:
        raise ContractError("worker response carries fields outside the observation schema")
    return validate_observation({k: v for k, v in rec.items() if k not in ("nonce", "case_id")})


def validate_observation(obs) -> dict:
    if not isinstance(obs, dict) or obs.get("kind") not in _RESPONSE_KINDS \
            or set(obs) != {"kind"} | _RESPONSE_KINDS[obs["kind"]]:
        raise ContractError("observation schema mismatch")
    if obs["kind"] == "returned" and not _json_value(obs["value"]):
        raise ContractError("observation value is not JSON data")
    if obs["kind"] == "raised" and (not isinstance(obs["exc_type"], str) or not _IDENT_RE.fullmatch(obs["exc_type"])):
        raise ContractError("observation exception type is malformed")
    _check_depth(obs)
    return dict(obs)


# --- trusted assertion evaluation --------------------------------------------

def evaluate_case(case: Mapping, observation: Mapping) -> str:
    """Pure trusted evaluation of ``expect`` against an observation: PASS or FAIL."""
    obs = validate_observation(observation)
    expect = case["expect"]
    if "returns" in expect:
        return "PASS" if obs["kind"] == "returned" and strict_equal(obs["value"], expect["returns"]) else "FAIL"
    return "PASS" if obs["kind"] == "raised" and obs["exc_type"] == expect["raises"] else "FAIL"


def reevaluate(contracts: Mapping, evidence) -> list[str]:
    """Re-evaluate recorded observations against independently loaded contracts. Raises on mismatch."""
    if not isinstance(evidence, Mapping) or set(evidence) != {"contract_digest", "cases"} \
            or not isinstance(evidence["cases"], list):
        raise ContractError("black-box evidence schema mismatch")
    if evidence["contract_digest"] != contracts["digest"] or contracts["digest"] != contract_digest(contracts["cases"]):
        raise ContractError("black-box evidence is bound to other contracts")
    expected_ids = [c["case_id"] for c in contracts["cases"]]
    got = evidence["cases"]
    if [e.get("case_id") if isinstance(e, Mapping) else None for e in got] != expected_ids or not expected_ids:
        raise ContractError("black-box evidence does not cover exactly the contract cases")
    verdicts = []
    for case, entry in zip(contracts["cases"], got):
        if set(entry) != {"case_id", "observation"}:
            raise ContractError("black-box evidence entry schema mismatch")
        verdicts.append(evaluate_case(case, entry["observation"]))
    return verdicts


# Runs inside the worker (candidate-controlled). It only relays an observation.
WORKER_STUB_SOURCE = '''"""AIOS black-box worker stub (runner-owned; python -I)."""
import importlib, json, os, sys
_CH = os.dup(1)                       # response channel = oracle's stdout pipe
os.dup2(2, 1)
sys.stdout = sys.stderr
_REQ = json.loads(sys.stdin.readline())
sys.stdin.close()
os.close(0)
sys.path.append(sys.argv[1])          # candidate tree AFTER stdlib (python -I: no cwd, no user site)


def _send(rec):
    rec["nonce"] = _REQ["nonce"]
    rec["case_id"] = _REQ["case_id"]
    os.write(_CH, (json.dumps(rec, sort_keys=True, allow_nan=False) + "\\n").encode("utf-8"))


try:
    _fn = getattr(importlib.import_module(_REQ["module"]), _REQ["callable"])
    _value = _fn(*_REQ["args"], **_REQ["kwargs"])
except BaseException as _exc:  # noqa: B902 - SystemExit/KeyboardInterrupt are observations too
    _send({"kind": "raised", "exc_type": type(_exc).__name__})
else:
    try:
        json.dumps(_value, allow_nan=False)
        _ok = True
    except Exception:
        _ok = False
    _send({"kind": "returned", "value": _value} if _ok else {"kind": "unserializable"})
os._exit(0)
'''
WORKER_STUB = "aios_blackbox_worker_stub.py"


__all__ = ["BLACKBOX_COMMAND", "CONTRACT_DIR", "CONTRACT_SCHEMA", "ContractError", "MAX_RESPONSE_BYTES",
           "WHITE_BOX_REASON", "WORKER_STUB", "WORKER_STUB_SOURCE", "contract_digest", "evaluate_case",
           "is_contract_path", "is_white_box_test_path", "load_from_git", "parse_response", "reevaluate",
           "strict_equal", "strict_loads", "validate_contract_document", "validate_observation",
           "worker_request"]
