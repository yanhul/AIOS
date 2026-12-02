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


# --- test inventory (F7-AUDIT-03) ---------------------------------------------
#
# The verifier derives the base commit's test inventory itself, statically, from
# git blobs (``ast``; no code is imported or executed), and requires the
# committed manifest ``tests/contracts/INVENTORY.json`` to account for exactly
# that set: every test id once, each with a classification. Missing, extra or
# duplicated ids, unknown classes, dangling or unaccounted contract cases, and a
# manifest bound to other contracts are all ContractError (UNKNOWN).

INVENTORY_PATH = CONTRACT_DIR + "INVENTORY.json"
INVENTORY_SCHEMA = "aios.test-inventory/v2"
TEST_CLASSES = ("BLACK_BOX_CONVERTIBLE", "WHITE_BOX_NOT_CONVERTIBLE", "SECURITY_CRITICAL",
                "NOT_REQUIRED_WITH_JUSTIFICATION")
MAX_TEST_SOURCE_BYTES = 4 * 1024 * 1024


# pytest hooks that add, remove, rename or re-parametrize collected items. Their presence in a test
# module or a conftest makes the runtime collection differ from what ``ast`` can derive.
COLLECTION_HOOKS = frozenset({
    "pytest_generate_tests", "pytest_collection_modifyitems", "pytest_pycollect_makeitem",
    "pytest_pycollect_makemodule", "pytest_collect_file", "pytest_collect_directory", "pytest_ignore_collect",
    "pytest_collection", "pytest_make_collect_report", "pytest_itemcollected", "pytest_collectreport",
    "pytest_deselected", "pytest_configure", "pytest_addoption", "pytest_load_initial_conftests",
    "pytest_plugin_registered", "pytest_sessionstart", "pytest_runtest_protocol"})
COLLECTION_NAMES = frozenset({"pytest_plugins", "collect_ignore", "collect_ignore_glob"})
_DYNAMIC_CALLS = frozenset({"globals", "locals", "vars", "setattr", "exec", "eval", "__import__"})
_PYTEST_CONFIG_FILES = frozenset({"pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "tox.ini",
                                  "setup.cfg", "pyproject.toml"})
_COLLECTION_CONFIG_KEYS = ("python_files", "python_classes", "python_functions", "addopts", "testpaths",
                           "norecursedirs", "confcutdir", "required_plugins", "pytest_plugins", "-p ")


def is_collection_config_path(path: str) -> bool:
    """Files that can change what pytest collects: every conftest.py, root pytest configuration."""
    return path.rsplit("/", 1)[-1] == "conftest.py" or path in _PYTEST_CONFIG_FILES


def check_collection_config(path: str, source: bytes) -> None:
    """F7-RT-03: fail closed if a conftest / pytest config can make runtime collection differ
    from the static inventory (collection hooks, plugins, collection options)."""
    import ast
    if len(source) > MAX_TEST_SOURCE_BYTES:
        raise ContractError(f"collection configuration {path} exceeds size limit")
    if path.rsplit("/", 1)[-1] == "conftest.py":
        try:
            tree = ast.parse(source, filename=path)
        except (SyntaxError, ValueError) as exc:
            raise ContractError(f"conftest {path} cannot be parsed statically") from exc
        _reject_collection_hooks(path, tree)
        return
    text = source.decode("utf-8", "replace")
    if path != "setup.cfg" or "[tool:pytest]" in text:
        if path in ("pyproject.toml",) and "[tool.pytest" not in text:
            return
        if path in ("tox.ini",) and "[pytest]" not in text:
            return
        hits = [k.strip() for k in _COLLECTION_CONFIG_KEYS if k in text]
        if hits:
            raise ContractError(f"pytest configuration {path} changes collection ({hits}); the static test "
                                "inventory cannot account for it: UNKNOWN")


def _reject_collection_hooks(path, tree) -> None:
    import ast
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in COLLECTION_HOOKS:
            raise ContractError(f"{path} defines collection hook {node.name}; runtime collection differs "
                                "from the static inventory: UNKNOWN")
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets = [node.target]
        for t in targets:
            if isinstance(t, ast.Name) and t.id in COLLECTION_NAMES:
                raise ContractError(f"{path} sets {t.id}; runtime collection differs from the static "
                                    "inventory: UNKNOWN")


def _unittest_names(tree) -> set:
    """Names bound to unittest.TestCase-like classes by imports in this module."""
    import ast
    names = {"TestCase", "IsolatedAsyncioTestCase"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "unittest":
            for a in node.names:
                if a.name in ("TestCase", "IsolatedAsyncioTestCase", "FunctionTestCase"):
                    names.add(a.asname or a.name)
    return names


def _base_name(b):
    import ast
    if isinstance(b, ast.Attribute):
        return b.attr
    if isinstance(b, ast.Name):
        return b.id
    return None


def _is_test_class(node, unittest_bases=frozenset({"TestCase", "IsolatedAsyncioTestCase"})) -> bool:
    import ast
    if not isinstance(node, ast.ClassDef):
        return False
    bases = {_base_name(b) for b in node.bases}
    if bases & set(unittest_bases):
        return True
    if not node.name.startswith("Test"):
        return False
    # pytest does not collect Test* classes that define __init__.
    return not any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__init__" for n in node.body)


def _testlike(name: str) -> bool:
    return name.startswith("test") or name.startswith("Test")


def static_test_ids(path: str, source: bytes) -> list[str]:
    """pytest-default test ids of one file, derived statically (no import, no execution).

    ``path::func`` / ``path::Class::method`` (parametrization ids are not expanded:
    a parametrized function is one inventory entry).

    F7-RT-03: fail closed (ContractError) on every construct for which the static
    derivation can differ from pytest's runtime collection: test definitions inside
    module/class-level compound statements, assignments to test names, dynamic namespace
    writes (``globals()``, ``setattr``, ``exec`` ...), collection hooks, and classes that
    may be unittest TestCases through a base this module cannot resolve."""
    import ast
    if len(source) > MAX_TEST_SOURCE_BYTES:
        raise ContractError(f"test file {path} exceeds size limit")
    try:
        tree = ast.parse(source, filename=path)
    except (SyntaxError, ValueError) as exc:
        raise ContractError(f"test file {path} cannot be parsed statically") from exc
    _reject_collection_hooks(path, tree)
    found = []

    def dynamic(msg):
        raise ContractError(f"test file {path}: {msg}; the static test inventory cannot account for it: UNKNOWN")

    def is_main_guard(node):
        return (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__")

    def scan_scope(body, where):
        for item in body:
            if isinstance(item, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                for t in targets:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name) and _testlike(n.id):
                            dynamic(f"{where} assigns test name {n.id}")
            if isinstance(item, (ast.Import, ast.ImportFrom)):
                for a in item.names:
                    if _testlike((a.asname or a.name).split(".")[-1]):
                        dynamic(f"{where} imports a test-named object {a.asname or a.name}")
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for n in ast.walk(item):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in _DYNAMIC_CALLS:
                        dynamic(f"{where} calls {n.func.id}() outside a function")
            if isinstance(item, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try,
                                 getattr(ast, "TryStar", ast.Try), getattr(ast, "Match", ast.If))) \
                    and not is_main_guard(item):
                for n in ast.walk(item):
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and _testlike(n.name):
                        dynamic(f"{where} defines {n.name} conditionally")

    module_classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    unittest_bases = set(_unittest_names(tree))
    changed = True
    while changed:  # local subclasses of TestCase are TestCases (pytest collects them by inheritance)
        changed = False
        for name, cls in module_classes.items():
            if name not in unittest_bases and {_base_name(b) for b in cls.bases} & unittest_bases:
                unittest_bases.add(name)
                changed = True

    def check_class(node):
        if _is_test_class(node, unittest_bases):
            return True
        has_tests = any(isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) and i.name.startswith("test")
                        for i in node.body)
        unresolved = [b for b in node.bases if _base_name(b) not in (None, "object")
                      and _base_name(b) not in module_classes]
        if has_tests and (unresolved or any(_base_name(b) is None for b in node.bases)):
            dynamic(f"class {node.name} has test methods and a base this module cannot resolve "
                    "(possible unittest.TestCase)")
        return False

    def defines_tests(cls, seen=()):
        if cls.name in seen:
            return True
        if any(isinstance(i, (ast.FunctionDef, ast.AsyncFunctionDef)) and i.name.startswith("test") for i in cls.body):
            return True
        return any(defines_tests(module_classes[b], seen + (cls.name,))
                   for b in (_base_name(x) for x in cls.bases) if b in module_classes)

    def walk_class(node, prefix):
        for b in node.bases:  # F7-03: pytest also collects test methods inherited from a local class
            if _base_name(b) in module_classes and module_classes[_base_name(b)] is not node \
                    and defines_tests(module_classes[_base_name(b)]):
                dynamic(f"class {node.name} inherits test methods from {_base_name(b)}")
        scan_scope(node.body, f"class {node.name}")
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                found.append((f"{prefix}::{item.name}", item.lineno))
            elif isinstance(item, ast.ClassDef) and check_class(item):
                walk_class(item, f"{prefix}::{item.name}")

    scan_scope(tree.body, "module")
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            found.append((f"{path}::{node.name}", node.lineno))
        elif isinstance(node, ast.ClassDef) and check_class(node):
            walk_class(node, f"{path}::{node.name}")
    # A redefinition shadows the earlier test at import time: pytest never runs it. It is not
    # dropped silently; it gets its own explicit id so the manifest must account for it.
    last = {tid: line for tid, line in found}
    return [tid if last[tid] == line else f"{tid}[SHADOWED@L{line}]" for tid, line in found]


# --- case-level inventory (F7-03) ----------------------------------------------
#
# Every runtime node, including each parametrized case, is derived by the verifier from the base
# commit's git blobs (core.static_case_ids; ast only). The manifest must repeat exactly that: per test
# the source digest, the case status, the reason for UNKNOWN and every case with its classification.
# A manifest is never a source of cases; UNKNOWN cases are returned so callers can refuse them.

CASE_STATUSES = ("STATIC_VERIFIED", "UNKNOWN", "NOT_COLLECTED_SHADOWED")
COLLECTION_METHOD = "STATIC_AST_FROM_TRUSTED_BASE_GIT_BLOBS"


def _pytest_config_present(files: Mapping[str, bytes]) -> list[str]:
    out = []
    for path in sorted(p for p in files if p in _PYTEST_CONFIG_FILES):
        text = files[path].decode("utf-8", "replace")
        if path in ("pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml") or "[pytest]" in text \
                or "[tool:pytest]" in text or "[tool.pytest" in text:
            out.append(path)
    return out


def collection_config_digest(files: Mapping[str, bytes]) -> str:
    """Digest of every file that can change pytest collection (conftests, root pytest config)."""
    entries = sorted([p, hashlib.sha256(files[p]).hexdigest()] for p in files if is_collection_config_path(p))
    return hashlib.sha256(canonical_json({"collection_config": entries}).encode("utf-8")).hexdigest()


def derive_case_inventory(files: Mapping[str, bytes], static_ids: list[str]) -> dict:
    """Verifier-owned case inventory: {"tests": {id: {...}}, "collection": {...}, "digest": ...}."""
    import ast
    from . import static_case_ids as sc
    config = _pytest_config_present(files)
    param_conftests = []
    for path in sorted(p for p in files if p.rsplit("/", 1)[-1] == "conftest.py"):
        try:
            if sc.has_param_fixture(ast.parse(files[path], filename=path)):
                param_conftests.append(path.rsplit("/", 1)[0] + "/" if "/" in path else "")
        except (SyntaxError, ValueError):
            param_conftests.append(path.rsplit("/", 1)[0] + "/" if "/" in path else "")
    by_path: dict = {}
    for tid in static_ids:
        by_path.setdefault(tid.split("::", 1)[0], []).append(tid)
    tests = {}
    for path, ids in sorted(by_path.items()):
        scope = None
        if config:
            scope = f"pytest configuration {config} can change id generation"
        elif any(path.startswith(d) for d in param_conftests):
            scope = "a conftest above this file defines a parametrized fixture"
        derived = sc.static_test_cases(path, files[path], ids, scope_reason=scope)
        source_sha256 = hashlib.sha256(files[path]).hexdigest()
        for tid in ids:
            status, reason, case_ids = derived[tid]
            tests[tid] = {"source_sha256": source_sha256, "case_status": status, "unknown_reason": reason,
                          "cases": [{"case_id": c, "node_id": sc.node_id(tid, c)} for c in case_ids]}
    nodes = sorted(c["node_id"] for t in tests.values() for c in t["cases"])
    if len(set(nodes)) != len(nodes):
        raise ContractError("derived case inventory has duplicate node ids")
    unknown = sorted([tid, t["unknown_reason"]] for tid, t in tests.items() if t["case_status"] == "UNKNOWN")
    collection = {"method": COLLECTION_METHOD, "algorithm": sc.CASE_ALGORITHM, "executes_code": False,
                  "collection_config_digest": collection_config_digest(files)}
    digest = hashlib.sha256(canonical_json({"schema": INVENTORY_SCHEMA, "collection": collection, "nodes": nodes,
                                            "unknown": unknown}).encode("utf-8")).hexdigest()
    return {"tests": tests, "collection": collection, "digest": digest, "nodes": nodes,
            "unknown": [t for t, _ in unknown]}


def with_case_inventory(manifest: Mapping, files: Mapping[str, bytes]) -> dict:
    """Builder helper: add the case fields to a manifest. The verifier never trusts what this writes;
    it recomputes every field with ``derive_case_inventory`` and requires equality."""
    out = dict(manifest)
    ids = [e["id"] for e in out["tests"]]
    derived = derive_case_inventory(files, sorted(ids))
    tests = []
    for e in out["tests"]:
        d = derived["tests"][e["id"]]
        tests.append({**e, "source_sha256": d["source_sha256"], "case_status": d["case_status"],
                      "unknown_reason": d["unknown_reason"],
                      "cases": [{**c, "class": e["class"]} for c in d["cases"]]})
    out.update({"schema": INVENTORY_SCHEMA, "tests": tests, "collection": derived["collection"],
                "case_inventory_digest": derived["digest"]})
    return out


def test_inventory_digest(ids) -> str:
    return hashlib.sha256(canonical_json({"schema": INVENTORY_SCHEMA, "tests": sorted(ids)}).encode("utf-8")).hexdigest()


def verify_inventory(manifest, static_ids: list[str], cases: list[dict], derived: Mapping | None = None) -> dict:
    """Check the committed manifest against the independently derived inventory, case inventory and
    contracts. ``derived`` is ``derive_case_inventory`` of the same trusted blobs (required)."""
    if derived is None:
        raise ContractError("case inventory was not derived by the verifier")
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "inventory_digest", "contract_digest",
                                                          "standalone_contracts", "tests", "collection",
                                                          "case_inventory_digest"} \
            or manifest["schema"] != INVENTORY_SCHEMA or not isinstance(manifest["tests"], list) \
            or not isinstance(manifest["standalone_contracts"], list):
        raise ContractError("test inventory manifest schema mismatch")
    case_ids = {c["case_id"] for c in cases}
    if manifest["contract_digest"] != contract_digest(cases):
        raise ContractError("test inventory manifest is bound to other contracts")
    entries, seen = {}, set()
    for entry in manifest["tests"]:
        if not isinstance(entry, dict) or set(entry) != {"id", "class", "security_critical", "contracts",
                                                         "justification", "source_sha256", "case_status",
                                                         "unknown_reason", "cases"}:
            raise ContractError("test inventory entry schema mismatch")
        tid, cls = entry["id"], entry["class"]
        if not isinstance(tid, str) or tid in entries:
            raise ContractError(f"test inventory entry duplicated or malformed: {tid!r}")
        if cls not in TEST_CLASSES or not isinstance(entry["security_critical"], bool) \
                or not isinstance(entry["contracts"], list) or not isinstance(entry["justification"], str) \
                or not entry["justification"].strip():
            raise ContractError(f"test inventory entry {tid} is not explicitly classified and justified")
        if cls == "SECURITY_CRITICAL" and not entry["security_critical"]:
            raise ContractError(f"test inventory entry {tid}: SECURITY_CRITICAL must be security_critical")
        if cls == "BLACK_BOX_CONVERTIBLE":
            if not entry["contracts"] or not set(entry["contracts"]) <= case_ids \
                    or len(set(entry["contracts"])) != len(entry["contracts"]):
                raise ContractError(f"test inventory entry {tid} references missing or duplicated contracts")
            seen.update(entry["contracts"])
        elif entry["contracts"]:
            raise ContractError(f"test inventory entry {tid} is not converted but references contracts")
        entries[tid] = entry
    if set(entries) != set(static_ids):
        missing, extra = sorted(set(static_ids) - set(entries)), sorted(set(entries) - set(static_ids))
        raise ContractError(f"test inventory does not account for exactly the base tests "
                            f"(unaccounted: {missing[:5]}{'...' if len(missing) > 5 else ''}, "
                            f"not in base: {extra[:5]}{'...' if len(extra) > 5 else ''})")
    standalone = manifest["standalone_contracts"]
    if len(set(standalone)) != len(standalone) or not set(standalone) <= case_ids or set(standalone) & seen:
        raise ContractError("standalone contract list is malformed or overlaps converted tests")
    if seen | set(standalone) != case_ids:
        raise ContractError("contract cases exist that no inventory entry accounts for")
    digest = test_inventory_digest(static_ids)
    if manifest["inventory_digest"] != digest:
        raise ContractError("test inventory digest does not match the independently derived inventory")
    # F7-03: every case field must equal the verifier's own derivation from the trusted blobs.
    if manifest["collection"] != derived["collection"]:
        raise ContractError("test inventory collection provenance differs from the verifier's derivation")
    seen_nodes = set()
    for tid, entry in entries.items():
        d = derived["tests"].get(tid)
        if d is None:
            raise ContractError(f"test inventory entry {tid} has no derived cases")
        if entry["source_sha256"] != d["source_sha256"]:
            raise ContractError(f"test inventory entry {tid} is bound to another source")
        if entry["case_status"] not in CASE_STATUSES or entry["case_status"] != d["case_status"] \
                or entry["unknown_reason"] != d["unknown_reason"]:
            raise ContractError(f"test inventory entry {tid} case status differs from the verifier's derivation")
        if not isinstance(entry["cases"], list) or any(
                not isinstance(c, dict) or set(c) != {"case_id", "node_id", "class"} for c in entry["cases"]):
            raise ContractError(f"test inventory entry {tid} case schema mismatch")
        if any(c["class"] != entry["class"] for c in entry["cases"]):
            raise ContractError(f"test inventory entry {tid}: a case is classified differently from its test")
        got = [{"case_id": c["case_id"], "node_id": c["node_id"]} for c in entry["cases"]]
        if got != d["cases"]:
            raise ContractError(f"test inventory entry {tid} cases differ from the verifier's derivation")
        for c in got:
            if c["node_id"] in seen_nodes:
                raise ContractError(f"test inventory node id duplicated: {c['node_id']}")
            seen_nodes.add(c["node_id"])
    if sorted(seen_nodes) != derived["nodes"]:
        raise ContractError("test inventory nodes differ from the verifier's derivation")
    if manifest["case_inventory_digest"] != derived["digest"]:
        raise ContractError("case inventory digest does not match the independently derived case inventory")
    unknown = sorted(t for t, e in entries.items() if e["class"] in ("WHITE_BOX_NOT_CONVERTIBLE", "SECURITY_CRITICAL"))
    counts = {c: sum(1 for e in entries.values() if e["class"] == c) for c in TEST_CLASSES}
    counts["security_critical"] = sum(1 for e in entries.values() if e["security_critical"])
    counts["security_critical_unconverted"] = sum(
        1 for e in entries.values() if e["security_critical"] and e["class"] != "BLACK_BOX_CONVERTIBLE")
    counts["runtime_nodes_static_verified"] = len(derived["nodes"])
    counts["tests_with_unknown_cases"] = len(derived["unknown"])
    return {"digest": digest, "count": len(static_ids), "counts": counts, "unknown_tests": unknown,
            "unknown_cases": list(derived["unknown"]), "case_inventory_digest": derived["digest"],
            "manifest_sha256": hashlib.sha256(canonical_json(manifest).encode("utf-8")).hexdigest()}


def _git(repo, *args) -> bytes:
    # F7-RT-04: refs/replace/* would substitute other objects for the base commit/tree/blobs
    # while the SHA stays the same; the trusted view must be the content-addressed objects only.
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "HOME": os.devnull, "LANG": "C", "GIT_NO_REPLACE_OBJECTS": "1"}
    proc = subprocess.run(["git", "--no-replace-objects", "-c", "safe.directory=*", "-C", str(repo), *args], env=env,
                          capture_output=True, check=False)
    if proc.returncode != 0:
        raise ContractError(f"git {args[0]} failed in trusted repository")
    return proc.stdout


def load_tree(files: Mapping[str, bytes]) -> dict:
    """Contracts + independently derived inventory from a mapping path -> blob bytes (no working tree)."""
    cases = []
    for path in sorted(p for p in files if is_contract_path(p) and p != INVENTORY_PATH):
        doc = strict_loads(files[path], max_bytes=MAX_CONTRACT_BYTES)
        cases.extend(validate_contract_document(path, doc))
    ids = [c["case_id"] for c in cases]
    if len(set(ids)) != len(ids) or len(ids) > MAX_CASES:
        raise ContractError("contract case ids are duplicated or too many")
    cases.sort(key=lambda c: c["case_id"])
    for path in sorted(p for p in files if is_collection_config_path(p)):
        check_collection_config(path, files[path])  # F7-RT-03
    white_box = sorted(p for p in files if is_white_box_test_path(p))
    static_ids = sorted(t for p in white_box for t in static_test_ids(p, files[p]))
    if INVENTORY_PATH not in files:
        raise ContractError("base commit has no test inventory manifest; tests are unaccounted")
    manifest = strict_loads(files[INVENTORY_PATH], max_bytes=16 * MAX_CONTRACT_BYTES)
    inventory = verify_inventory(manifest, static_ids, cases, derive_case_inventory(files, static_ids))
    return {"cases": cases, "digest": contract_digest(cases), "white_box": white_box, "inventory": inventory}


def load_from_git(repo, base_sha: str) -> dict:
    """Independently load contracts and the test inventory from git objects of ``base_sha``.

    Returns ``{"cases", "digest", "white_box", "inventory", "base_tree"}``. Reads only git
    objects (content-addressed), never a working tree."""
    if not isinstance(base_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", base_sha):
        raise ContractError("base SHA is malformed")
    if _git(repo, "rev-parse", "--verify", "--end-of-options", base_sha + "^{commit}").strip().decode() != base_sha:
        raise ContractError("base SHA is not a commit of the trusted repository")
    base_tree = _git(repo, "rev-parse", "--verify", "--end-of-options", base_sha + "^{tree}").strip().decode()
    blobs = {}
    for entry in _git(repo, "ls-tree", "-r", "-z", "--full-tree", base_sha).split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind == b"blob":
            blobs[path.decode("utf-8")] = (mode.decode(), oid.decode())
    wanted = sorted(p for p in blobs if is_contract_path(p) or is_white_box_test_path(p)
                    or is_collection_config_path(p))
    files = {}
    for path in wanted:
        mode, oid = blobs[path]
        if is_contract_path(path) and mode not in ("100644", "100755"):
            raise ContractError(f"contract {path} is not a regular file")
        files[path] = _git(repo, "cat-file", "blob", oid)
    out = load_tree(files)
    out["base_tree"] = base_tree
    return out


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
           "worker_request", "INVENTORY_PATH", "INVENTORY_SCHEMA", "TEST_CLASSES", "load_tree",
           "static_test_ids", "test_inventory_digest", "verify_inventory"]
