#!/usr/bin/env python3
"""F7 runtime inventory audit: compare pytest runtime collection with tests/contracts/INVENTORY.json.

Runs ``pytest --collect-only -q`` in a subprocess (real collection, conftest + plugins active),
then classifies every difference. Exit 0 only if every runtime node id maps to exactly one
inventory entry and every inventory entry is either collected or explicitly SHADOWED.
"""
from __future__ import annotations

import hashlib, json, os, re, subprocess, sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def collect(root: Path) -> tuple[list[str], str, int]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                       cwd=root, capture_output=True, text=True, env=env)
    ids = [l.strip() for l in p.stdout.splitlines() if "::" in l and not l.startswith(" ")]
    return ids, p.stdout + p.stderr, p.returncode


def base_id(nodeid: str) -> str:
    return re.sub(r"\[.*\]$", "", nodeid)


def audit(root: Path) -> dict:
    inv = json.loads((root / "tests/contracts/INVENTORY.json").read_text())
    static = {e["id"]: e for e in inv["tests"]}
    runtime, out, rc = collect(root)
    errors = [l for l in out.splitlines() if l.startswith("ERROR") or "errors during collection" in l]
    by_base = defaultdict(list)
    for nid in runtime:
        by_base[base_id(nid)].append(nid)
    shadowed = sorted(t for t in static if "[SHADOWED@" in t)
    static_live = {t for t in static if "[SHADOWED@" not in t}
    static_not_collected = sorted(static_live - set(by_base))
    runtime_not_in_inventory = sorted(b for b in by_base if b not in static)
    param = {b: v for b, v in by_base.items() if any("[" in x for x in v)}
    param_unmapped = {b: v for b, v in param.items() if b in static and not static[b]["contracts"]}
    dyn = {}  # runtime ids whose base is absent from inventory: dynamic / plugin / non-AST definitions
    for b in runtime_not_in_inventory:
        f = b.split("::")[0]
        dyn[b] = {"file_in_inventory": any(t.startswith(f + "::") for t in static), "nodes": by_base[b]}
    return {
        "schema": "aios.f7-runtime-inventory-audit/v1",
        "inventory_sha256": hashlib.sha256((root / "tests/contracts/INVENTORY.json").read_bytes()).hexdigest(),
        "collect_command": "python3 -m pytest --collect-only -q -p no:cacheprovider",
        "collect_exit_code": rc,
        "collection_errors": errors,
        "counts": {"inventory_entries": len(static), "inventory_shadowed": len(shadowed),
                   "runtime_nodes": len(runtime), "runtime_base_ids": len(by_base),
                   "static_not_collected": len(static_not_collected),
                   "runtime_not_in_inventory": len(runtime_not_in_inventory),
                   "parametrized_base_ids": len(param),
                   "parametrized_runtime_nodes": sum(len(v) for v in param.values()),
                   "parametrized_without_case_mapping": len(param_unmapped)},
        "static_not_collected": static_not_collected,
        "runtime_not_in_inventory": dyn,
        "parametrized_expansion": {b: {"runtime_nodes": v, "inventory_class": static[b]["class"] if b in static else None,
                                       "contracts_mapped": static[b]["contracts"] if b in static else []}
                                   for b, v in sorted(param.items())},
        "shadowed_static_ids": shadowed,
        "runtime_nodeids_sha256": hashlib.sha256("\n".join(sorted(runtime)).encode()).hexdigest(),
    }


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    r = audit(root)
    c = r["counts"]
    r["verdict"] = ("PASS" if not r["collection_errors"] and r["collect_exit_code"] == 0
                    and c["static_not_collected"] == 0 and c["runtime_not_in_inventory"] == 0
                    and c["parametrized_without_case_mapping"] == 0 else "FAIL")
    print(json.dumps(r, indent=1, sort_keys=True))
    return 0 if r["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
