#!/usr/bin/env python3
"""Static checks for the AIOS six-layer boundary contract.

Layer ownership comes from ``contracts/LAYERS.json``. Imports are resolved
to absolute module names (``from .x import y``, ``from . import x`` and
``from core import x`` included) and dynamic imports / process-spawning
calls are detected, so spelling an import differently cannot hide an edge.

Rules (docs/SIX_LAYER_ARCHITECTURE.md):
  L5-NO-EXECUTION-DEPENDENCY  L5 must not import provider/network/process surfaces
  L5-NO-DYNAMIC-EXECUTION     L5 must not use importlib/__import__/os.system/popen/exec/spawn
  L5-NO-UPWARD-DEPENDENCY     L5 must not import L2/L3/L4/L6 modules
  NO-AUTHORITY-MINT           L2/L3/L4 must not import L6 issuing/signing APIs
  NO-PRIVATE-L6               L2/L3/L4 must not import private (_x) L6 names
  NO-UPWARD-ORCHESTRATION     L2 must not import L3/L4; L3 must not import L4
  UNMAPPED-MODULE             every core/ and adapters/ module needs a layer entry

``--strict`` fails on any finding not recorded in the reviewed baseline
(``contracts/ARCHITECTURE_BASELINE.json``) and on stale baseline entries, so
the baseline can only shrink deliberately.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import re
from pathlib import Path
from typing import Iterable

REPO = Path(__file__).resolve().parents[1]
LAYERS_FILE = "contracts/LAYERS.json"
BASELINE_FILE = "contracts/ARCHITECTURE_BASELINE.json"

# Kept for backward compatibility with callers/tests of the original gate.
L5_MODULES = (
    "core/mutation.py",
    "core/durable_wal.py",
    "core/wal_state_store.py",
    "core/capability_store.py",
    "core/authority_store.py",
)
FORBIDDEN_ROOTS = frozenset({
    "adapters", "subprocess", "socket", "requests", "httpx", "urllib", "http",
    "aiohttp", "ftplib", "smtplib", "telnetlib", "pty", "multiprocessing",
    "concurrent", "asyncio", "ssl", "google", "grpc", "boto3", "botocore",
    "paramiko", "websocket", "websockets", "importlib",
})
FORBIDDEN_EXACT = frozenset({
    "core.runtime", "core.durable_runtime", "core.provider_authority",
    "core.effect_authority",
})
DYNAMIC_CALLS = frozenset({
    "__import__", "import_module", "system", "popen", "execv", "execve", "execvp",
    "execvpe", "execl", "execle", "execlp", "execlpe", "spawnv", "spawnve",
    "spawnl", "spawnle", "spawnvp", "spawnlp", "posix_spawn", "posix_spawnp",
    "startfile", "fork", "forkpty",
})
MINT_NAME = re.compile(
    r"^(issue_\w*|persist_permit|persist_attestation|persist_policy|attest_\w*|"
    r"sign\w*|\w*Signer|promote\w*|mint\w*|register_issuer\w*)$")


def _load_layers(root: Path) -> dict[str, str]:
    for base in (root, REPO):
        path = base / LAYERS_FILE
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))["layers"]
            return {pat: layer for layer, pats in data.items() for pat in pats}
    return {p[:-3].replace("/", "."): "5" for p in L5_MODULES}


def _layer_of(module: str, layers: dict[str, str], *, symbol_fallback: bool = True) -> str | None:
    if module in layers:
        return layers[module]
    best = None
    for pat, layer in layers.items():
        if "*" in pat and fnmatch.fnmatchcase(module, pat):
            if best is None or len(pat) > len(best[0]):
                best = (pat, layer)
    if best:
        return best[1]
    # A symbol imported from a module (``core.x.name``) belongs to ``core.x``.
    if not symbol_fallback or "." not in module:
        return None
    return _layer_of(module.rsplit(".", 1)[0], layers, symbol_fallback=False)


def _module_name(relative: str) -> str:
    parts = list(Path(relative).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _is_package(relative: str) -> bool:
    return Path(relative).name == "__init__.py"


def _imports(tree: ast.AST, relative: str) -> Iterable[tuple[str, list[str], int, bool]]:
    """Yield (absolute_module, imported_names, line, is_member) for every import.

    ``is_member`` marks ``base.name`` entries synthesized for ``from base import name``.
    """
    mod = _module_name(relative)
    pkg_parts = mod.split(".") if _is_package(relative) else mod.split(".")[:-1]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, [], node.lineno, False
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                keep = len(pkg_parts) - (node.level - 1)
                base_parts = pkg_parts[:max(keep, 0)]
                base = ".".join(base_parts + ([node.module] if node.module else []))
            else:
                base = node.module or ""
            names = [a.name for a in node.names]
            if base:
                yield base, names, node.lineno, False
            for name in names:  # ``from pkg import submodule``
                if name != "*" and base:
                    yield f"{base}.{name}", [], node.lineno, True


def _dynamic_calls(tree: ast.AST) -> Iterable[tuple[str, int]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
            if name in DYNAMIC_CALLS:
                yield name, node.lineno


def _finding(rule: str, relative: str, line: int, detail: str) -> dict[str, object]:
    return {"rule": rule, "path": relative, "line": line, "detail": detail}


def inspect_file(root: Path, relative: str, layers: dict[str, str] | None = None) -> list[dict[str, object]]:
    layers = _load_layers(root) if layers is None else layers
    path = root / relative
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        return [_finding("L5-SOURCE-READ" if relative in L5_MODULES else "SOURCE-READ", relative, 0, str(exc))]
    mod = _module_name(relative)
    src = _layer_of(mod, layers, symbol_fallback=False)
    findings: list[dict[str, object]] = []
    if src is None:
        findings.append(_finding("UNMAPPED-MODULE", relative, 0, f"{mod} has no entry in {LAYERS_FILE}"))
        return findings
    for target, names, line, is_member in _imports(tree, relative):
        top = target.split(".", 1)[0]
        base_forbidden = is_member and top in FORBIDDEN_ROOTS
        dst = _layer_of(target, layers)
        if src == "5":
            if base_forbidden:
                pass  # already reported on the ``from`` module itself
            elif top in FORBIDDEN_ROOTS or target in FORBIDDEN_EXACT:
                findings.append(_finding("L5-NO-EXECUTION-DEPENDENCY", relative, line, f"forbidden dependency: {target}"))
            elif dst in {"2", "3", "4", "6"}:
                findings.append(_finding("L5-NO-UPWARD-DEPENDENCY", relative, line, f"L5 imports L{dst} module {target}"))
        if src in {"2", "3", "4"} and dst == "6":
            for name in names:
                if MINT_NAME.match(name):
                    findings.append(_finding("NO-AUTHORITY-MINT", relative, line, f"L{src} imports L6 {target}.{name}"))
                elif name.startswith("_"):
                    findings.append(_finding("NO-PRIVATE-L6", relative, line, f"L{src} imports private {target}.{name}"))
        if (src == "2" and dst in {"3", "4"}) or (src == "3" and dst == "4"):
            findings.append(_finding("NO-UPWARD-ORCHESTRATION", relative, line, f"L{src} imports L{dst} module {target}"))
    if src == "5":
        for name, line in _dynamic_calls(tree):
            findings.append(_finding("L5-NO-DYNAMIC-EXECUTION", relative, line, f"dynamic import/process call: {name}()"))
    # Deduplicate (a ``from x import y`` yields both x and x.y).
    seen, out = set(), []
    for f in findings:
        key = (f["rule"], f["line"], f["detail"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _source_files(root: Path) -> list[str]:
    files = []
    for top in ("core", "adapters"):
        for p in sorted((root / top).rglob("*.py")):
            if "__pycache__" not in p.parts:
                files.append(p.relative_to(root).as_posix())
    return files


def audit(root: Path) -> list[dict[str, object]]:
    layers = _load_layers(root)
    findings: list[dict[str, object]] = []
    files = _source_files(root)
    for relative in L5_MODULES:  # L5 files must exist (fail closed on removal/rename)
        if relative not in files:
            findings.append(_finding("L5-SOURCE-READ", relative, 0, "declared L5 module is missing"))
    for relative in files:
        findings.extend(inspect_file(root, relative, layers))
    return findings


def finding_key(f: dict[str, object]) -> str:
    """Line-independent identity so unrelated edits don't churn the baseline."""
    return f"{f['rule']}|{f['path']}|{f['detail']}"


def load_baseline(root: Path) -> dict[str, str]:
    path = root / BASELINE_FILE
    if not path.is_file():
        return {}
    return dict(json.loads(path.read_text(encoding="utf-8"))["accepted"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=REPO)
    parser.add_argument("--strict", action="store_true",
                        help="fail on findings not in the reviewed baseline or on stale baseline entries")
    args = parser.parse_args()
    findings = audit(args.root)
    baseline = load_baseline(args.root)
    keys = {finding_key(f) for f in findings}
    new = [f for f in findings if finding_key(f) not in baseline]
    stale = sorted(k for k in baseline if k not in keys)
    print(json.dumps({
        "gate": "six-layer-boundary",
        "mode": "strict" if args.strict else "report-only",
        "finding_count": len(findings),
        "baselined_count": len(findings) - len(new),
        "new_findings": new,
        "stale_baseline_entries": stale,
        "findings": findings,
    }, indent=2, sort_keys=True))
    return 1 if args.strict and (new or stale) else 0


if __name__ == "__main__":
    raise SystemExit(main())
