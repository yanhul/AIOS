"""Protected paths (design section 6.1). A candidate patch touching any of these is BLOCKED."""
from __future__ import annotations

import fnmatch
import re

PROTECTED_PATTERNS = (
    "core/eea/**", "scripts/eea_supervisor.py", "scripts/eea_capability_probe.py",
    "core/trusted_test_evidence.py", "scripts/ci_repair_run_trusted_tests.py",
    "docs/TRUST_ANCHORS.md", "docs/F7_EXTERNAL_EXECUTION_ATTESTATION.md", "docs/F7_EEA_IMPLEMENTATION_STATUS.md",
    "docs/F7_EEA_PRODUCTION_RUNBOOK.md", "docs/F7_EEA_SECURITY_AUDIT.md",
    "eea/**", ".github/**", "tests/**",
    "**/conftest.py", "pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini",
    "**/sitecustomize.py", "**/usercustomize.py", "**/*.pth",
)
_LOCK_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==")


def _norm(path: str) -> str:
    parts = [p for p in str(path).replace("\\", "/").split("/") if p not in ("", ".")]
    return "/".join(parts)


def _match(path: str, pattern: str) -> bool:
    if pattern.startswith("**/"):  # any directory: match on the file name
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern[3:])
    if pattern.endswith("/**"):  # whole subtree
        return path.startswith(pattern[:-2])
    return path == pattern


def locked_import_names(lock_text: str | None) -> frozenset[str]:
    names = set()
    for line in (lock_text or "").splitlines():
        m = _LOCK_NAME.match(line.strip())
        if m:
            names.add(m.group(1).lower().replace("-", "_").replace(".", "_"))
    return frozenset(names)


def is_eea_protected_path(path: str, locked_names: frozenset[str] = frozenset()) -> bool:
    p = _norm(path)
    if not p or ".." in p.split("/"):
        return True  # unparseable or traversal: refuse
    if any(_match(p, pat) for pat in PROTECTED_PATTERNS):
        return True
    top = p.split("/", 1)[0]
    stem = top[:-3] if top.endswith(".py") else top
    return stem.lower().replace("-", "_") in locked_names  # dependency shadowing (e.g. pytest.py)


def protected_hits(paths, locked_names: frozenset[str] = frozenset()) -> list[str]:
    return sorted({_norm(p) or str(p) for p in paths if is_eea_protected_path(p, locked_names)})


def shadow_hits(paths, module_names) -> list[str]:
    """Changed paths whose top-level entry would shadow a runtime or stdlib module once the test
    rootdir is put first on sys.path (pytest prepend import mode with tests/__init__.py)."""
    names = {n.lower() for n in module_names}
    hits = set()
    for p in paths:
        q = _norm(p)
        top = q.split("/", 1)[0]
        if top.split(".", 1)[0].lower() in names:
            hits.add(q)
    return sorted(hits)
