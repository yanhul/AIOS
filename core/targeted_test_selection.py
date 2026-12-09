"""Conservative pytest node selection from AIOS-stamped failure fingerprints.

Selection is only a latency optimization. The trusted runner must execute the
full suite after the selected tests pass. Ambiguity always falls back to full.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from core.failure_fingerprint import verify_failure_fingerprint

FULL_PYTEST_COMMAND = ["python", "-m", "pytest", "-q"]
_MAX_NODEIDS = 50
_NODEID_RE = re.compile(
    r"^((?:tests?|test)/[A-Za-z0-9_./-]+\.py)"
    r"(?:::[A-Za-z_][A-Za-z0-9_]*|\[[A-Za-z0-9_.=,-]+\])*$"
)


def _syntactically_safe(nodeid: Any) -> bool:
    if not isinstance(nodeid, str) or not _NODEID_RE.fullmatch(nodeid):
        return False
    test_file = nodeid.split("::", 1)[0]
    return not Path(test_file).is_absolute() and ".." not in Path(test_file).parts


def _contained_test_file(nodeid: str, root: Path) -> bool:
    """Node file exists as a regular file under root, reached without symlinks."""
    test_file = nodeid.split("::", 1)[0]
    cursor = root
    for part in Path(test_file).parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return False
    candidate = root / test_file
    try:
        candidate.resolve(strict=True).relative_to(root)
    except (OSError, ValueError):
        return False
    return candidate.is_file()


def is_safe_nodeid(nodeid: Any, test_root: Path | str) -> bool:
    """Allowlisted relative node id whose file is contained in test_root.

    Same checks as select_pytest_targets: syntax allowlist, no absolute or
    '..' paths, no symlink on any path component, resolved file inside the
    root, and a regular file. test_root is mandatory: a syntactic check alone
    is not a containment guarantee.
    """
    if not isinstance(test_root, (str, Path)) or not str(test_root):
        raise TypeError("test_root is required for node id containment checks")
    if not _syntactically_safe(nodeid):
        return False
    return _contained_test_file(nodeid, Path(test_root).resolve())


def select_pytest_targets(fingerprint: Any, test_root: Path) -> dict[str, Any]:
    """Return a safe targeted command or an explicit full-suite fallback."""
    fallback = {
        "mode": "FULL_SUITE",
        "nodeids": [],
        "command": list(FULL_PYTEST_COMMAND),
        "reason": "fingerprint_unavailable_or_ambiguous",
    }
    # Only a complete producer record with a valid canonical digest may narrow tests.
    try:
        verify_failure_fingerprint(fingerprint)
    except (TypeError, ValueError):
        return fallback

    if fingerprint.get("status") != "MATCHED":
        return fallback

    raw = fingerprint.get("failed_nodeids")
    if not isinstance(raw, list) or not raw or len(raw) > _MAX_NODEIDS:
        return fallback
    if any(not isinstance(item, str) for item in raw):
        return fallback

    # Duplicate observations are harmless; normalize before validation.
    nodeids = sorted(set(raw))

    root = test_root.resolve()
    for nodeid in nodeids:
        if not _syntactically_safe(nodeid) or not _contained_test_file(nodeid, root):
            return fallback

    return {
        "mode": "TARGETED_THEN_FULL",
        "nodeids": nodeids,
        "command": [*FULL_PYTEST_COMMAND, *nodeids],
        "reason": "exact_aios_stamped_failed_nodeids",
    }


__all__ = ["FULL_PYTEST_COMMAND", "is_safe_nodeid", "select_pytest_targets"]
