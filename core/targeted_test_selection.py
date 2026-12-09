"""Conservative pytest node selection from AIOS-stamped failure fingerprints.

Selection is only a latency optimization. The trusted runner must execute the
full suite after the selected tests pass. Ambiguity always falls back to full.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

FULL_PYTEST_COMMAND = ["python", "-m", "pytest", "-q"]
_MAX_NODEIDS = 50
_NODEID_RE = re.compile(
    r"^((?:tests?|test)/[A-Za-z0-9_./-]+\.py)"
    r"(?:::[A-Za-z_][A-Za-z0-9_]*|\[[A-Za-z0-9_.=,-]+\])*$"
)


def is_safe_nodeid(nodeid: Any) -> bool:
    """Syntactic allowlist for a relative pytest node id (no path traversal)."""
    if not isinstance(nodeid, str) or not _NODEID_RE.fullmatch(nodeid):
        return False
    return ".." not in Path(nodeid.split("::", 1)[0]).parts


def select_pytest_targets(fingerprint: Any, test_root: Path) -> dict[str, Any]:
    """Return a safe targeted command or an explicit full-suite fallback."""
    fallback = {
        "mode": "FULL_SUITE",
        "nodeids": [],
        "command": list(FULL_PYTEST_COMMAND),
        "reason": "fingerprint_unavailable_or_ambiguous",
    }
    if not isinstance(fingerprint, dict) or fingerprint.get("status") != "MATCHED":
        return fallback

    raw = fingerprint.get("failed_nodeids")
    if not isinstance(raw, list) or not raw or len(raw) > _MAX_NODEIDS:
        return fallback
    if any(not isinstance(item, str) for item in raw):
        return fallback

    nodeids = sorted(set(raw))
    if len(nodeids) != len(raw):
        # Duplicate observations are harmless but normalize before validation.
        pass

    root = test_root.resolve()
    for nodeid in nodeids:
        if not _NODEID_RE.fullmatch(nodeid):
            return fallback
        test_file = nodeid.split("::", 1)[0]
        parts = Path(test_file).parts
        if Path(test_file).is_absolute() or ".." in parts:
            return fallback
        candidate = root / test_file
        cursor = root
        for part in parts:
            cursor = cursor / part
            if cursor.is_symlink():
                return fallback
        try:
            candidate.resolve(strict=True).relative_to(root)
        except (OSError, ValueError):
            return fallback
        if not candidate.is_file():
            return fallback

    return {
        "mode": "TARGETED_THEN_FULL",
        "nodeids": nodeids,
        "command": [*FULL_PYTEST_COMMAND, *nodeids],
        "reason": "exact_aios_stamped_failed_nodeids",
    }


__all__ = ["FULL_PYTEST_COMMAND", "is_safe_nodeid", "select_pytest_targets"]
