"""Deterministic, non-authoritative fingerprints for CI failure logs.

A fingerprint is a routing/indexing hint only. It is not evidence that a
failure was reproduced, that a patch is correct, or that tests passed.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_SCHEMA = 1
_NODE_RE = re.compile(
    r"(?im)^\\s*(?:FAILED|ERROR(?:\\s+collecting)?)\\s+"
    r"((?:tests?|test)/[^\\s:]+\\.py(?:::\\S+)?)"
)
_EXCEPTION_RE = re.compile(
    r"(?im)^\\s*(?:E\\s+)?([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure))\\s*:"
)
_FRAME_RE = re.compile(r"""(?m)^\\s*File ["']([^"']+)["'], line \\d+""")
_SOURCE_RE = re.compile(r"(?<![A-Za-z0-9_.-])((?:core|scripts)/[A-Za-z0-9_./-]+\\.py)(?=[:\\s,)]|[\\\"']|$)")


def _canonical_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def build_failure_fingerprint(log: str) -> dict[str, Any]:
    """Extract stable pytest failure identifiers without guessing missing data."""
    if not isinstance(log, str):
        raise TypeError("failure log must be text")

    normalized = log.replace("\\\\", "/")
    nodeids = sorted(set(match.group(1) for match in _NODE_RE.finditer(normalized)))
    exceptions = sorted(set(match.group(1) for match in _EXCEPTION_RE.finditer(normalized)))

    source_paths = set(match.group(1) for match in _SOURCE_RE.finditer(normalized))
    for match in _FRAME_RE.finditer(normalized):
        frame = match.group(1).replace("\\\\", "/")
        source_match = _SOURCE_RE.search(frame)
        if source_match:
            source_paths.add(source_match.group(1))

    identity = {
        "schema": _SCHEMA,
        "failed_nodeids": nodeids,
        "exception_types": exceptions,
        "source_paths": sorted(source_paths),
    }
    return {
        **identity,
        "status": "MATCHED" if nodeids else "UNKNOWN",
        "fingerprint": "sha256:" + _canonical_digest(identity),
        "log_sha256": hashlib.sha256(log.encode("utf-8")).hexdigest(),
    }


__all__ = ["build_failure_fingerprint"]
