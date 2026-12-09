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
_GITLAB_TRACE_PREFIX_RE = re.compile(r"(?m)^\\d{4}-\\d{2}-\\d{2}T[^\\s]+\\s+\\d{2}[OE]\\s?")
_ANSI_ESCAPE_RE = re.compile(r"\\x1b\\[[0-?]*[ -/]*[@-~]")
_NODE_RE = re.compile(
    r"(?im)^\s*(?:FAILED|ERROR(?:\s+collecting)?)\s+"
    r"((?:tests?|test)/[^\s:]+\.py(?:::\S+)?)"
)
_EXCEPTION_RE = re.compile(
    r"(?im)(?:^\s*(?:E\s+)?|-\s+)([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure))\s*:"
)
_FRAME_RE = re.compile(r"""(?m)^\s*File ["']([^"']+)["'], line \d+""")
_SOURCE_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])((?:core|scripts)/[A-Za-z0-9_./-]+\.py)(?=[:\s,)]|["']|$)"""
)


def _canonical_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def build_failure_fingerprint(log: str) -> dict[str, Any]:
    """Extract stable pytest failure identifiers without guessing missing data."""
    if not isinstance(log, str):
        raise TypeError("failure log must be text")

    # GitLab job traces prefix each line with a timestamp and stream marker.\n    # Strip only that transport framing; retain the original log hash above.\n    normalized = _ANSI_ESCAPE_RE.sub("", log)\n    normalized = _GITLAB_TRACE_PREFIX_RE.sub("", normalized)\n    normalized = normalized.replace("\\\\", "/")\n    nodeids = sorted(set(match.group(1) for match in _NODE_RE.finditer(normalized)))
    exceptions = sorted(set(match.group(1) for match in _EXCEPTION_RE.finditer(normalized)))

    source_paths = set(match.group(1) for match in _SOURCE_RE.finditer(normalized))
    for match in _FRAME_RE.finditer(normalized):
        frame = match.group(1).replace("\\", "/")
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


_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_IDENTITY_KEYS = ("schema", "failed_nodeids", "exception_types", "source_paths")


def _sorted_unique_strings(value: Any) -> bool:
    return (
        isinstance(value, list)
        and all(isinstance(item, str) and item for item in value)
        and value == sorted(set(value))
    )


def verify_failure_fingerprint(fingerprint: Any) -> dict[str, Any]:
    """Fail-closed structural check of a stamped fingerprint.

    Recomputes the identity digest with the producer's exact canonical form so
    producer and consumers cannot drift. Passing this check only proves the
    record is internally consistent; it is never evidence of reproduction,
    repair or PASS. Raises ValueError on any deviation.
    """
    if not isinstance(fingerprint, dict):
        raise ValueError("fingerprint is not an object")
    expected_keys = set(_IDENTITY_KEYS) | {"status", "fingerprint", "log_sha256"}
    if set(fingerprint) != expected_keys:
        raise ValueError("fingerprint fields are missing or unexpected")
    schema = fingerprint["schema"]
    if type(schema) is not int or schema != _SCHEMA:
        raise ValueError("fingerprint schema is unsupported")
    for key in ("failed_nodeids", "exception_types", "source_paths"):
        if not _sorted_unique_strings(fingerprint[key]):
            raise ValueError(f"fingerprint {key} must be sorted unique non-empty strings")
    expected_status = "MATCHED" if fingerprint["failed_nodeids"] else "UNKNOWN"
    if fingerprint["status"] != expected_status:
        raise ValueError("fingerprint status is inconsistent with failed_nodeids")
    digest = fingerprint["fingerprint"]
    if (not isinstance(digest, str) or not digest.startswith("sha256:")
            or not _HEX64_RE.fullmatch(digest[len("sha256:"):])):
        raise ValueError("fingerprint digest is malformed")
    log_digest = fingerprint["log_sha256"]
    if not isinstance(log_digest, str) or not _HEX64_RE.fullmatch(log_digest):
        raise ValueError("fingerprint log_sha256 is malformed")
    identity = {key: fingerprint[key] for key in _IDENTITY_KEYS}
    if digest != "sha256:" + _canonical_digest(identity):
        raise ValueError("fingerprint digest mismatch")
    return fingerprint


__all__ = ["build_failure_fingerprint", "verify_failure_fingerprint"]
