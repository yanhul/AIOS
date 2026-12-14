"""Trust anchors (design section 10.1).

Anchors are read only as a git object ``<base_commit>:eea/trust_anchors.json`` from a
verifier-owned repository, and accepted only if their SHA-256 equals the ``anchors_sha256`` of a
structured trust pin (trust_pin.py) loaded from configuration outside the repository. Pin missing,
stale or malformed: UNKNOWN. Digest mismatch or candidate-reachable source: BLOCKED.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from . import BLOCKED, UNKNOWN
from . import gitread
from .canonical import sha256_hex

ANCHORS_PATH = "eea/trust_anchors.json"
ANCHORS_SCHEMA = "aios.eea.trust_anchors/v1"
PIN_ENV = "AIOS_EEA_TRUST_PIN"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX32B = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class AnchorResult:
    status: str | None  # None = anchors usable; else UNKNOWN / BLOCKED
    reasons: tuple[str, ...] = ()
    keys: dict = field(default_factory=dict)  # key_id -> public key hex
    digest: str | None = None
    allowed_custody: tuple[str, ...] = ()
    pin: object = None
    runner_keys: dict = field(default_factory=dict)  # infrastructure attestation keys: key_id -> pub hex


def _inside(path: str, roots) -> bool:
    real = os.path.realpath(path)
    for root in roots or ():
        r = os.path.realpath(root)
        if real == r or real.startswith(r.rstrip("/") + "/"):
            return True
    return False


def load_trust_anchors(git_dir: str, base_commit: str, *, pin, candidate_roots=()) -> AnchorResult:
    """``pin`` is a trust_pin.TrustPin (or None). A bare digest string is refused."""
    if _inside(git_dir, candidate_roots):
        return AnchorResult(BLOCKED, ("trust anchors requested from a candidate-writable location",))
    if pin is None:
        return AnchorResult(UNKNOWN, ("trust-anchor pin missing (independent configuration not provided)",))
    if not hasattr(pin, "anchors_sha256"):
        return AnchorResult(UNKNOWN, ("bare anchors digest is not accepted: structured trust pin required",))
    try:
        raw = gitread.blob(git_dir, base_commit, ANCHORS_PATH)
    except gitread.GitReadError as exc:
        return AnchorResult(UNKNOWN, (f"trust anchors unreadable: {exc}",))
    if raw is None:
        return AnchorResult(UNKNOWN, ("trust anchors absent at base commit",))
    got = sha256_hex(raw)
    if got != pin.anchors_sha256:
        return AnchorResult(BLOCKED, (f"trust anchors digest {got} does not match pin",), digest=got)
    try:
        doc = json.loads(raw)
        if doc.get("schema") != ANCHORS_SCHEMA or not isinstance(doc.get("keys"), list):
            raise ValueError("schema")
        keys = {}
        for k in doc["keys"]:
            if k.get("revoked") is not False or not _HEX32B.match(k.get("public_key", "")):
                continue
            keys[str(k["key_id"])] = k["public_key"]
        custody = tuple(str(c) for c in doc.get("allowed_custody", []))
        runner_keys = {str(k["key_id"]): k["public_key"] for k in doc.get("runner_attestation_keys", [])
                       if k.get("revoked") is False and _HEX32B.match(k.get("public_key", ""))}
    except (ValueError, AttributeError, KeyError, TypeError):
        return AnchorResult(UNKNOWN, ("trust anchors malformed",), digest=got)
    if not keys:
        return AnchorResult(UNKNOWN, ("no trusted signing key pinned",), digest=got, allowed_custody=custody,
                            pin=pin)
    return AnchorResult(None, (), keys, got, custody, pin, runner_keys)
