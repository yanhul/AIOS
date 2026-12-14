"""Trust-pin high-water mark ceremonies: genesis and recovery (G1).

An absent mark is not "first use": the verifier cannot tell a first deployment from a deleted or lost
mark, so it never initializes one by itself. A mark is created or re-created only from a ceremony record
signed by at least ``THRESHOLD`` distinct ceremony keys. Ceremony keys are configured out of band and
must be disjoint from the pin-authority keys (no key may both mint pins and seed the mark). Code cannot
prove that the holders of those keys are different people; that is deployment evidence (A4).

Schema ``aios.eea.trust_mark_ceremony/v1``:
  {"schema", "action", "repository_id", "environment", "sequence", "pin_digest", "prior_mark_digest",
   "ceremony_id", "issued_at", "expires_at", "approvals": [{"key_id", "signature"}, ...]}
Signature input per approval: ``CEREMONY_DOMAIN || canonical_bytes(body)``; body is the document
without ``approvals``.

  * ``genesis``: only when no mark exists; ``prior_mark_digest`` is null.
  * ``recovery``: re-seeds a lost (null) or present-but-unusable mark; ``prior_mark_digest`` must be the
    sha256 of the current mark bytes when a mark file exists, so a recovery cannot silently replace a
    mark it did not inspect.
The ceremony pins one exact ``(sequence, pin_digest)``; the verifier then accepts only that pin at that
sequence and advances from it by the normal rotation rules.
"""
from __future__ import annotations

import json
import re

from . import BLOCKED, UNKNOWN
from .canonical import CanonicalError, digest
from .signer import verify_signature

CEREMONY_SCHEMA = "aios.eea.trust_mark_ceremony/v1"
CEREMONY_DOMAIN = b"aios.eea.trust_mark_ceremony/v1\x00"
CEREMONY_BODY = ("schema", "action", "repository_id", "environment", "sequence", "pin_digest",
                 "prior_mark_digest", "ceremony_id", "issued_at", "expires_at")
ACTIONS = ("genesis", "recovery")
THRESHOLD = 2
MAX_TTL_S = 3600
CLOCK_SKEW_S = 300
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class CeremonyError(RuntimeError):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status


def verify_ceremony(raw, ceremony_keys: dict, *, pin_authority_keys: dict, repository_id: int,
                    environment: str, now: int, mark_present: bool, current_mark_digest: str | None) -> dict:
    """Return the verified ceremony body (with ``ceremony_digest``) or raise CeremonyError."""
    if not isinstance(ceremony_keys, dict) or not ceremony_keys:
        raise CeremonyError(UNKNOWN, "ceremony keys not configured")
    if not isinstance(pin_authority_keys, dict) or not pin_authority_keys:
        raise CeremonyError(UNKNOWN, "pin authority keys not configured (separation of duties uncheckable)")
    if set(ceremony_keys) & set(pin_authority_keys) or \
            set(map(str, ceremony_keys.values())) & set(map(str, pin_authority_keys.values())):
        raise CeremonyError(UNKNOWN, "ceremony keys overlap pin authority keys (no separation of duties)")
    if len(set(map(str, ceremony_keys.values()))) != len(ceremony_keys):
        raise CeremonyError(UNKNOWN, "ceremony keyring lists one public key under several ids")
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        raise CeremonyError(UNKNOWN, "ceremony record malformed") from None
    if not isinstance(doc, dict) or set(doc) != set(CEREMONY_BODY) | {"approvals"} \
            or doc.get("schema") != CEREMONY_SCHEMA:
        raise CeremonyError(UNKNOWN, "ceremony record fields/schema invalid")
    body = {k: doc[k] for k in CEREMONY_BODY}
    act, rid, env, seq, pd, prior, cid, i, e = (body[k] for k in CEREMONY_BODY[1:])
    if act not in ACTIONS or type(rid) is not int or rid <= 0 or not isinstance(env, str) \
            or type(seq) is not int or seq < 1 or not isinstance(pd, str) or not _HEX64.match(pd) \
            or not (prior is None or (isinstance(prior, str) and _HEX64.match(prior))) \
            or not isinstance(cid, str) or not _ID.match(cid) or type(i) is not int or type(e) is not int \
            or not 0 < e - i <= MAX_TTL_S or not isinstance(doc["approvals"], list):
        raise CeremonyError(UNKNOWN, "ceremony record values malformed")
    signers, pubs = set(), set()
    for a in doc["approvals"]:
        if not isinstance(a, dict) or set(a) != {"key_id", "signature"} or not isinstance(a["signature"], str):
            raise CeremonyError(UNKNOWN, "ceremony approval malformed")
        pub = ceremony_keys.get(a["key_id"])
        if pub is None:
            continue  # an approval by a key outside the ceremony keyring counts for nothing
        try:
            ok = verify_signature(pub, body, a["signature"], domain=CEREMONY_DOMAIN)
        except CanonicalError:
            ok = False
        if not ok:
            raise CeremonyError(BLOCKED, f"ceremony approval by {a['key_id']} has an invalid signature")
        signers.add(a["key_id"])
        pubs.add(str(pub))
    if len(signers) < THRESHOLD or len(pubs) < THRESHOLD:
        raise CeremonyError(UNKNOWN, f"ceremony has {len(signers)} valid independent approvals, {THRESHOLD} required")
    if rid != repository_id or env != environment:
        raise CeremonyError(BLOCKED, "ceremony is for another repository/environment")
    if not i - CLOCK_SKEW_S <= now < e:
        raise CeremonyError(UNKNOWN, "ceremony record stale or not yet valid")
    if act == "genesis":
        if mark_present:
            raise CeremonyError(BLOCKED, "genesis ceremony refused: a mark already exists")
        if prior is not None:
            raise CeremonyError(UNKNOWN, "genesis ceremony must not name a prior mark")
    elif prior != current_mark_digest:
        raise CeremonyError(BLOCKED, "recovery ceremony does not name the current mark state")
    return dict(body, ceremony_digest=digest(doc))
