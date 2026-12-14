"""A2/A5: production verifier entrypoint (interface and explicit unavailability).

This is the only function whose verdict may be used for ``eea-production``. It accepts raw bytes for
the pin and the revocation list (never a TrustPin object), builds the high-water mark and the nonce
ledger itself from backends named in configuration, and runs:

  pin v2 (authority keyring) -> signed revocation list -> independent mark -> trust anchors at the merge
  base -> verifier-owned baseline -> verify(production=True) with the rollback-protected nonce ledger.

Backends are resolved only through ``PRODUCTION_BACKENDS``: reviewed adapters in ``core/`` for an
external transactional ledger and an independent mark (audit section J). The registry is empty because
no such infrastructure exists, so every call returns UNKNOWN (NOT_AVAILABLE). A backend's own
``independent`` / ``rollback_protected`` attribute is never sufficient: the instance must be of exactly a
registered type (no subclass), which a caller or a test double cannot satisfy in a deployed process.
"""
from __future__ import annotations

from . import PRODUCTION_ENVIRONMENT, UNKNOWN, trust_pin
from .verify import REQUEST_FIELDS, Verdict, verify

MARK_BACKEND_ENV = "AIOS_EEA_VERIFIER_MARK_BACKEND"
LEDGER_BACKEND_ENV = "AIOS_EEA_VERIFIER_LEDGER_BACKEND"
# name -> (factory(env) -> instance, exact type). Empty: no reviewed production backend exists.
PRODUCTION_BACKENDS: dict[str, tuple] = {}
STATUS = "NOT_AVAILABLE"  # becomes IMPLEMENTED only with registered production backends


def _backend(env, var, role):
    name = env.get(var)
    if not name:
        return None, f"{role} backend not configured ({var}); production backend NOT_AVAILABLE"
    entry = PRODUCTION_BACKENDS.get(name)
    if entry is None:
        return None, f"{role} backend {name!r} is not a registered production backend (NOT_AVAILABLE)"
    factory, cls = entry
    try:
        inst = factory(env)
    except Exception as exc:  # noqa: BLE001 - unavailable infrastructure is UNKNOWN
        return None, f"{role} backend {name!r} unavailable: {type(exc).__name__}"
    if type(inst) is not cls:
        return None, f"{role} backend {name!r} produced an unregistered type"
    return inst, None


def production_verify(evidence, request: dict, *, env: dict, pin_raw, revocations_raw, authority_keys: dict,
                      git_dir: str, now_ns: int, candidate_roots=()) -> Verdict:
    """Return the production verdict. Missing configuration, keys or infrastructure: UNKNOWN."""
    from .baseline import BaselineError
    from .baseline import compute as compute_baseline
    from .trust_anchor import load_trust_anchors
    if not isinstance(request, dict) or any(f not in request for f in REQUEST_FIELDS):
        return Verdict(UNKNOWN, ("verification request incomplete",))
    if not isinstance(authority_keys, dict) or not authority_keys:
        return Verdict(UNKNOWN, ("pin authority keys not supplied out of band",))
    if pin_raw is None or revocations_raw is None:
        return Verdict(UNKNOWN, ("trust pin or signed revocation list not supplied",))
    mark, why = _backend(env, MARK_BACKEND_ENV, "high-water mark")
    if mark is None:
        return Verdict(UNKNOWN, (why,))
    ledger, why = _backend(env, LEDGER_BACKEND_ENV, "nonce ledger")
    if ledger is None:
        return Verdict(UNKNOWN, (why,))
    pres = trust_pin.parse_v2(pin_raw, "verifier", authority_keys=authority_keys, hwm=mark,
                              now=now_ns // 1_000_000_000, repository_id=request["repository_id"],
                              environment=PRODUCTION_ENVIRONMENT, revocations_raw=revocations_raw)
    if pres.status is not None:
        return Verdict(pres.status, pres.reasons)
    try:
        anchors = load_trust_anchors(git_dir, request["merge_base_sha"], pin=pres.pin,
                                     candidate_roots=candidate_roots)
        if anchors.status is not None:
            return Verdict(anchors.status, anchors.reasons)
        base = compute_baseline(git_dir, request["merge_base_sha"], anchors)
    except (BaselineError, OSError, ValueError) as exc:
        return Verdict(UNKNOWN, (f"verifier baseline unavailable: {exc}",))
    return verify(evidence, request, anchors, nonce_ledger=ledger, now_ns=now_ns, production=True, baseline=base)
