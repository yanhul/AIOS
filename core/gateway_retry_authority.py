"""L6: decide and issue one Gateway RetryPermit (six-layer A3).

Moved out of the L2 Gateway adapter: the adapter only fetches the ticket
snapshot (``gateway_ticket_snapshot``) and later transports the signed
permit; issuer secret and signing key never pass through L2 code.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from collections.abc import Mapping

from .authority_store import commit_authority_batch, recover_authority_store
from .effect_authority import issue_retry_authorization, validate_persisted_effect
from .gateway_retry_permit import PERMIT_TTL_SECONDS, GatewayRetryPermitSigner, authority_now
from .mutation import canonical_json
from .try_operation_receipt import verify_try_operation_receipt


class GatewayRetryPermitError(RuntimeError):
    """The retry permit was refused; the effect stays UNKNOWN."""


def _load_effect(aios_dir: str, effect_id: str) -> dict[str, object]:
    recover_authority_store(aios_dir)
    path = os.path.join(aios_dir, "effects", effect_id + ".json")
    if not os.path.exists(path):
        raise KeyError(f"unknown effect: {effect_id}")
    with open(path, "r", encoding="utf-8") as fh:
        effect = json.load(fh)
    if not isinstance(effect, dict) or effect.get("effect_id") != effect_id:
        raise ValueError("persisted effect identity does not match requested effect")
    if effect.get("state") in {"OBSERVED_SUCCESS", "OBSERVED_FAILURE"}:
        validate_persisted_effect(aios_dir, effect)
    return effect


def issue_gateway_retry_permit(
    *, ticket_state: Mapping[str, object], ticket: str, aios_dir: str, effect_id: str, actor: str,
    operation_receipt: Mapping[str, object], issuer: str, reason: str, issuer_secret: str,
    retry_keyring, signer: GatewayRetryPermitSigner, operation_keyring=None, now: float | None = None,
) -> dict[str, object]:
    """Reconcile a signed TRY operation receipt and issue one Gateway RetryPermit.

    This function accepts only a trusted TRY FAILED/NOT_SUBMITTED receipt bound
    to the current AIOS attempt. UNKNOWN, COMPLETED and ambiguous failures cannot
    produce a permit, even when a human issuer asks for one.
    """
    current = _load_effect(aios_dir, effect_id)
    if current.get("actor") != actor or current.get("state") != "UNKNOWN":
        raise GatewayRetryPermitError("Gateway retry permit requires the actor's UNKNOWN effect")
    if current.get("provider") != "try.repair":
        raise GatewayRetryPermitError("TRY operation receipt cannot authorize a different provider")
    binding = current.get("try_operation_binding")
    if not isinstance(binding, Mapping):
        raise GatewayRetryPermitError("current AIOS attempt has no pre-submission TRY request binding")
    try:
        verified = verify_try_operation_receipt(
            operation_receipt,
            request_id=binding["request_id"], request_digest=binding["request_digest"],
            repository=binding["repository"], sha=binding["sha"], attempt=binding["attempt"],
            keyring=operation_keyring,
        )
    except Exception as exc:
        raise GatewayRetryPermitError(f"TRY operation receipt verification failed: {exc}") from exc
    if not verified["proven_not_submitted"]:
        raise GatewayRetryPermitError("TRY receipt does not prove Gemini was never submitted; UNKNOWN remains blocked")

    if not isinstance(signer, GatewayRetryPermitSigner):
        raise TypeError("issue_gateway_retry_permit requires the L6 GatewayRetryPermitSigner")
    if not isinstance(ticket_state, Mapping):
        raise GatewayRetryPermitError("Gateway ticket snapshot must be a mapping")
    ticket_state = dict(ticket_state)
    contract = ticket_state.get("effect_contract")
    if not isinstance(contract, Mapping):
        raise GatewayRetryPermitError("Gateway ticket lacks the immutable AIOS effect contract")
    expected_contract = {
        "effect_id": effect_id, "contract_id": current.get("contract_id"),
        "actor": actor, "authority_ref": current.get("permit_id"),
        "action": current.get("effect_type"),
        "target_sha": current.get("target_sha"), "evidence_ref": current.get("evidence_ref"),
        "lineage_ref": current.get("lineage_ref"), "idempotency_key": current.get("idempotency_key"),
    }
    for key, value in expected_contract.items():
        if (contract.get("effect_id") if key == "effect_id" else
            contract.get("contract_id") if key == "contract_id" else
            contract.get("actor") if key == "actor" else
            contract.get("authority_ref") if key == "authority_ref" else
            ticket_state.get("target_sha") if key == "target_sha" else contract.get(key)) != value:
            raise GatewayRetryPermitError(f"Gateway ticket {key} binding mismatch")
    if ticket_state.get("repository") != binding.get("repository"):
        raise GatewayRetryPermitError("Gateway ticket repository differs from the TRY operation request")
    capability_ref = contract.get("capability_ref")
    if not isinstance(capability_ref, str) or capability_ref.split("@", 1)[0] != current.get("provider"):
        raise GatewayRetryPermitError("Gateway ticket capability does not bind the dispatched TRY provider")
    if ticket_state.get("state") not in {"AUTHORIZED", "FAILED"}:
        raise GatewayRetryPermitError("Gateway ticket is not eligible for a governed retry")
    attempts = ticket_state.get("attempt_history", [])
    receipts = ticket_state.get("receipt_history", [])
    if (not isinstance(attempts, list) or not attempts
            or ticket_state.get("attempts") != current.get("attempt")
            or attempts[-1].get("attempt_id") != current.get("gateway_attempt_id")):
        raise GatewayRetryPermitError("Gateway has a later/unmapped attempt; explicit reconciliation is required before another permit")
    prior_attempt = next((item for item in reversed(attempts)
                          if item.get("attempt_id") == current.get("gateway_attempt_id")), None)
    prior_receipt = next((item for item in reversed(receipts)
                          if item.get("receipt", {}).get("attempt_id") == current.get("gateway_attempt_id")), None)
    if prior_attempt is None or prior_receipt is None:
        raise GatewayRetryPermitError("Gateway prior attempt/receipt history is incomplete")
    prior_receipt_body = prior_receipt.get("receipt")
    if (prior_attempt.get("fence") != current.get("attempt_fence")
            or prior_attempt.get("attempt_number") != current.get("attempt")
            or prior_attempt.get("status") not in {"UNKNOWN", "FAILED"}
            or not isinstance(prior_receipt_body, Mapping)
            or prior_receipt_body.get("status") not in {"UNKNOWN", "FAILED"}
            or prior_receipt_body.get("ticket_id") != ticket
            or prior_receipt_body.get("attempt_id") != current.get("gateway_attempt_id")
            or prior_receipt_body.get("attempt_fence") != current.get("attempt_fence")
            or prior_receipt_body.get("target_sha") != current.get("target_sha")
            or prior_receipt_body.get("effect_id") != effect_id
            or prior_receipt_body.get("evidence_ref") != current.get("evidence_ref")
            or prior_receipt_body.get("lineage_ref") != current.get("lineage_ref")):
        raise GatewayRetryPermitError("Gateway prior attempt/receipt is not bound to the current unresolved effect")
    prior_receipt_digest = prior_receipt.get("digest")
    computed_prior_receipt_digest = hashlib.sha256(canonical_json(dict(prior_receipt_body)).encode("utf-8")).hexdigest()
    if not isinstance(prior_receipt_digest, str) or prior_receipt_digest != computed_prior_receipt_digest:
        raise GatewayRetryPermitError("Gateway prior receipt digest is invalid or does not match its body")

    next_attempt = int(current.get("attempt", 0)) + 1
    retry_auth = issue_retry_authorization(
        aios_dir, effect_id, actor, next_attempt, issuer, reason,
        issuer_secret=issuer_secret, keyring=retry_keyring, now=now,
    )
    evidence = {
        "type": "AIOS_TRY_NON_SUBMISSION_RECONCILIATION_V1",
        "effect_id": effect_id, "contract_id": current["contract_id"],
        "authority_permit_id": current["permit_id"], "actor": actor,
        "aios_attempt_id": current["attempt_id"],
        "gateway_ticket_id": ticket, "gateway_attempt_id": current["gateway_attempt_id"],
        "gateway_fence": current["attempt_fence"],
        "gateway_receipt_digest": prior_receipt_digest,
        "try_receipt_id": verified["receipt"]["receipt_id"],
        "try_operation_receipt_digest": verified["receipt_digest"],
        "try_request_id": binding["request_id"], "try_request_digest": binding["request_digest"],
        "execution_state": "NOT_SUBMITTED", "reconciliation_outcome": "PROVEN_NOT_SUBMITTED",
        "issuer": issuer, "retry_authorization_id": retry_auth["authorization_id"],
        "reason": reason, "reconciled_at": float(authority_now() if now is None else now),
    }
    evidence_digest = hashlib.sha256(canonical_json(evidence).encode("utf-8")).hexdigest()
    issued_at = float(authority_now() if now is None else now)
    fields = {
        "effect_id": effect_id, "contract_id": current["contract_id"],
        "authority_ref": current["permit_id"], "actor": actor,
        "issuer": issuer, "retry_authorization_id": retry_auth["authorization_id"],
        "ticket_id": ticket, "target_sha": current["target_sha"],
        "prior_gateway_attempt_id": current["gateway_attempt_id"],
        "prior_fence": current["attempt_fence"],
        "prior_gateway_receipt_digest": prior_receipt_digest,
        "operation_receipt_digest": verified["receipt_digest"],
        "reconciliation_evidence_digest": evidence_digest,
        "reconciliation_outcome": "PROVEN_NOT_SUBMITTED",
        "decision_id": retry_auth["authorization_id"],
        "next_attempt_number": next_attempt,
        "next_attempt_id": f"{ticket}:{next_attempt}",
        "next_fence": int(current["attempt_fence"]) + 1,
        "nonce": secrets.token_hex(16), "issued_at": issued_at, "expires_at": issued_at + PERMIT_TTL_SECONDS,
    }
    permit = signer.sign(fields)
    permit_id = permit["permit_id"]
    permit_rel = os.path.join("gateway_retry_permits", permit_id + ".json")
    evidence_rel = os.path.join("gateway_retry_permits", permit_id + ".evidence.json")
    event_rel = os.path.join("events", "gateway-retry-permit-" + permit_id + ".json")
    expected_effect = canonical_json(current)
    def precondition(root):
        with open(os.path.join(root, "effects", effect_id + ".json"), "r", encoding="utf-8") as fh:
            actual = canonical_json(json.load(fh))
        if actual != expected_effect:
            raise GatewayRetryPermitError("AIOS effect changed while retry permit was being issued")
        if os.path.lexists(os.path.join(root, permit_rel)):
            raise GatewayRetryPermitError("Gateway retry permit ID collision")
    event = {"kind": "external_effect", "action": "gateway_retry_permit_issued",
             "effect_id": effect_id, "permit_id": permit_id,
             "operation_receipt_digest": verified["receipt_digest"],
             "reconciliation_evidence_digest": evidence_digest,
             "retry_authorization_id": retry_auth["authorization_id"], "issuer": issuer}
    commit_authority_batch(aios_dir, [(permit_rel, permit), (evidence_rel, evidence), (event_rel, event)],
                           precondition=precondition)
    return permit


__all__ = ["GatewayRetryPermitError", "issue_gateway_retry_permit"]
