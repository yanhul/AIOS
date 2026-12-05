"""R5 end-to-end reproducer, version-agnostic (baseline 43e7a7c and the fix).

Attacker = caller of the public API that may also write files under aios_dir
(F-03 comment: aios_dir is not a trust anchor). The deployment configures NO
trust anchor at all for this scenario. Outcome is printed as VULNERABLE or
REJECTED; the test asserts nothing so it reports on both versions.
"""
import inspect, json, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.effect_authority import RETRY_APPROVE_SCOPE, RetryIssuerKeyring
from core.gateway_effect_adapter import gateway_ticket_snapshot, retry_gateway_effect
from core.gateway_retry_authority import issue_gateway_retry_permit
from core.gateway_retry_permit import GatewayRetryPermitSigner
from tests.test_gateway_effect_adapter import (
    _FakeGatewayRetryTransport, _gateway_retry_fixture, _signed_try_preflight_receipt, _try_receipt_keyring)

ANCHOR_ENVS = ("AIOS_RETRY_ISSUER_KEYRING", "AIOS_TRY_OPERATION_KEYRING",
               "AIOS_GATEWAY_RETRY_PUBLIC_KEYS", "AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE")


def test_r5_caller_chosen_anchors_drive_unknown_to_dispatched(tmp_path, monkeypatch, capsys):
    for name in ANCHOR_ENVS:
        monkeypatch.delenv(name, raising=False)
    _c, _p, effect, dispatched, request_digest, _rd, ticket_state = _gateway_retry_fixture(tmp_path)
    now = time.time()
    receipt = _signed_try_preflight_receipt(request_id=dispatched["attempt_id"], request_digest=request_digest,
                                            repository="yanhul/AIOS", sha="a" * 40, attempt=1, now=now)
    attacker_secret = "attacker-chosen-secret-0001"
    attacker_keyring = RetryIssuerKeyring({"attacker": {"secret": attacker_secret, "scopes": [RETRY_APPROVE_SCOPE]}})
    attacker_signer = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    transport = _FakeGatewayRetryTransport(ticket_state=ticket_state)
    injected = {"retry_keyring": attacker_keyring, "signer": attacker_signer,
                "operation_keyring": _try_receipt_keyring()}
    accepts = set(inspect.signature(issue_gateway_retry_permit).parameters)
    print("issue_gateway_retry_permit trust params:", sorted(set(injected) & accepts))
    try:
        permit = issue_gateway_retry_permit(
            ticket_state=gateway_ticket_snapshot(transport, "T-RETRY"), ticket="T-RETRY",
            aios_dir=str(tmp_path), effect_id=effect["effect_id"], actor="aios",
            operation_receipt=receipt, issuer="attacker", reason="self-approved",
            issuer_secret=attacker_secret, now=now, **injected)
    except Exception as exc:
        print("R5 RESULT: REJECTED at issuance:", type(exc).__name__, str(exc)[:120])
        return
    transport.retry_response = {
        **ticket_state["effect_contract"], "ticket_id": "T-RETRY", "attempt_id": "T-RETRY:2",
        "attempt_number": 2, "fence": 2, "target_sha": "a" * 40,
        "retry_permit_id": permit["permit_id"], "replayed": False, "execute_allowed": True}
    try:
        result = retry_gateway_effect(
            transport, ticket="T-RETRY", aios_dir=str(tmp_path), effect_id=effect["effect_id"],
            actor="aios", provider="try.repair", retry_permit=permit,
            verifier=attacker_signer.verifier(), retry_keyring=attacker_keyring)
    except Exception as exc:
        print("R5 RESULT: REJECTED at dispatch:", type(exc).__name__, str(exc)[:120])
        return
    print("R5 RESULT: VULNERABLE state=%s gateway_calls=%d" % (result["effect"]["state"], transport.retry_calls))
