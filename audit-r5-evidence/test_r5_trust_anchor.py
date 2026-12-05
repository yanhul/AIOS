"""R5: L6 selects every Gateway-retry trust anchor from deployment configuration.

The caller supplies only data to be verified (permit, signature, key_id). It can
no longer pass a signer, verifier, public key, keyring or secret-backed keyring,
and a permit signed by any key outside the deployment-pinned set is refused.
"""
import inspect
import json
import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import core.gateway_retry_permit as grp
from core.effect_authority import RETRY_APPROVE_SCOPE, RetryIssuerKeyring, gateway_retry_dispatch
from core.gateway_effect_adapter import GatewayTransportError, gateway_ticket_snapshot, retry_gateway_effect
from core.gateway_retry_authority import GatewayRetryPermitError, issue_gateway_retry_permit
from core.gateway_retry_permit import (
    PUBLIC_KEYS_ENV, GatewayRetryPermitInvalid, GatewayRetryPermitSigner, check_trusted_permit, trusted_verifier,
)
from core.mutation import TransitionError
from tests.retry_issuers import ISSUER_SECRETS
from tests.test_gateway_effect_adapter import (  # noqa: F401  (_deployment_trust is a fixture)
    _FakeGatewayRetryTransport, _deployment_trust, _effect_state, _gateway_retry_fixture,
    _issued_retry_permit, _signed_try_preflight_receipt, _try_receipt_keyring,
)

TRUST_PARAMS = {"signer", "verifier", "keyring", "retry_keyring", "operation_keyring", "public_key",
                "public_key_hex", "public_keyring", "secret", "attestation_secret", "trust", "registry"}
ANCHOR_ENVS = ("AIOS_RETRY_ISSUER_KEYRING", "AIOS_TRY_OPERATION_KEYRING",
               PUBLIC_KEYS_ENV, "AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE")


def _sign(signer, body):
    return dict(body, signature=signer._private_key.sign(grp.canonical_json(body).encode("utf-8")).hex())


def _response(ticket_state, permit_id):
    return {**ticket_state["effect_contract"], "ticket_id": "T-RETRY", "attempt_id": "T-RETRY:2",
            "attempt_number": 2, "fence": 2, "target_sha": "a" * 40,
            "retry_permit_id": permit_id, "replayed": False, "execute_allowed": True}


# --- API surface -------------------------------------------------------------

@pytest.mark.parametrize("fn", [issue_gateway_retry_permit, retry_gateway_effect, gateway_retry_dispatch,
                                check_trusted_permit, trusted_verifier])
def test_public_gateway_retry_api_takes_no_trust_material(fn):
    assert not TRUST_PARAMS & set(inspect.signature(fn).parameters), fn


# --- Reproducer r5_self_signed_permit.py, as a mandatory negative test ---------

def test_r5_self_signed_permit_and_self_chosen_anchors_are_refused_end_to_end(tmp_path, monkeypatch):
    """Before the fix (43e7a7c) this exact attacker reached DISPATCHED with NO deployment
    trust configured: own retry keyring + own TRY keyring + own Ed25519 signer/verifier."""
    for name in ANCHOR_ENVS:
        monkeypatch.delenv(name, raising=False)
    _c, _p, effect, dispatched, request_digest, _rd, ticket_state = _gateway_retry_fixture(tmp_path)
    now = time.time()
    receipt = _signed_try_preflight_receipt(request_id=dispatched["attempt_id"], request_digest=request_digest,
                                            repository="yanhul/AIOS", sha="a" * 40, attempt=1, now=now)
    secret = "attacker-chosen-secret-0001"
    attacker_keyring = RetryIssuerKeyring({"attacker": {"secret": secret, "scopes": [RETRY_APPROVE_SCOPE]}})
    attacker = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    transport = _FakeGatewayRetryTransport(ticket_state=ticket_state)
    base = dict(ticket_state=gateway_ticket_snapshot(transport, "T-RETRY"), ticket="T-RETRY",
                aios_dir=str(tmp_path), effect_id=effect["effect_id"], actor="aios",
                operation_receipt=receipt, issuer="attacker", reason="self-approved",
                issuer_secret=secret, now=now)
    # 1. the old injection call is not accepted any more
    with pytest.raises(TypeError):
        issue_gateway_retry_permit(**base, retry_keyring=attacker_keyring, signer=attacker,
                                   operation_keyring=_try_receipt_keyring())
    # 2. without deployment anchors nothing can be issued (fail closed)
    with pytest.raises(GatewayRetryPermitError):
        issue_gateway_retry_permit(**base)
    assert not (tmp_path / "gateway_retry_permits").exists()
    # 3. a self-signed permit planted in aios_dir is refused by L2 and L6, also when the
    #    attacker's own public key is the one named in the permit
    fields = {k: "x" for k in grp.PERMIT_FIELDS}
    fields.update(type=grp.PERMIT_TYPE, algorithm="Ed25519", key_id=attacker.key_id,
                  permit_id="GRP-" + "c" * 32, issued_at=now, expires_at=now + 60)
    planted = _sign(attacker, fields)
    (tmp_path / "gateway_retry_permits").mkdir()
    (tmp_path / "gateway_retry_permits" / (planted["permit_id"] + ".json")).write_text(json.dumps(planted))
    assert attacker.verifier().verify(planted)                    # cryptographically valid
    with pytest.raises(GatewayRetryPermitInvalid):
        check_trusted_permit(planted)
    with pytest.raises(GatewayTransportError, match="rejected before transport"):
        retry_gateway_effect(transport, ticket="T-RETRY", aios_dir=str(tmp_path), effect_id=effect["effect_id"],
                             actor="aios", provider="try.repair", retry_permit=planted)
    with pytest.raises(TransitionError, match="rejected at AIOS mapping boundary"):
        gateway_retry_dispatch(str(tmp_path), effect["effect_id"], "aios", "try.repair",
                               _response(ticket_state, planted["permit_id"]), planted)
    assert transport.retry_calls == 0
    assert _effect_state(tmp_path, effect["effect_id"])["state"] == "UNKNOWN"


def test_self_signed_permit_refused_while_deployment_trust_is_configured(tmp_path, _deployment_trust):
    """With the real deployment set pinned, an attacker key is still refused at L6 even when
    the attacker copies every bound field of a genuine permit."""
    effect, _signer, transport, record = _issued_retry_permit(tmp_path, time.time())
    attacker = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    body = {k: record[k] for k in grp.PERMIT_FIELDS}
    body["key_id"] = attacker.key_id
    forged = _sign(attacker, body)
    (tmp_path / "gateway_retry_permits" / (record["permit_id"] + ".json")).write_text(json.dumps(forged))
    with pytest.raises(TransitionError, match="not trusted by the deployment"):
        gateway_retry_dispatch(str(tmp_path), effect["effect_id"], "aios", "try.repair",
                               transport.retry_response, forged)
    assert transport.retry_calls == 0
    assert _effect_state(tmp_path, effect["effect_id"])["state"] == "UNKNOWN"


# --- Deployment-pinned set: fail closed, rotation, revocation ------------------

def _pin(monkeypatch, value):
    monkeypatch.setenv(PUBLIC_KEYS_ENV, value if isinstance(value, str) else json.dumps(value))


@pytest.mark.parametrize("value", [
    None, "", "not json", "[]", "{}", '"str"',
    {"ed25519:" + "0" * 32: "zz"},                                     # not hex
    {"ed25519:" + "0" * 32: "ab" * 32},                                # key_id does not match key
    {"k": "AB" * 32},                                                   # uppercase / not canonical
], ids=["missing", "empty", "not-json", "list", "empty-object", "string", "bad-hex", "id-mismatch", "upper"])
def test_pinned_set_missing_or_malformed_fails_closed(monkeypatch, value):
    signer = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    if value is None:
        monkeypatch.delenv(PUBLIC_KEYS_ENV, raising=False)
    else:
        _pin(monkeypatch, value)
    with pytest.raises(GatewayRetryPermitInvalid):
        trusted_verifier(signer.key_id)


def test_one_invalid_entry_poisons_the_whole_pinned_set(monkeypatch):
    good = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    _pin(monkeypatch, {good.key_id: good.public_key_hex, "ed25519:" + "1" * 32: "ab" * 32})
    with pytest.raises(GatewayRetryPermitInvalid):
        trusted_verifier(good.key_id)


@pytest.mark.parametrize("key_id", [None, 7, "", "ed25519:" + "f" * 32])
def test_unknown_or_non_string_key_id_is_refused(monkeypatch, key_id):
    good = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    _pin(monkeypatch, {good.key_id: good.public_key_hex})
    with pytest.raises(GatewayRetryPermitInvalid, match="not trusted by the deployment"):
        trusted_verifier(key_id)


def test_rotation_both_pinned_keys_verify_and_removal_revokes(monkeypatch):
    old, new = (GatewayRetryPermitSigner(Ed25519PrivateKey.generate()) for _ in range(2))
    now = grp.authority_now()
    fields = {k: "x" for k in set(grp.PERMIT_FIELDS) - {"key_id", "type", "algorithm", "permit_id"}}
    fields.update(issued_at=now, expires_at=now + 60)
    p_old, p_new = old.sign(fields), new.sign(fields)
    _pin(monkeypatch, {old.key_id: old.public_key_hex, new.key_id: new.public_key_hex})
    assert check_trusted_permit(p_old) and check_trusted_permit(p_new)
    _pin(monkeypatch, {new.key_id: new.public_key_hex})          # old key revoked
    with pytest.raises(GatewayRetryPermitInvalid, match="not trusted"):
        check_trusted_permit(p_old)
    assert check_trusted_permit(p_new)


def test_validity_window_still_enforced_with_trusted_key(monkeypatch):
    signer = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    _pin(monkeypatch, {signer.key_id: signer.public_key_hex})
    now = grp.authority_now()
    fields = {k: "x" for k in set(grp.PERMIT_FIELDS) - {"key_id", "type", "algorithm", "permit_id"}}
    fields.update(issued_at=now - 400, expires_at=now - 100)
    with pytest.raises(GatewayRetryPermitInvalid, match="expired"):
        check_trusted_permit(signer.sign(fields))


# --- Issuance: L6 loads its own signing key and refuses an untrusted one -------

def _issue(tmp_path, issuer="operator:test", secret=None):
    _c, _p, effect, dispatched, request_digest, _rd, ticket_state = _gateway_retry_fixture(tmp_path)
    now = time.time()
    receipt = _signed_try_preflight_receipt(request_id=dispatched["attempt_id"], request_digest=request_digest,
                                            repository="yanhul/AIOS", sha="a" * 40, attempt=1, now=now)
    return issue_gateway_retry_permit(
        ticket_state=gateway_ticket_snapshot(_FakeGatewayRetryTransport(ticket_state=ticket_state), "T-RETRY"),
        ticket="T-RETRY", aios_dir=str(tmp_path), effect_id=effect["effect_id"], actor="aios",
        operation_receipt=receipt, issuer=issuer, reason="r",
        issuer_secret=ISSUER_SECRETS.get(issuer, "x" * 24) if secret is None else secret, now=now)


def test_issuance_signing_key_outside_pinned_set_is_refused(tmp_path, monkeypatch, _deployment_trust):
    other = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    _pin(monkeypatch, {other.key_id: other.public_key_hex})
    with pytest.raises(GatewayRetryPermitError, match="untrusted"):
        _issue(tmp_path)
    assert not (tmp_path / "gateway_retry_permits").exists()


def test_issuance_without_deployment_signing_key_is_refused(tmp_path, monkeypatch, _deployment_trust):
    monkeypatch.delenv("AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE")
    with pytest.raises(GatewayRetryPermitError, match="signing key"):
        _issue(tmp_path)
    assert not (tmp_path / "gateway_retry_permits").exists()


@pytest.mark.parametrize("issuer,secret", [
    ("operator:readonly", "readonly-operator-secret"),     # valid secret, wrong scope
    ("operator:revoked", "revoked-operator-secret"),       # revoked principal
    ("operator:unknown", "unknown-operator-secret-01"),    # not in the deployment keyring
    ("operator:test", "wrong-secret-for-operator-x"),      # wrong credential
])
def test_authorization_is_still_decided_by_the_deployment_issuer_keyring(tmp_path, _deployment_trust, issuer, secret):
    """Valid RetryPermit signing key does not imply authorization: the issuer decision is
    checked against the deployment keyring (scope / revocation / credential)."""
    with pytest.raises(Exception) as info:
        _issue(tmp_path, issuer=issuer, secret=secret)
    assert not isinstance(info.value, TypeError)
    assert not (tmp_path / "gateway_retry_permits").exists()


def test_deployment_path_still_dispatches(tmp_path, _deployment_trust):
    effect, signer, transport, record = _issued_retry_permit(tmp_path, time.time())
    assert record["key_id"] == json.loads(os.environ[PUBLIC_KEYS_ENV]).popitem()[0] == signer.key_id
    result = retry_gateway_effect(transport, ticket="T-RETRY", aios_dir=str(tmp_path), effect_id=effect["effect_id"],
                                  actor="aios", provider="try.repair", retry_permit=record)
    assert result["effect"]["state"] == "DISPATCHED" and transport.retry_calls == 1
