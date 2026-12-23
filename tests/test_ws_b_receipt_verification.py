"""WS-B (receipt signing & verification) adversarial tests.

The verifier (L6 ``observe``) holds Ed25519 public keys only, taken from the
deployment pin; the private key stays with the workload (simulated here by a
test-side signer). Every row below must leave the effect DISPATCHED.
"""
from __future__ import annotations

import ast
import json
import time
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.effect_authority import ProviderAuthenticationError, ProviderKeyring
from core.mutation import TransitionError
from core.provider_ed25519 import ED25519_KEYRING_ENV, Ed25519ReceiptSigner, ProviderPublicKeyring
from tests.provider_keys import _ed25519_private, ed25519_keyring_spec
from tests.test_ws_a_authority_state import CAPABILITY, make_world, unknown_effect

REPO = Path(__file__).resolve().parents[1]
ISSUER = "ws-b-workload-key"


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv(ED25519_KEYRING_ENV, json.dumps(ed25519_keyring_spec(ISSUER, provider=CAPABILITY)))
    return make_world(tmp_path, max_attempts=2)


def dispatched(world, op="op-1"):
    effect = ea.create_effect(world["aios"], world["contract_id"], op, world["actor"], world["permit_id"],
                              "external_effect")
    return ea.dispatch(world["aios"], effect["effect_id"], world["actor"], f"{effect['effect_id']}:attempt:1",
                       CAPABILITY)


def receipt(effect, *, label=ISSUER, outcome="OBSERVED_SUCCESS", observation=None, now=None, ttl=300, **over):
    observation = observation or {"status": "ok"}
    signed_effect = {**effect, **over}
    auth = Ed25519ReceiptSigner(CAPABILITY, _ed25519_private(label), ttl_seconds=ttl).sign(
        effect=signed_effect, attempt_id=effect["attempt_id"], provider_operation_id="op-1", outcome=outcome,
        observation=observation, now=now)
    return {"provider": CAPABILITY, "provider_operation_id": "op-1", "effect_id": effect["effect_id"],
            "attempt_id": effect["attempt_id"], "observation": observation, "authentication": auth}


def observe(world, effect, obs, outcome="OBSERVED_SUCCESS", **kw):
    return ea.observe(world["aios"], effect["effect_id"], world["actor"], outcome, obs, **kw)


def state(world, effect):
    return ea.read_validated_effect(world["aios"], effect["effect_id"])["state"]


def rejected(world, effect, obs, match, exc=ProviderAuthenticationError, **kw):
    with pytest.raises(exc, match=match):
        observe(world, effect, obs, **kw)
    assert state(world, effect) == "DISPATCHED"


def test_control_valid_ed25519_receipt_is_accepted(world):
    effect = dispatched(world)
    assert observe(world, effect, receipt(effect))["state"] == "OBSERVED_SUCCESS"


def test_forged_signature_rejected(world):
    effect = dispatched(world)
    obs = receipt(effect)
    sig = obs["authentication"]["signature"]
    obs["authentication"]["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
    rejected(world, effect, obs, "signature is invalid")


def test_wrong_issuer_rejected(world):
    effect = dispatched(world)
    rejected(world, effect, receipt(effect, label="attacker-key"), "key_id does not match")


def test_wrong_audience_store_rejected(world):
    effect = dispatched(world)
    rejected(world, effect, receipt(effect, store_id="AS-" + "0" * 32), "signature is invalid")


def test_wrong_scope_receipt_type_rejected(world):
    effect = dispatched(world)
    obs = receipt(effect)
    obs["authentication"]["type"] = ea.PROVIDER_RECEIPT_TYPE
    rejected(world, effect, obs, "malformed|schema")


def test_wrong_contract_or_permit_binding_rejected(world):
    effect = dispatched(world)
    rejected(world, effect, receipt(effect, permit_id="PM-other"), "permit_id binding mismatch")


def test_expired_receipt_rejected(world):
    effect = dispatched(world)
    rejected(world, effect, receipt(effect, now=time.time() - 4000, ttl=300), "expired")


def test_future_receipt_rejected(world):
    effect = dispatched(world)
    rejected(world, effect, receipt(effect, now=time.time() + 3600, ttl=300), "future")


def test_revoked_key_rejected(world, monkeypatch):
    effect = dispatched(world)
    monkeypatch.setenv(ED25519_KEYRING_ENV, json.dumps(ed25519_keyring_spec(ISSUER, provider=CAPABILITY,
                                                                              revoked=True)))
    rejected(world, effect, receipt(effect), "revoked")


def test_replay_of_consumed_receipt_rejected(world):
    effect = dispatched(world)
    obs = receipt(effect)
    observe(world, effect, obs)
    with pytest.raises(TransitionError):
        observe(world, effect, obs)
    other = dispatched(world, "op-2")
    replay = {**obs, "effect_id": other["effect_id"], "attempt_id": other["attempt_id"]}
    rejected(world, other, replay, "signature is invalid|already been consumed")


def test_modified_observation_digest_rejected(world):
    effect = dispatched(world)
    obs = receipt(effect)
    obs["observation"] = {"status": "ok", "extra": "smuggled"}
    rejected(world, effect, obs, "signature is invalid")


def test_modified_outcome_rejected(world):
    effect = dispatched(world)
    with pytest.raises(ProviderAuthenticationError, match="signature is invalid"):
        observe(world, effect, receipt(effect, outcome="OBSERVED_FAILURE"), outcome="OBSERVED_SUCCESS")
    assert state(world, effect) == "DISPATCHED"


def test_wrong_effect_identity_rejected(world):
    a, b = dispatched(world, "op-a"), dispatched(world, "op-b")
    obs = receipt(a)
    moved = {**obs, "effect_id": b["effect_id"], "attempt_id": b["attempt_id"]}
    rejected(world, b, moved, "signature is invalid")


def test_caller_controlled_clock_refused_at_every_l6_entry(world):
    effect = dispatched(world)
    rejected(world, effect, receipt(effect, now=time.time() - 4000), "caller-supplied clock",
             exc=TransitionError, now=time.time() - 4000 + 10)
    with pytest.raises(TransitionError, match="caller-supplied clock"):
        ea.retry_dispatch(world["aios"], effect["effect_id"], world["actor"], "x:attempt:2", CAPABILITY, 2,
                          "RA-" + "0" * 32, now=1.0)
    with pytest.raises(TransitionError, match="caller-supplied clock"):
        ea.gateway_retry_dispatch(world["aios"], effect["effect_id"], world["actor"], CAPABILITY, {}, {},
                                  now=1.0)


def test_caller_supplied_public_keyring_cannot_replace_trust_root(world):
    effect = dispatched(world)
    attacker = ProviderPublicKeyring(ed25519_keyring_spec("attacker-key", provider=CAPABILITY))
    rejected(world, effect, receipt(effect, label="attacker-key"), "does not match the deployment-pinned",
             provider_public_keyring=attacker)


def test_duck_typed_keyring_subclass_refused(world):
    class Permissive(ProviderPublicKeyring):
        def verify(self, *args, **kwargs):
            return None

    effect = dispatched(world)
    fake = Permissive(ed25519_keyring_spec(ISSUER, provider=CAPABILITY))
    obs = receipt(effect)
    obs["authentication"]["signature"] = "0" * 128
    rejected(world, effect, obs, "deployment-supplied Ed25519 public keyring", provider_public_keyring=fake)


def test_caller_supplied_hmac_keyring_cannot_replace_trust_root(tmp_path, monkeypatch):
    # HMAC path (non-Ed25519 provider): the caller registers its own secret.
    world = make_world(tmp_path, max_attempts=2)
    effect = dispatched(world)
    from tests.provider_keys import sign_observation
    obs = {"provider": CAPABILITY, "provider_operation_id": "op-1", "effect_id": effect["effect_id"],
           "attempt_id": effect["attempt_id"], "observation": {"status": "ok"}}
    forged = sign_observation(effect, obs, as_provider=CAPABILITY, secret="attacker-chosen-secret-0001")
    ring = ProviderKeyring({CAPABILITY: {"secret": "attacker-chosen-secret-0001",
                                         "scopes": [ea.PROVIDER_RECEIPT_SCOPE]}})
    rejected(world, effect, forged, "does not match the deployment-pinned", provider_keyring=ring)


def test_missing_trust_root_fails_closed(world, monkeypatch):
    effect = dispatched(world)
    monkeypatch.delenv(ED25519_KEYRING_ENV)
    monkeypatch.delenv(ea.PROVIDER_KEYRING_ENV)
    # Without the Ed25519 pin a non-required provider falls back to the HMAC
    # schema (DEFERRED item: HMAC removal); the Ed25519 receipt is still refused.
    rejected(world, effect, receipt(effect), "schema mismatch|trust root")


def test_missing_trust_root_for_ed25519_required_provider(world, monkeypatch):
    monkeypatch.setattr(ea._ed, "ED25519_REQUIRED_PROVIDERS", frozenset({CAPABILITY}))
    effect = dispatched(world)
    monkeypatch.delenv(ED25519_KEYRING_ENV)
    rejected(world, effect, receipt(effect), "deployment-supplied Ed25519 public keyring|trust root")


def test_gateway_permit_verifier_cannot_be_caller_supplied(world):
    effect, auth = unknown_effect(world)

    class Yes:
        def verify(self, permit):
            return True

    for impostor in (Yes(), object()):
        with pytest.raises(TransitionError, match="caller-supplied Gateway permit verifier"):
            ea.gateway_retry_dispatch(world["aios"], effect["effect_id"], world["actor"], CAPABILITY,
                                      {"execute_allowed": True, "replayed": False}, {"permit_id": "GRP-" + "0" * 32},
                                      signer=impostor)


def test_gateway_permit_trust_root_missing_fails_closed(world, monkeypatch):
    effect, auth = unknown_effect(world)
    monkeypatch.delenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", raising=False)
    with pytest.raises(TransitionError, match="trust root unavailable"):
        ea.gateway_retry_dispatch(world["aios"], effect["effect_id"], world["actor"], CAPABILITY,
                                  {"execute_allowed": True, "replayed": False}, {"permit_id": "GRP-" + "0" * 32})


def test_gateway_permit_verifier_holds_public_keys_only():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    from core.gateway_retry_permit import GatewayRetryPermitSigner, GatewayRetryPermitVerifier
    signer = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    verifier = GatewayRetryPermitVerifier({signer.key_id: signer.public_key_hex})
    assert all(isinstance(k, Ed25519PublicKey) for k in verifier._keys.values())
    assert not any(isinstance(v, Ed25519PrivateKey) for v in vars(type(verifier)).values())
    with pytest.raises(ValueError):
        GatewayRetryPermitVerifier({"ed25519:" + "0" * 32: signer.public_key_hex})  # key_id must match key


def test_l6_module_holds_no_signing_capability():
    """AST gate: the L6 verifier module never imports a private-key type or a signer."""
    tree = ast.parse((REPO / "core" / "effect_authority.py").read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names}
    forbidden = {"Ed25519PrivateKey", "GatewayRetryPermitSigner", "Ed25519ReceiptSigner", "load_pem_private_key"}
    assert not imported & forbidden
    source = (REPO / "core" / "effect_authority.py").read_text(encoding="utf-8")
    assert "PRIVATE_KEY_FILE" not in source


def test_public_keyring_refuses_private_material():
    spec = ed25519_keyring_spec(ISSUER, provider=CAPABILITY)
    spec[CAPABILITY]["private_key"] = "00" * 32
    with pytest.raises(ValueError, match="invalid fields"):
        ProviderPublicKeyring(spec)
