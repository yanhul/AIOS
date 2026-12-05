"""R5 reproducers: attacker brings its own trust anchor. Prints VULNERABLE/REJECTED; asserts nothing."""
import base64, json, time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.effect_authority import (PROVIDER_KEYRING_ENV, PROVIDER_RECEIPT_SCOPE, RETRY_KEYRING_ENV,
    RETRY_APPROVE_SCOPE, ProviderKeyring, RetryIssuerKeyring, dispatch, issue_retry_authorization,
    observe, retry_dispatch, unknown)
from core.provider_ed25519 import ED25519_KEYRING_ENV, Ed25519ReceiptSigner, ProviderPublicKeyring
from core.try_operation_receipt import KEYRING_ENV, SIGNED_FIELDS, TryOperationReceiptKeyring, verify_try_operation_receipt
from tests.provider_keys import sign_observation
from tests.test_m6_effect_authority import _effect

ACTOR, PROVIDER, SECRET = "agent-1", "provider-1", "attacker-own-secret-00001"


def _report(name, fn):
    try:
        print(f"R5 {name}: VULNERABLE {fn()}")
    except Exception as exc:
        print(f"R5 {name}: REJECTED {type(exc).__name__}: {str(exc)[:90]}")


def _disp(tmp_path):
    e = _effect(tmp_path)
    return dispatch(str(tmp_path), e["effect_id"], ACTOR, e["effect_id"] + ":attempt:1", PROVIDER)


def _obs(e):
    return {"effect_id": e["effect_id"], "attempt_id": e["attempt_id"], "provider": PROVIDER,
            "provider_operation_id": "op-1", "observation": {"status": "ok"}}


def test_observe_hmac(tmp_path, monkeypatch):
    monkeypatch.delenv(PROVIDER_KEYRING_ENV, raising=False)
    e = _disp(tmp_path)
    ring = ProviderKeyring({PROVIDER: {"secret": SECRET, "scopes": [PROVIDER_RECEIPT_SCOPE]}})
    _report("observe(provider_keyring=)", lambda: observe(
        str(tmp_path), e["effect_id"], ACTOR, "OBSERVED_SUCCESS",
        sign_observation(e, _obs(e), secret=SECRET), provider_keyring=ring)["state"])


def test_observe_ed25519(tmp_path, monkeypatch):
    monkeypatch.delenv(ED25519_KEYRING_ENV, raising=False)
    e = _disp(tmp_path)
    s = Ed25519ReceiptSigner(PROVIDER, Ed25519PrivateKey.generate())
    o = _obs(e)
    forged = {**o, "authentication": s.sign(effect=e, attempt_id=o["attempt_id"], provider_operation_id="op-1",
                                            outcome="OBSERVED_SUCCESS", observation=o["observation"])}
    ring = ProviderPublicKeyring({PROVIDER: {"key_id": s.key_id, "public_key": s.public_key_hex}})
    _report("observe(provider_public_keyring=)", lambda: observe(
        str(tmp_path), e["effect_id"], ACTOR, "OBSERVED_SUCCESS", forged, provider_public_keyring=ring)["state"])


def test_retry(tmp_path, monkeypatch):
    monkeypatch.delenv(RETRY_KEYRING_ENV, raising=False)
    e = _disp(tmp_path)
    unknown(str(tmp_path), e["effect_id"], ACTOR, "timeout")
    ring = RetryIssuerKeyring({"attacker": {"secret": SECRET, "scopes": [RETRY_APPROVE_SCOPE]}})

    def go():
        a = issue_retry_authorization(str(tmp_path), e["effect_id"], ACTOR, 2, "attacker", "self",
                                      issuer_secret=SECRET, keyring=ring)
        return "issue_ok;" + retry_dispatch(str(tmp_path), e["effect_id"], ACTOR, e["effect_id"] + ":attempt:2",
                                            PROVIDER, 2, a, keyring=ring)["state"]
    _report("issue_retry_authorization+retry_dispatch(keyring=)", go)


def test_try_receipt(monkeypatch):
    monkeypatch.delenv(KEYRING_ENV, raising=False)
    k = Ed25519PrivateKey.generate()
    now = time.time()
    exp = {"request_id": "EF-1:attempt:1", "request_digest": "b" * 64, "repository": "o/r", "sha": "c" * 40,
           "attempt": 1}
    body = {"type": "TRY_PROPOSAL_OPERATION_RECEIPT_V1", "issuer": "try.repair", "key_id": "atk",
            "receipt_id": "TR-" + "a" * 32, **exp, "status": "FAILED", "execution_state": "NOT_SUBMITTED",
            "failure_code": "provider_not_configured", "proposal_digest": None,
            "issued_at": now, "expires_at": now + 300, "algorithm": "Ed25519"}
    payload = json.dumps({f: body[f] for f in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode()
    body["signature"] = base64.b64encode(k.sign(payload)).decode()
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw,
                                                       serialization.PublicFormat.Raw)).decode()
    ring = TryOperationReceiptKeyring({"try.repair": {"key_id": "atk", "public_key": pub,
                                                      "scopes": ["try.operation.receipt.verify"], "revoked": False}})
    _report("verify_try_operation_receipt(keyring=)", lambda: "proven_not_submitted=%s" %
            verify_try_operation_receipt(body, keyring=ring, **exp)["proven_not_submitted"])
