"""R5-class siblings outside the Gateway retry chain: observe(provider_keyring=) and
retry_dispatch(keyring=). Deployment keyrings are REMOVED from the environment; the
attacker brings its own. Prints VULNERABLE/REJECTED, asserts nothing."""
from core.effect_authority import (PROVIDER_KEYRING_ENV, PROVIDER_RECEIPT_SCOPE, RETRY_KEYRING_ENV,
    RETRY_APPROVE_SCOPE, ProviderKeyring, RetryIssuerKeyring, dispatch, issue_retry_authorization,
    observe, retry_dispatch, unknown)
from tests.provider_keys import sign_observation
from tests.test_m6_effect_authority import _effect

ACTOR, PROVIDER = "agent-1", "provider-1"
SECRET = "attacker-own-secret-00001"


def test_observe_with_caller_keyring(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(PROVIDER_KEYRING_ENV, raising=False)
    effect = _effect(tmp_path)
    aid = effect["effect_id"] + ":attempt:1"
    dispatch(str(tmp_path), effect["effect_id"], ACTOR, aid, PROVIDER)
    obs = {"effect_id": effect["effect_id"], "attempt_id": aid, "provider": PROVIDER,
           "provider_operation_id": "op-1", "observation": {"status": "ok"}}
    forged = sign_observation(effect, obs, secret=SECRET)
    ring = ProviderKeyring({PROVIDER: {"secret": SECRET, "scopes": [PROVIDER_RECEIPT_SCOPE]}})
    try:
        done = observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", forged, provider_keyring=ring)
        print("SIBLING observe: VULNERABLE state=" + done["state"])
    except Exception as exc:
        print("SIBLING observe: REJECTED", type(exc).__name__, str(exc)[:100])


def test_retry_dispatch_with_caller_keyring(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(RETRY_KEYRING_ENV, raising=False)
    effect = _effect(tmp_path)
    dispatch(str(tmp_path), effect["effect_id"], ACTOR, effect["effect_id"] + ":attempt:1", PROVIDER)
    unknown(str(tmp_path), effect["effect_id"], ACTOR, "timeout")
    ring = RetryIssuerKeyring({"attacker": {"secret": SECRET, "scopes": [RETRY_APPROVE_SCOPE]}})
    try:
        auth = issue_retry_authorization(str(tmp_path), effect["effect_id"], ACTOR, 2, "attacker", "self",
                                         issuer_secret=SECRET, keyring=ring)
        done = retry_dispatch(str(tmp_path), effect["effect_id"], ACTOR, effect["effect_id"] + ":attempt:2",
                              PROVIDER, 2, auth, keyring=ring)
        print("SIBLING retry_dispatch: VULNERABLE state=" + done["state"])
    except Exception as exc:
        print("SIBLING retry_dispatch: REJECTED", type(exc).__name__, str(exc)[:100])
