"""Reproducers for R5-F7-01 and AUTH-CLOCK-01. Prints VULNERABLE/REJECTED lines; asserts nothing.

Runs unchanged on the base (43e7a7c + R5) and on the fix: where the fix removed a
parameter the call raises TypeError, which is reported as REJECTED.
"""
import inspect
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core import trusted_test_evidence as tte
from core.effect_authority import dispatch, issue_retry_authorization, observe, retry_dispatch, unknown
from core.repair_reconcile import reconcile_repair
from core.try_operation_receipt import KEYRING_ENV as TRY_KEYRING_ENV, SIGNED_FIELDS, verify_try_operation_receipt
from tests.provider_keys import sign_observation
from tests.retry_issuers import ISSUER_SECRETS
from tests.test_m6_effect_authority import _effect
from tests.f7_audit_support import Repo
from tests.test_f7_rt01_self_attestation import GOOD, _statement
from tests.try_operation_receipt_fixtures import PUBLIC_KEY_B64, sign_receipt

ACTOR, PROVIDER = "agent-1", "provider-1"
OLD = time.time() - 30 * 24 * 3600          # 30 days ago: every receipt signed then is long expired


def _report(name, fn):
    try:
        print(f"REPRO {name}: VULNERABLE {fn()}")
    except TypeError as exc:
        print(f"REPRO {name}: REJECTED TypeError {str(exc)[:90]}")
    except Exception as exc:
        print(f"REPRO {name}: REJECTED {type(exc).__name__}: {str(exc)[:110]}")


@pytest.fixture
def repo():
    r = Repo()
    yield r
    r.cleanup()


# ---------------------------------------------------------------- R5-F7-01

def test_r5_f7_01_caller_keyring(repo, monkeypatch):
    attacker = tte.TestRunnerSigner(Ed25519PrivateKey.generate())        # caller creates its own key
    kr = tte.TestRunnerKeyring({attacker.key_id: {"public_key": attacker.public_key_hex}})
    att = _statement(repo, attacker, GOOD)                                # and signs a PASS attestation
    kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, trusted_repo=str(repo.repo))

    monkeypatch.delenv(tte.TEST_RUNNER_KEYRING_ENV, raising=False)       # no deployment anchor at all

    try:
        tte.verify_test_attestation(att, keyring=kr, **kw)
        print("REPRO R5-F7-01 caller keyring, no deployment anchor: VULNERABLE end-to-end (PASS returned)")
    except tte.IndependentAttestationUnavailable as exc:
        print("REPRO R5-F7-01 caller keyring, no deployment anchor: CODE-LEVEL VULNERABLE (signature + every "
              "binding accepted with the caller's key; stopped only by final gate F7-RT-01:", str(exc)[:50] + ")")
    except TypeError as exc:
        print("REPRO R5-F7-01 caller keyring, no deployment anchor: REJECTED TypeError", str(exc)[:80])
    except tte.TestEvidenceUnknown as exc:
        print("REPRO R5-F7-01 caller keyring, no deployment anchor: REJECTED", str(exc)[:100])

    _report("R5-F7-01 no caller keyring, no deployment anchor",
            lambda: tte.verify_test_attestation(att, **kw))
    legit = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    monkeypatch.setenv(tte.TEST_RUNNER_KEYRING_ENV, json.dumps({legit.key_id: {"public_key": legit.public_key_hex}}))
    _report("R5-F7-01 attacker attestation vs deployment anchor",
            lambda: tte.verify_test_attestation(att, **kw))
    params = set(inspect.signature(reconcile_repair).parameters)
    print("REPRO R5-F7-01 reconcile_repair forwards a runner keyring:",
          "VULNERABLE (test_runner_keyring param)" if "test_runner_keyring" in params else "REJECTED (no param)")


# ---------------------------------------------------------------- AUTH-CLOCK-01

def _disp(tmp_path):
    e = _effect(tmp_path)
    return dispatch(str(tmp_path), e["effect_id"], ACTOR, e["effect_id"] + ":attempt:1", PROVIDER)


def _obs(e):
    return {"effect_id": e["effect_id"], "attempt_id": e["attempt_id"], "provider": PROVIDER,
            "provider_operation_id": "op-1", "observation": {"status": "ok"}}


def test_clock_observe(tmp_path):
    e = _disp(tmp_path)
    expired = sign_observation(e, _obs(e), now=OLD)
    _report("AUTH-CLOCK-01 observe(now=old) on expired receipt",
            lambda: observe(str(tmp_path), e["effect_id"], ACTOR, "OBSERVED_SUCCESS", expired, now=OLD + 1)["state"])
    _report("AUTH-CLOCK-01 observe() on expired receipt (L6 clock)",
            lambda: observe(str(tmp_path), e["effect_id"], ACTOR, "OBSERVED_SUCCESS", expired)["state"])


def _old_auth(tmp_path, e):
    """An authorization issued 30 days ago (base: via now=; fix: via the test clock seam)."""
    try:
        return issue_retry_authorization(str(tmp_path), e["effect_id"], ACTOR, 2, "operator:x", "r",
                                         issuer_secret=ISSUER_SECRETS["operator:x"], now=OLD)
    except TypeError:
        from tests.authority_clock import call_at
        return call_at(OLD, issue_retry_authorization, str(tmp_path), e["effect_id"], ACTOR, 2, "operator:x", "r",
                       issuer_secret=ISSUER_SECRETS["operator:x"])


def test_clock_retry(tmp_path):
    e = _disp(tmp_path)
    unknown(str(tmp_path), e["effect_id"], ACTOR, "timeout")
    _report("AUTH-CLOCK-01 issue_retry_authorization(now=old) caller-chosen issuance time",
            lambda: "issued_at=%.0f" % issue_retry_authorization(
                str(tmp_path), e["effect_id"], ACTOR, 2, "operator:x", "r",
                issuer_secret=ISSUER_SECRETS["operator:x"], now=OLD)["issued_at"])


def test_clock_retry_dispatch(tmp_path):
    e = _disp(tmp_path)
    unknown(str(tmp_path), e["effect_id"], ACTOR, "timeout")
    auth = _old_auth(tmp_path, e)
    aid = e["effect_id"] + ":attempt:2"
    _report("AUTH-CLOCK-01 retry_dispatch(now=old) on expired authorization",
            lambda: retry_dispatch(str(tmp_path), e["effect_id"], ACTOR, aid, PROVIDER, 2, auth, now=OLD + 1)["state"])
    _report("AUTH-CLOCK-01 retry_dispatch() on expired authorization (L6 clock)",
            lambda: retry_dispatch(str(tmp_path), e["effect_id"], ACTOR, aid, PROVIDER, 2, auth)["state"])


def test_clock_try_receipt(monkeypatch):
    monkeypatch.setenv(TRY_KEYRING_ENV, json.dumps({"try.repair": {
        "key_id": "try-op-test-v1", "public_key": PUBLIC_KEY_B64,
        "scopes": ["try.operation.receipt.verify"], "revoked": False}}))
    exp = {"request_id": "EF-1:attempt:1", "request_digest": "b" * 64, "repository": "o/r", "sha": "c" * 40,
           "attempt": 1}
    body = {"type": "TRY_PROPOSAL_OPERATION_RECEIPT_V1", "issuer": "try.repair", "key_id": "try-op-test-v1",
            "receipt_id": "TR-" + "a" * 32, **exp, "status": "FAILED", "execution_state": "NOT_SUBMITTED",
            "failure_code": "provider_not_configured", "proposal_digest": None,
            "issued_at": OLD, "expires_at": OLD + 300, "algorithm": "Ed25519"}
    receipt = sign_receipt(body, SIGNED_FIELDS)
    _report("AUTH-CLOCK-01 verify_try_operation_receipt(now=old) on expired receipt",
            lambda: "proven_not_submitted=%s" % verify_try_operation_receipt(receipt, now=OLD + 1, **exp)[
                "proven_not_submitted"])
    _report("AUTH-CLOCK-01 verify_try_operation_receipt() on expired receipt (L6 clock)",
            lambda: "proven_not_submitted=%s" % verify_try_operation_receipt(receipt, **exp)["proven_not_submitted"])


def test_clock_reconcile_repair(tmp_path, monkeypatch):
    """reconcile_repair(now=): the caller's clock decides receipt validity (shown by moving it past expiry:
    a receipt that is valid by the real clock is judged expired at the caller's time)."""
    from tests.test_repair_reconcile import _call, _case
    aios, kwargs, effect = _case(tmp_path, monkeypatch)
    kw = {k: v for k, v in kwargs.items() if not k.startswith("_")}
    try:
        reconcile_repair(aios, now=time.time() + 10 ** 6, **kw)
        print("REPRO AUTH-CLOCK-01 reconcile_repair(now=): accepted")
    except TypeError as exc:
        print("REPRO AUTH-CLOCK-01 reconcile_repair(now=): REJECTED TypeError", str(exc)[:80])
    except Exception as exc:
        honoured = "expired" in str(exc)
        print("REPRO AUTH-CLOCK-01 reconcile_repair(now=):",
              "VULNERABLE (caller clock decided validity:" if honoured else "OTHER (",
              type(exc).__name__, str(exc)[:80] + ")")
