# AIOS-CONTRACT: A provider receipt authorizes at most ONE OBSERVED_* transition, in ONE
#                authority store, for one exact contract/permit/effect/attempt/provider/
#                operation/outcome/observation inside its validity window. Consumption and
#                the state transition are a single journaled L5 batch.
# AIOS-REGRESSION: F3/F4 — no store binding, no explicit one-time consumption ledger.
import json
import multiprocessing
import os
import shutil

import pytest

from core import effect_authority as ea
from core import mutation
from core.authority_store import STORE_ID_ENV, load_store_identity
from core.effect_authority import ProviderAuthenticationError, dispatch, observe
from core.mutation import RecoveryQuarantineError, TransitionError, recover_pending
from tests.provider_keys import sign_observation
from tests.test_m6_effect_authority import _effect

ACTOR = "agent-1"
PROVIDER = "provider-1"
T0 = 1_000_000.0


def _aid(effect):
    return f"{effect['effect_id']}:attempt:1"


def _dispatched(root):
    os.makedirs(root, exist_ok=True)
    effect = _effect(root)
    return dispatch(str(root), effect["effect_id"], ACTOR, _aid(effect), PROVIDER)


def _obs(effect, **extra):
    base = {"effect_id": effect["effect_id"], "attempt_id": _aid(effect), "provider": PROVIDER,
            "provider_operation_id": "op-1", "observation": {"status": "ok"}}
    base.update(extra)
    return base


def _load(root, effect):
    return ea._load(ea._path(str(root), effect["effect_id"]))


def _ledger(root, receipt):
    return os.path.join(str(root), ea.PROVIDER_RECEIPT_LEDGER_DIR,
                        receipt["authentication"]["receipt_id"] + ".json")


def test_valid_receipt_accepted_once_and_ledgered(tmp_path):
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect), now=T0)
    done = observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=T0 + 1)
    assert done["state"] == "OBSERVED_SUCCESS" and done["store_id"] == load_store_identity(str(tmp_path))
    with open(_ledger(tmp_path, receipt), encoding="utf-8") as fh:
        ledger = json.load(fh)
    assert ledger["effect_id"] == effect["effect_id"] and ledger["outcome"] == "OBSERVED_SUCCESS"
    with pytest.raises(TransitionError):
        observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=T0 + 2)


def test_receipt_replay_after_state_rollback_is_rejected_by_ledger(tmp_path):
    """Even if the effect record is rolled back to DISPATCHED, the receipt stays consumed."""
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect), now=T0)
    observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=T0 + 1)
    with open(ea._path(str(tmp_path), effect["effect_id"]), "w", encoding="utf-8") as fh:
        json.dump(effect, fh)  # restore the pre-observation snapshot
    with pytest.raises(ProviderAuthenticationError, match="already been consumed"):
        observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=T0 + 2)


def test_receipt_from_store_a_rejected_by_store_b(tmp_path):
    a, b = tmp_path / "store-a", tmp_path / "store-b"
    effect_a = _dispatched(a)
    effect_b = _dispatched(b)
    # Content-derived IDs collide across stores; only the store identity differs.
    assert effect_a["effect_id"] == effect_b["effect_id"]
    assert effect_a["store_id"] != effect_b["store_id"]
    receipt_a = sign_observation(effect_a, _obs(effect_a), now=T0)
    with pytest.raises(ProviderAuthenticationError, match="signature"):
        observe(str(b), effect_b["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt_a, now=T0 + 1)
    assert _load(b, effect_b)["state"] == "DISPATCHED"
    # Store A still accepts its own receipt.
    assert observe(str(a), effect_a["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt_a,
                   now=T0 + 1)["state"] == "OBSERVED_SUCCESS"


def test_observed_effect_copied_into_other_store_is_rejected(tmp_path):
    a, b = tmp_path / "store-a", tmp_path / "store-b"
    effect_a = _dispatched(a)
    _dispatched(b)
    receipt = sign_observation(effect_a, _obs(effect_a))
    observe(str(a), effect_a["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt)
    shutil.copy(ea._path(str(a), effect_a["effect_id"]), ea._path(str(b), effect_a["effect_id"]))
    os.makedirs(os.path.join(b, ea.PROVIDER_RECEIPT_LEDGER_DIR), exist_ok=True)
    shutil.copy(_ledger(a, receipt), _ledger(b, receipt))
    with pytest.raises(TransitionError, match="different authority store"):
        ea._load_owned_effect(str(b), effect_a["effect_id"], ACTOR, "load")


def test_pinned_store_identity_mismatch_fails_closed(tmp_path, monkeypatch):
    effect = _dispatched(tmp_path)
    monkeypatch.setenv(STORE_ID_ENV, "AS-" + "0" * 32)
    receipt = sign_observation(effect, _obs(effect), now=T0)
    with pytest.raises(TransitionError, match="pinned"):
        observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=T0 + 1)


def test_effect_without_store_binding_is_rejected(tmp_path):
    effect = _dispatched(tmp_path)
    legacy = dict(effect)
    legacy.pop("store_id")
    with open(ea._path(str(tmp_path), effect["effect_id"]), "w", encoding="utf-8") as fh:
        json.dump(legacy, fh)
    with pytest.raises(TransitionError, match="not bound to an authority store"):
        ea._load_owned_effect(str(tmp_path), effect["effect_id"], ACTOR, "load")


def test_observed_effect_with_deleted_ledger_is_rejected(tmp_path):
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect))
    observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt)
    os.unlink(_ledger(tmp_path, receipt))
    with pytest.raises(TransitionError, match="consumption record"):
        ea._load_owned_effect(str(tmp_path), effect["effect_id"], ACTOR, "load")


def _consume(root, effect_id, receipt, queue):
    try:
        observe(root, effect_id, ACTOR, "OBSERVED_SUCCESS", receipt)
        queue.put("ok")
    except TransitionError as exc:
        queue.put("rejected:" + type(exc).__name__)


def test_concurrent_consumers_at_most_one_succeeds(tmp_path):
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect))
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    procs = [ctx.Process(target=_consume, args=(str(tmp_path), effect["effect_id"], receipt, queue))
             for _ in range(6)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    results = [queue.get(timeout=5) for _ in procs]
    assert results.count("ok") == 1, results
    assert _load(tmp_path, effect)["state"] == "OBSERVED_SUCCESS"


@pytest.mark.parametrize("field,value", [
    ("effect_id", "EF-" + "9" * 64),
    ("contract_id", "C-forged"),
    ("permit_id", "P-forged"),
    ("attempt_id", "EF-x:attempt:2"),
    ("provider", "provider-2"),
    ("provider_operation_id", "op-other"),
    ("observation", {"status": "different"}),
    ("outcome", "OBSERVED_FAILURE"),
])
def test_receipt_signed_for_different_binding_rejected(tmp_path, field, value):
    effect = _dispatched(tmp_path)
    obs = _obs(effect)
    signing_effect, signing_obs, outcome = dict(effect), dict(obs), "OBSERVED_SUCCESS"
    signer_name = PROVIDER
    if field == "provider":
        signer_name = value  # a different registered provider signs with its own valid key
    elif field in ("effect_id", "contract_id", "permit_id"):
        signing_effect[field] = value
    elif field == "outcome":
        outcome = value
    else:
        signing_obs[field] = value
    signed = sign_observation(signing_effect, signing_obs, outcome, as_provider=signer_name, now=T0)
    submitted = {**obs, "authentication": signed["authentication"]}
    with pytest.raises((ProviderAuthenticationError, TransitionError)):
        observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", submitted, now=T0 + 1)
    assert _load(tmp_path, effect)["state"] == "DISPATCHED"


@pytest.mark.parametrize("now,match", [(T0 + 10_000, "expired"), (T0 - 3600, "future")])
def test_expired_and_future_dated_receipts_rejected(tmp_path, now, match):
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect), now=T0)
    with pytest.raises(ProviderAuthenticationError, match=match):
        observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=now)


def test_wrong_key_and_malformed_signature_rejected(tmp_path):
    effect = _dispatched(tmp_path)
    wrong = sign_observation(effect, _obs(effect), secret="attacker-chosen-secret-123456", now=T0)
    with pytest.raises(ProviderAuthenticationError, match="signature"):
        observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", wrong, now=T0 + 1)
    good = sign_observation(effect, _obs(effect), now=T0)
    signature = good["authentication"]["signature"]
    # Replace the final byte by XORing a bit, never accidentally retain the
    # valid signature when its suffix is already "00" (random receipt IDs).
    tampered = signature[:-2] + f"{int(signature[-2:], 16) ^ 1:02x}"
    assert tampered != signature
    for bad_sig in ("", "zz", tampered, None):
        bad = {**good, "authentication": {**good["authentication"], "signature": bad_sig}}
        with pytest.raises(ProviderAuthenticationError):
            observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", bad, now=T0 + 1)
    assert _load(tmp_path, effect)["state"] == "DISPATCHED"
    assert observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", good,
                   now=T0 + 1)["state"] == "OBSERVED_SUCCESS"


class _Crash(BaseException):
    pass


@pytest.mark.parametrize("crash_on_rename", [1, 2, 3])
def test_crash_between_consumption_and_transition_is_atomic(tmp_path, monkeypatch, crash_on_rename):
    """Crash after the commit point, between the ledger/effect/event renames."""
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect))
    real = mutation._replace
    calls = {"n": 0}

    def crashing(src, dst):
        calls["n"] += 1
        if calls["n"] == crash_on_rename:
            raise _Crash()
        return real(src, dst)
    with monkeypatch.context() as m:
        m.setattr(mutation, "_replace", crashing)
        with pytest.raises(_Crash):
            observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt)
    recover_pending(str(tmp_path))
    state = _load(tmp_path, effect)
    assert state["state"] == "OBSERVED_SUCCESS"
    assert os.path.exists(_ledger(tmp_path, receipt))
    current, _ = ea._load_owned_effect(str(tmp_path), effect["effect_id"], ACTOR, "post-crash")
    assert current["state"] == "OBSERVED_SUCCESS"


def test_crash_before_commit_point_leaves_neither_consumption_nor_transition(tmp_path, monkeypatch):
    effect = _dispatched(tmp_path)
    receipt = sign_observation(effect, _obs(effect), now=T0)

    def crashing(src, dst):
        raise _Crash()
    with monkeypatch.context() as m:
        m.setattr(mutation, "_publish_journal", crashing)
        with pytest.raises(_Crash):
            observe(str(tmp_path), effect["effect_id"], ACTOR, "OBSERVED_SUCCESS", receipt, now=T0 + 1)
    with pytest.raises(RecoveryQuarantineError):
        recover_pending(str(tmp_path))
    assert not os.path.exists(_ledger(tmp_path, receipt))
    assert _load(tmp_path, effect)["state"] == "DISPATCHED"
