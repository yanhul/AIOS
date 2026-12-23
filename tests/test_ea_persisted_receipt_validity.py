"""EA batch (N-1): acceptance-time vs historical validation of provider receipts.

Expiry bounds when a provider receipt may be *accepted* by ``observe``. A receipt
that L6 already authenticated and persisted stays verifiable later: its
signature, lineage, consumption ledger and minted evidence are re-checked, and
the validity window is evaluated at the L6-recorded acceptance time, never at
the wall-clock time of recovery. A receipt that never reached L6 (crash
boundary 5) gets no such historical treatment.
"""
from __future__ import annotations

import json
import os

import pytest

import core.effect_authority as ea
import core.runtime as rt
from core.mutation import canonical_json
from core.runtime import ProviderReceipt
from tests.provider_keys import sign_observation, signed
from tests.test_b2_execution_identity import CAPABILITY, make_world
from tests.l6_clock import at_l6_time

T0 = 1_900_000_000.0  # fixed acceptance-era clock
TTL = 300.0           # ProviderReceiptSigner default used by the test signer
TWO_HOURS = 7200.0


@pytest.fixture
def clock(monkeypatch):
    """Freeze EA wall-clock time; tests move it explicitly."""
    box = {"t": T0}
    monkeypatch.setattr(ea.time, "time", lambda: box["t"])
    return box


def _dispatched(world, op="op-1"):
    eff = ea.create_effect(world["aios"], world["contract_id"], op, world["actor"], world["permit_id"], "external_effect")
    attempt_id = f"{eff['effect_id']}:attempt:1"
    return ea.dispatch(world["aios"], eff["effect_id"], world["actor"], attempt_id, CAPABILITY)


def _obs(effect, op_id="provider-op-1", raw=None):
    return {"provider": CAPABILITY, "provider_operation_id": op_id, "effect_id": effect["effect_id"],
            "attempt_id": effect["attempt_id"], "observation": raw or {"result": "ok"}}


def _observed(world, *, signed_at=T0, accepted_at=T0 + 1, op="op-1"):
    eff = _dispatched(world, op)
    obs = sign_observation(eff, _obs(eff), now=signed_at)
    return at_l6_time(accepted_at, ea.observe, world["aios"], eff["effect_id"], world["actor"], "OBSERVED_SUCCESS", obs)


def _ledger_path(world, effect):
    rid = effect["provider_observation"]["provider_authentication"]["receipt_id"]
    return os.path.join(world["aios"], ea.PROVIDER_RECEIPT_LEDGER_DIR, rid + ".json")


def _rewrite_ledger(world, effect, mutate):
    path = _ledger_path(world, effect)
    with open(path, encoding="utf-8") as fh:
        ledger = json.load(fh)
    mutate(ledger)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(ledger, fh)


def _with_observation(effect, **changes):
    out = json.loads(json.dumps(effect))
    out["provider_observation"].update(changes)
    return out


# ------------------------------------------------------------------ reproducer

def test_persisted_receipt_still_validates_two_hours_later(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world)
    ea.validate_persisted_effect(world["aios"], effect)
    clock["t"] = T0 + TWO_HOURS
    # Before the EA fix this raised "provider receipt has expired".
    ea.validate_persisted_effect(world["aios"], effect)


def test_acceptance_time_is_recorded_in_effect_and_ledger(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world, accepted_at=T0 + 5)
    assert effect["provider_observation"]["accepted_at"] == T0 + 5
    with open(_ledger_path(world, effect), encoding="utf-8") as fh:
        assert json.load(fh)["accepted_at"] == T0 + 5


# ------------------------------------------------------ acceptance path intact

def test_receipt_expired_at_acceptance_is_still_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    eff = _dispatched(world)
    obs = sign_observation(eff, _obs(eff), now=T0)
    with pytest.raises(ea.ProviderAuthenticationError, match="expired"):
        at_l6_time(T0 + TTL + 1, ea.observe, world["aios"], eff["effect_id"], world["actor"], "OBSERVED_SUCCESS", obs)
    current = ea._load(ea._path(world["aios"], eff["effect_id"]))
    assert current["state"] == "DISPATCHED"
    rid = obs["authentication"]["receipt_id"]
    assert not os.path.exists(os.path.join(world["aios"], ea.PROVIDER_RECEIPT_LEDGER_DIR, rid + ".json"))


def test_acceptance_uses_wall_clock_when_now_not_supplied(tmp_path, clock):
    world = make_world(tmp_path)
    eff = _dispatched(world)
    obs = sign_observation(eff, _obs(eff), now=T0)
    clock["t"] = T0 + TTL + 1
    with pytest.raises(ea.ProviderAuthenticationError, match="expired"):
        ea.observe(world["aios"], eff["effect_id"], world["actor"], "OBSERVED_SUCCESS", obs)


def test_crash_boundary_5_unpersisted_expired_receipt_becomes_unknown(tmp_path, clock):
    """A receipt held only in memory at crash time is a fresh acceptance on recovery."""
    world = make_world(tmp_path)
    eff = _dispatched(world)

    class LateAdapter:
        name = CAPABILITY

        def reconcile(self, *, contract, effect, attempt_id):
            return signed(ProviderReceipt(CAPABILITY, effect["effect_id"], attempt_id, "provider-op-1",
                                          "OBSERVED_SUCCESS", {"result": "ok"}), effect, now=T0)

    clock["t"] = T0 + TWO_HOURS
    result = rt.resume_attempt(world["aios"], world["contract"], eff, world["actor"], LateAdapter(), None)
    assert result["state"] == "UNKNOWN"
    assert "expired" in json.dumps(result)
    assert not os.listdir(os.path.join(world["aios"], ea.PROVIDER_RECEIPT_LEDGER_DIR)) \
        if os.path.isdir(os.path.join(world["aios"], ea.PROVIDER_RECEIPT_LEDGER_DIR)) else True


# ------------------------------------------------- historical path still strict

def test_historical_signature_tamper_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world)
    clock["t"] = T0 + TWO_HOURS
    bad = _with_observation(effect, observation={"result": "forged"})
    with pytest.raises(ea.TransitionError):
        ea.validate_persisted_effect(world["aios"], bad)


@pytest.mark.parametrize("field,value", [
    ("effect_id", "EF-" + "0" * 64), ("attempt_id", "EF-x:attempt:1"), ("provider", "provider-1"),
])
def test_historical_lineage_tamper_rejected(tmp_path, clock, field, value):
    world = make_world(tmp_path)
    effect = _observed(world)
    clock["t"] = T0 + TWO_HOURS
    with pytest.raises(ea.TransitionError):
        ea.validate_persisted_effect(world["aios"], _with_observation(effect, **{field: value}))


@pytest.mark.parametrize("field", ["contract_id", "permit_id"])
def test_historical_contract_permit_tamper_rejected(tmp_path, clock, field):
    world = make_world(tmp_path)
    effect = _observed(world)
    clock["t"] = T0 + TWO_HOURS
    bad = json.loads(json.dumps(effect))
    bad["provider_observation"]["provider_authentication"][field] = "forged-" + field
    with pytest.raises(ea.TransitionError):
        ea.validate_persisted_effect(world["aios"], bad)


def test_historical_missing_ledger_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world)
    os.remove(_ledger_path(world, effect))
    clock["t"] = T0 + TWO_HOURS
    with pytest.raises(ea.TransitionError):
        ea.validate_persisted_effect(world["aios"], effect)


def test_historical_ledger_acceptance_time_mismatch_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world)
    _rewrite_ledger(world, effect, lambda ledger: ledger.update(accepted_at=T0 + 2))
    clock["t"] = T0 + TWO_HOURS
    with pytest.raises(ea.TransitionError, match="consumption record"):
        ea.validate_persisted_effect(world["aios"], effect)


@pytest.mark.parametrize("accepted_at", [T0 + TTL + 1, T0 - 3600, float("nan"), float("inf"), True, "1900000001"])
def test_historical_acceptance_time_outside_window_or_invalid_rejected(tmp_path, clock, accepted_at):
    """A recorded acceptance time that the signed window does not cover proves nothing."""
    world = make_world(tmp_path)
    effect = _observed(world)
    _rewrite_ledger(world, effect, lambda ledger: ledger.update(accepted_at=accepted_at))
    clock["t"] = T0 + TWO_HOURS
    with pytest.raises(ea.TransitionError):
        ea.validate_persisted_effect(world["aios"], _with_observation(effect, accepted_at=accepted_at))


def test_historical_acceptance_time_in_future_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world, signed_at=T0, accepted_at=T0 + 10)
    clock["t"] = T0 - 200  # recorded acceptance lies beyond now + clock skew
    with pytest.raises(ea.TransitionError, match="future"):
        ea.validate_persisted_effect(world["aios"], effect)


def test_stripping_acceptance_time_falls_back_to_wall_clock_expiry(tmp_path, clock):
    """Removing the L6 acceptance proof can never extend validity: legacy rules apply."""
    world = make_world(tmp_path)
    effect = _observed(world)
    _rewrite_ledger(world, effect, lambda ledger: ledger.pop("accepted_at"))
    legacy = json.loads(json.dumps(effect))
    legacy["provider_observation"].pop("accepted_at")
    ea.validate_persisted_effect(world["aios"], legacy)  # inside window: legacy record still valid
    clock["t"] = T0 + TWO_HOURS
    with pytest.raises(ea.ProviderAuthenticationError, match="expired"):
        ea.validate_persisted_effect(world["aios"], legacy)


def test_stripping_acceptance_time_from_effect_only_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world)
    legacy = json.loads(json.dumps(effect))
    legacy["provider_observation"].pop("accepted_at")
    with pytest.raises(ea.TransitionError, match="consumption record"):
        ea.validate_persisted_effect(world["aios"], legacy)


# ------------------------------------------------------------- receipt reuse

def test_receipt_id_cannot_be_consumed_by_another_effect(tmp_path, clock):
    world = make_world(tmp_path)
    first = _observed(world, op="op-1")
    other = _dispatched(world, op="op-2")
    reused = {"provider": CAPABILITY, "provider_operation_id": "provider-op-1", "effect_id": other["effect_id"],
              "attempt_id": other["attempt_id"], "observation": {"result": "ok"},
              "authentication": first["provider_observation"]["provider_authentication"]}
    with pytest.raises(ea.ProviderAuthenticationError):
        at_l6_time(T0 + 2, ea.observe, world["aios"], other["effect_id"], world["actor"], "OBSERVED_SUCCESS", reused)


def test_persisted_receipt_grafted_onto_another_effect_rejected(tmp_path, clock):
    world = make_world(tmp_path)
    first = _observed(world, op="op-1")
    other = _dispatched(world, op="op-2")
    grafted = json.loads(json.dumps(other))
    grafted["state"] = "OBSERVED_SUCCESS"
    grafted["provider_observation"] = json.loads(json.dumps(first["provider_observation"]))
    grafted["provider_observation"].update(effect_id=other["effect_id"], attempt_id=other["attempt_id"])
    clock["t"] = T0 + TWO_HOURS
    with pytest.raises(ea.TransitionError):
        ea.validate_persisted_effect(world["aios"], grafted)


def test_unchanged_record_is_byte_stable_across_revalidation(tmp_path, clock):
    world = make_world(tmp_path)
    effect = _observed(world)
    before = canonical_json(effect)
    clock["t"] = T0 + TWO_HOURS
    ea.validate_persisted_effect(world["aios"], effect)
    assert canonical_json(effect) == before
