"""Exact-type validation of attempt/fence/generation counters.

AIOS-REGRESSION: bool and float values compare equal to ints in Python
(True == 1, 2.0 == 2, 1 in (True, False)). Authority lineage counters and
Gateway execution fences must fail closed on such look-alikes.
"""
from __future__ import annotations

import json
import time

import pytest

from core import effect_authority
from core.effect_authority import create_effect, dispatch, transition
from core.exact_types import exact_equal, exact_int_equal, is_exact_bool, is_exact_int
from core.gateway_effect_adapter import (
    GatewayTransportError, begin_and_dispatch_aios_effect, prepare_gateway_retry_permit,
    retry_gateway_effect,
)
from core.gateway_retry_permit import GatewayRetryPermitSigner
from core.mutation import TransitionError
from core.repair_reconcile import reconcile_repair
from core.runtime import execute_retry_attempt
from tests import test_gateway_effect_adapter as gw
from tests import test_m6_runtime as rt
from tests import test_repair_reconcile as rr
from tests.retry_issuers import ISSUER_SECRETS, KEYRING as RETRY_KEYRING, signed_retry_auth


def test_exact_type_helpers():
    assert is_exact_int(0) and is_exact_int(3, minimum=1)
    assert not is_exact_int(True) and not is_exact_int(1.0) and not is_exact_int("1")
    assert not is_exact_int(0, minimum=1)
    assert exact_int_equal(2, 2)
    assert not exact_int_equal(True, 1) and not exact_int_equal(1, True)
    assert not exact_int_equal(2.0, 2) and not exact_int_equal(False, 0)
    assert exact_equal("a", "a") and exact_equal(None, None)
    assert not exact_equal(1, True) and not exact_equal(2, 2.0)
    assert is_exact_bool(False) and not is_exact_bool(0) and not is_exact_bool(1)


# ---- gateway_effect_adapter: first dispatch -------------------------------

def _begin(tmp_path, effect, **response_overrides):
    response = {
        "attempt_id": "TICKET-1:1", "attempt_number": 1, "fence": 7,
        "effect_id": effect["effect_id"], "idempotency_key": "idem-1",
        "target_sha": "sha256:target", "ticket_id": "TICKET-1",
        "execute_allowed": True, "replayed": False,
    }
    response.update(response_overrides)
    return begin_and_dispatch_aios_effect(
        gw._FakeGateway(response), ticket="TICKET-1", target_sha="sha256:target",
        aios_dir=str(tmp_path), effect=effect, actor="aios", provider="try.research",
        evidence_ref="EV-1", lineage_ref="LIN-1", idempotency_key="idem-1",
    )


def _saved_state(tmp_path, effect):
    return json.loads((tmp_path / "effects" / (effect["effect_id"] + ".json")).read_text())["state"]


@pytest.mark.parametrize("attempt_number", [True, 1.0, "1"])
def test_gateway_attempt_number_must_be_exact_int(tmp_path, attempt_number):
    _c, _p, _a, effect = gw._authority(tmp_path)
    with pytest.raises(GatewayTransportError, match="unsupported attempt number"):
        _begin(tmp_path, effect, attempt_number=attempt_number)
    assert _saved_state(tmp_path, effect) == "PLANNED"


@pytest.mark.parametrize("replayed, execute_allowed", [(1, True), (0, True), (False, 1), (True, 0)])
def test_gateway_replay_and_execute_fences_must_be_exact_bool(tmp_path, replayed, execute_allowed):
    # replayed=1 means "replayed" but `1 is True` is False: pre-fix this was
    # treated as a fresh executable attempt.
    _c, _p, _a, effect = gw._authority(tmp_path)
    with pytest.raises(GatewayTransportError, match="boolean replay/execution fence"):
        _begin(tmp_path, effect, replayed=replayed, execute_allowed=execute_allowed)
    assert _saved_state(tmp_path, effect) == "PLANNED"


def test_gateway_dispatch_rejects_boolean_false_effect_attempt(tmp_path):
    _c, _p, _a, effect = gw._authority(tmp_path)
    forged = dict(effect, attempt=False)
    with pytest.raises(GatewayTransportError, match="PLANNED attempt=0"):
        _begin(tmp_path, forged)
    assert _saved_state(tmp_path, effect) == "PLANNED"


# ---- gateway_effect_adapter: governed retry -------------------------------

def _prepare(tmp_path, ticket_state, now):
    _c, _p, effect, dispatched, request_digest, _rd, _ts = ticket_state
    receipt = gw._signed_try_preflight_receipt(
        request_id=dispatched["attempt_id"], request_digest=request_digest,
        repository="yanhul/AIOS", sha="a" * 40, attempt=1, now=now,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signer = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    transport = gw._FakeGatewayRetryTransport(ticket_state=ticket_state[6])
    record = prepare_gateway_retry_permit(
        transport, ticket="T-RETRY", aios_dir=str(tmp_path), effect_id=effect["effect_id"], actor="aios",
        operation_receipt=receipt, issuer="operator:test", reason="TRY preflight proved no submission",
        issuer_secret=ISSUER_SECRETS["operator:test"], retry_keyring=RETRY_KEYRING,
        signer=signer, operation_keyring=gw._try_receipt_keyring(), now=now,
    )
    return effect, transport, signer, record


@pytest.mark.parametrize("mutate", [
    lambda ts: ts.update(attempts=True),
    lambda ts: ts["attempt_history"][0].update(attempt_number=True),
    lambda ts: ts["attempt_history"][0].update(fence=1.0),
])
def test_retry_permit_rejects_non_int_gateway_history_counters(tmp_path, mutate):
    fixture = gw._gateway_retry_fixture(tmp_path)
    mutate(fixture[6])
    with pytest.raises(GatewayTransportError, match="later/unmapped attempt|not bound to the current"):
        _prepare(tmp_path, fixture, time.time())


@pytest.mark.parametrize("overrides, message", [
    ({"attempt_number": 2.0}, "attempt number mismatch"),
    ({"fence": 2.0}, "fence must be an exact positive integer"),
    ({"fence": True}, "fence must be an exact positive integer"),
    ({"replayed": 0}, "replay"),
])
def test_gateway_retry_response_counters_must_be_exact(tmp_path, overrides, message):
    now = time.time()
    effect, transport, signer, record = _prepare(tmp_path, gw._gateway_retry_fixture(tmp_path), now)
    transport.retry_response = {
        **transport.ticket_state["effect_contract"], "ticket_id": "T-RETRY", "attempt_id": "T-RETRY:2",
        "attempt_number": 2, "fence": 2, "target_sha": "a" * 40,
        "retry_permit_id": record["permit_id"], "replayed": False, "execute_allowed": True,
        **overrides,
    }
    with pytest.raises((GatewayTransportError, TransitionError), match=message):
        retry_gateway_effect(
            transport, ticket="T-RETRY", aios_dir=str(tmp_path), effect_id=effect["effect_id"],
            actor="aios", provider="try.repair", retry_permit=record, signer=signer,
            retry_keyring=RETRY_KEYRING, now=now,
        )
    saved = json.loads((tmp_path / "effects" / (effect["effect_id"] + ".json")).read_text())
    assert saved["state"] == "UNKNOWN" and saved["attempt"] == 1


# ---- effect_authority: persisted effect validation ------------------------

@pytest.mark.parametrize("mutate, message", [
    (lambda e: e["try_operation_binding"].update(attempt=True), "does not match current attempt"),
    (lambda e: e.update(max_attempts=float(e["max_attempts"])), "attempt budget differs"),
    (lambda e: e.update(attempt=True), "attempt is invalid|does not match current attempt"),
])
def test_persisted_effect_counters_must_be_exact_int(tmp_path, mutate, message):
    fixture = gw._gateway_retry_fixture(tmp_path)
    effect = fixture[2]
    path = tmp_path / "effects" / (effect["effect_id"] + ".json")
    record = json.loads(path.read_text())
    mutate(record)
    path.write_text(json.dumps(record))
    with pytest.raises(TransitionError, match=message):
        effect_authority._load_owned_effect(str(tmp_path), effect["effect_id"], "aios", "test")


# ---- runtime: explicit retry authorization --------------------------------

@pytest.mark.parametrize("forged_attempt", [2.0, "2"])
def test_runtime_retry_authorization_attempt_must_be_exact_int(tmp_path, forged_attempt):
    _c, cid, pid = rt.setup_authority(tmp_path, max_attempts=2)
    effect = create_effect(str(tmp_path), cid, "op-1", "agent:test", pid, "external_effect")
    effect = dispatch(str(tmp_path), effect["effect_id"], "agent:test",
                      f"{effect['effect_id']}:attempt:1", "fake-provider")
    effect = transition(str(tmp_path), effect["effect_id"], "UNKNOWN", "agent:test", unknown_reason="timeout")
    auth = signed_retry_auth(str(tmp_path), effect["effect_id"], "agent:test", 2, "operator:test", "retry")
    effect["retry_authorization"] = {**auth, "attempt": forged_attempt}
    with pytest.raises(PermissionError, match="retry authorization attempt mismatch"):
        execute_retry_attempt(str(tmp_path), cid, pid, effect, "agent:test", rt.GoodAdapter(),
                              f"{effect['effect_id']}:attempt:2", 2)
    persisted = json.loads((tmp_path / "effects" / (effect["effect_id"] + ".json")).read_text())
    assert persisted["state"] == "UNKNOWN" and persisted["attempt"] == 1


# ---- repair_reconcile: effect/proposal attempt binding --------------------

@pytest.mark.parametrize("effect_attempt, proposal_attempt", [(True, True), (1, True), (1.0, 1), (0, 0)])
def test_reconcile_attempt_binding_must_be_exact_positive_int(tmp_path, monkeypatch, effect_attempt, proposal_attempt):
    aios, kwargs, _ = rr._case(tmp_path, monkeypatch)
    kwargs["effects"][0]["attempt"] = effect_attempt
    kwargs["proposals"][0]["attempt"] = proposal_attempt
    with pytest.raises(TransitionError, match="attempt binding mismatch"):
        reconcile_repair(aios, **kwargs)


# ---- GatewayCLITransport: direct method tests ------------------------------

from core.gateway_effect_adapter import GatewayCLITransport  # noqa: E402

_GOVERNANCE = {key: "sha256:" + key for key in (
    "policy", "evidence_criteria", "promotion_criteria", "terminal_conditions", "trust_roots")}


def _cli_transport(tmp_path, response):
    transport = GatewayCLITransport(cli_path=tmp_path / "unused_cli.py", state_path=tmp_path / "state.json",
                                    human_identity="human:test", governance=_GOVERNANCE)
    calls = []

    def fake_request(command, **fields):
        calls.append(command)
        return {"effect": dict(response)}

    transport.request = fake_request
    return transport, calls


@pytest.mark.parametrize("replayed, execute_allowed", [
    (None, True), (0, True), (1, False), ("false", True), (False, 1), (True, 0),
])
def test_cli_begin_effect_requires_exact_bool_fences(tmp_path, replayed, execute_allowed):
    response = {"execute_allowed": execute_allowed}
    if replayed is not None:
        response["replayed"] = replayed
    transport, calls = _cli_transport(tmp_path, response)
    with pytest.raises(GatewayTransportError, match="execution/replay fence"):
        transport.begin_effect(ticket="T-1", target_sha="sha256:t")
    assert calls == ["BEGIN_EFFECT"]


def test_cli_begin_effect_rejects_executable_replay_and_accepts_exact_bools(tmp_path):
    transport, _ = _cli_transport(tmp_path, {"replayed": True, "execute_allowed": True})
    with pytest.raises(GatewayTransportError, match="cannot be executable"):
        transport.begin_effect(ticket="T-1", target_sha="sha256:t")
    for replayed, execute_allowed in ((False, True), (True, False)):
        transport, _ = _cli_transport(tmp_path, {"replayed": replayed, "execute_allowed": execute_allowed})
        effect = transport.begin_effect(ticket="T-1", target_sha="sha256:t")
        assert effect["replayed"] is replayed and effect["execute_allowed"] is execute_allowed


@pytest.mark.parametrize("replayed, execute_allowed", [(None, True), (0, True), (False, 1), (1, False)])
def test_cli_retry_effect_requires_exact_bool_fences(tmp_path, replayed, execute_allowed):
    response = {"execute_allowed": execute_allowed}
    if replayed is not None:
        response["replayed"] = replayed
    transport, calls = _cli_transport(tmp_path, response)
    with pytest.raises(GatewayTransportError, match="execution/replay fence"):
        transport.retry_effect(ticket="T-1", retry_permit={})
    assert calls == ["RETRY_EFFECT"]


# ---- gateway_retry_dispatch: persisted fence/attempt before arithmetic ----

def _persist(tmp_path, effect_id, **changes):
    path = tmp_path / "effects" / (effect_id + ".json")
    record = json.loads(path.read_text())
    record.update(changes)
    path.write_text(json.dumps(record))
    return record


@pytest.mark.parametrize("fence", [True, 1.0, 0, "1"])
def test_gateway_retry_dispatch_rejects_non_int_persisted_fence(tmp_path, fence):
    fixture = gw._gateway_retry_fixture(tmp_path)
    effect_id = fixture[2]["effect_id"]
    before = _persist(tmp_path, effect_id, attempt_fence=fence)
    with pytest.raises(TransitionError, match="fence"):
        effect_authority.gateway_retry_dispatch(
            str(tmp_path), effect_id, "aios", "try.repair",
            {"execute_allowed": True, "replayed": False}, {"permit_id": "GRP-" + "0" * 32},
            signer=object())
    assert json.loads((tmp_path / "effects" / (effect_id + ".json")).read_text()) == before


@pytest.mark.parametrize("field, value, message", [
    ("attempt_fence", True, "attempt fence must be an exact positive integer"),
    ("attempt_fence", 1.0, "attempt fence must be an exact positive integer"),
    ("attempt", True, "attempt must be an exact positive integer"),
    ("attempt", 1.0, "attempt must be an exact positive integer"),
])
def test_gateway_retry_dispatch_guards_arithmetic_even_if_loader_regresses(tmp_path, monkeypatch,
                                                                           field, value, message):
    """Defense in depth: the explicit pre-arithmetic check holds independently
    of _validate_persisted_effect (simulated regression of the loader)."""
    fixture = gw._gateway_retry_fixture(tmp_path)
    effect_id = fixture[2]["effect_id"]
    real_load = effect_authority._load_owned_effect

    def permissive_load(aios_dir, eid, actor, label):
        current, contract = real_load(aios_dir, eid, actor, label)
        return {**current, field: value}, contract

    monkeypatch.setattr(effect_authority, "_load_owned_effect", permissive_load)
    with pytest.raises(TransitionError, match=message):
        effect_authority.gateway_retry_dispatch(
            str(tmp_path), effect_id, "aios", "try.repair",
            {"execute_allowed": True, "replayed": False}, {"permit_id": "GRP-" + "0" * 32},
            signer=object())
