"""B2 final verification (tests only, no production change).

1. Resume validation ordering: an invalid persisted identity is rejected before
   any executor/policy callback and before any L6 effect is created.
2. Partial identity matrix: each missing identity field blocks and never enters
   the legacy bootstrap.
3. Legacy L6 effect scan: valid/foreign/malformed/unidentifiable/unreadable
   records and an invalid effects directory.
"""
from __future__ import annotations

import json
import os
from copy import deepcopy

import pytest

import core.effect_authority as ea
import core.orchestrator as orch
from core.durable_loop import LoopPolicy, MemoryStateStore
from core.orchestrator import GovernedRuntimeExecutor, run_governed_execution
from core.wal_state_store import WalStateStore
from tests.test_b2_execution_identity import (
    Adapter, effects_for, make_world, oracle_execution_id, oracle_identity,
)

IDENTITY_FIELDS = ("execution_id", "identity_version", "contract_id", "permit_id", "actor")


# ------------------------------------------------------------ instruments

class Probe:
    """Records every executor/policy callback and every L6 create/dispatch attempt."""

    def __init__(self, monkeypatch):
        self.events: list[str] = []
        real_create = ea.create_effect
        real_dispatch = ea.dispatch
        real_authorize = orch.authorize

        def create_effect(*args, **kwargs):
            self.events.append("l6.create_effect")
            return real_create(*args, **kwargs)

        def dispatch(*args, **kwargs):
            self.events.append("l6.dispatch")
            return real_dispatch(*args, **kwargs)

        def authorize(*args, **kwargs):
            self.events.append("orchestrator.authorize")
            return real_authorize(*args, **kwargs)

        monkeypatch.setattr(orch, "create_effect", create_effect)
        monkeypatch.setattr("core.runtime.dispatch", dispatch)
        monkeypatch.setattr(orch, "authorize", authorize)

    def mark(self, name):
        def callback(*args, **kwargs):
            self.events.append(name)
            return self.results[name](*args, **kwargs)
        return callback

    results = {
        "observer": lambda state: {"phase": "OBSERVE"},
        "decider": lambda observation, state: {},
        "verifier": lambda result, state: {"verified": result["state"] == "OBSERVED_SUCCESS",
                                           "evidence": result["evidence"]},
        "action_authorizer": lambda decision, state: None,
        "terminal_evaluator": lambda verification, state: "PASS" if verification["verified"] else "INCONCLUSIVE",
    }

    @property
    def callbacks(self):
        return [e for e in self.events if not e.startswith("orchestrator.")]


def probed_run(world, store, probe, adapter):
    executor = GovernedRuntimeExecutor(
        aios_dir=world["aios"], contract_id=world["contract_id"], permit_id=world["permit_id"],
        actor=world["actor"], adapter=adapter,
        observer=probe.mark("observer"), decider=probe.mark("decider"), verifier=probe.mark("verifier"),
    )
    policy = LoopPolicy(
        max_steps=1, terminal_evaluator=probe.mark("terminal_evaluator"),
        action_authorizer=probe.mark("action_authorizer"),
        policy_digest=world["contract"]["policy_digest"],
        terminal_states=frozenset(world["contract"]["terminal_states"]),
    )
    return run_governed_execution(executor=executor, store=store, policy=policy)


def valid_running_state(world) -> dict:
    """What run_governed_execution bootstraps, expanded with the loop's defaults."""
    return {
        "contract_id": world["contract_id"], "permit_id": world["permit_id"],
        "policy_digest": world["contract"]["policy_digest"],
        "execution_id": oracle_execution_id(world["contract_id"], world["actor"]),
        "identity_version": 1, "actor": world["actor"],
        "step": 0, "status": "RUNNING", "history": [],
    }


# ---------------------------------------------- 1. resume ordering

def test_positive_control_resume_validation_precedes_first_callback(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    probe = Probe(monkeypatch)
    adapter = Adapter()
    result = probed_run(world, MemoryStateStore(valid_running_state(world)), probe, adapter)
    assert result["status"] == "PASS", result
    # authorize #1 = run_governed_execution entry (orchestrator.py:142);
    # authorize #2 = last line of validate_resume (orchestrator.py:167), reached only
    # after the identity checks passed, and strictly before the first callback.
    assert probe.events[:3] == ["orchestrator.authorize", "orchestrator.authorize", "observer"], probe.events
    assert probe.events.index("l6.create_effect") > probe.events.index("action_authorizer")
    assert probe.events.index("l6.dispatch") > probe.events.index("l6.create_effect")


@pytest.mark.parametrize("store_kind", ["memory", "wal"])
@pytest.mark.parametrize("tamper", [
    "execution_id_altered", "execution_id_missing", "identity_version_altered", "identity_version_missing",
    "actor_altered", "actor_missing",
])
def test_invalid_identity_is_rejected_before_any_callback_or_l6_effect(tmp_path, monkeypatch, tamper, store_kind):
    world = make_world(tmp_path / "aios")
    state = valid_running_state(world)
    field, how = tamper.rsplit("_", 1)
    if how == "missing":
        state.pop(field)
    else:
        state[field] = {"execution_id": "EX-" + "0" * 64, "identity_version": 2, "actor": "agent:other"}[field]
    if store_kind == "wal":
        store = WalStateStore(str(tmp_path / "state.json"))
        store.save(state)
    else:
        store = MemoryStateStore(deepcopy(state))
    probe = Probe(monkeypatch)
    adapter = Adapter()
    result = probed_run(world, store, probe, adapter)

    assert result["status"] == "BLOCKED", result
    assert "invalid durable state" in result["block_reason"]
    assert "execution identity" in result["block_reason"]
    # Only the entry authorization ran; validate_resume raised before its own authorize.
    assert probe.events == ["orchestrator.authorize"], probe.events
    assert probe.callbacks == []
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []
    # The identity is not repaired or re-derived on the persisted state.
    persisted = store.load()
    assert persisted.get(field) == state.get(field)
    assert persisted.get("repair_obligation", {}).get("kind") != "LEGACY_EXECUTION_IDENTITY"


@pytest.mark.parametrize("field", ["contract_id", "permit_id"])
@pytest.mark.parametrize("how", ["missing", "altered"])
def test_invalid_binding_is_rejected_before_any_callback_or_l6_effect(tmp_path, monkeypatch, field, how):
    world = make_world(tmp_path)
    state = valid_running_state(world)
    if how == "missing":
        state.pop(field)
    else:
        state[field] = ("CT-" if field == "contract_id" else "PT-") + "0" * 64
    store = MemoryStateStore(state)
    probe = Probe(monkeypatch)
    adapter = Adapter()
    result = probed_run(world, store, probe, adapter)
    assert result["status"] == "BLOCKED", result
    assert "binding" in result["block_reason"]
    assert probe.events == ["orchestrator.authorize"], probe.events
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []


def test_terminal_state_with_altered_identity_is_rejected_not_returned(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    store = MemoryStateStore()
    first = run_governed_execution(
        executor=GovernedRuntimeExecutor(
            aios_dir=world["aios"], contract_id=world["contract_id"], permit_id=world["permit_id"],
            actor=world["actor"], adapter=Adapter(), observer=Probe.results["observer"],
            decider=Probe.results["decider"], verifier=Probe.results["verifier"]),
        store=store,
        policy=LoopPolicy(max_steps=1, terminal_evaluator=Probe.results["terminal_evaluator"],
                          action_authorizer=lambda d, s: None,
                          policy_digest=world["contract"]["policy_digest"],
                          terminal_states=frozenset(world["contract"]["terminal_states"])))
    assert first["status"] == "PASS"
    store.state["execution_id"] = "EX-" + "0" * 64
    probe = Probe(monkeypatch)
    result = probed_run(world, store, probe, Adapter())
    assert result["status"] == "BLOCKED"
    assert probe.callbacks == []


# ------------------------------------------------ 2. partial identity matrix

@pytest.mark.parametrize("base", ["fresh_running", "advanced_pass"])
@pytest.mark.parametrize("field", IDENTITY_FIELDS)
def test_each_missing_identity_field_blocks_and_never_enters_legacy_bootstrap(tmp_path, monkeypatch, field, base):
    world = make_world(tmp_path)
    if base == "fresh_running":
        state = valid_running_state(world)
    else:
        store = MemoryStateStore()
        first = run_governed_execution(
            executor=GovernedRuntimeExecutor(
                aios_dir=world["aios"], contract_id=world["contract_id"], permit_id=world["permit_id"],
                actor=world["actor"], adapter=Adapter(), observer=Probe.results["observer"],
                decider=Probe.results["decider"], verifier=Probe.results["verifier"]),
            store=store,
            policy=LoopPolicy(max_steps=1, terminal_evaluator=Probe.results["terminal_evaluator"],
                              action_authorizer=lambda d, s: None,
                              policy_digest=world["contract"]["policy_digest"],
                              terminal_states=frozenset(world["contract"]["terminal_states"])))
        assert first["status"] == "PASS"
        state = deepcopy(store.state)
    state.pop(field)
    effects_before = len(effects_for(world["aios"], world["contract_id"]))

    # Spy on the legacy branch: it must not be consulted at all.
    legacy_calls = []
    real_fresh = orch._is_fresh_legacy_state
    monkeypatch.setattr(orch, "_is_fresh_legacy_state",
                        lambda s: legacy_calls.append("fresh?") or real_fresh(s))
    real_scan = orch._contract_has_l6_effects
    monkeypatch.setattr(orch, "_contract_has_l6_effects",
                        lambda *a: legacy_calls.append("scan") or real_scan(*a))

    store = MemoryStateStore(state)
    probe = Probe(monkeypatch)
    adapter = Adapter()
    for _ in range(2):  # idempotent: a second resume stays blocked
        result = probed_run(world, store, probe, adapter)
        assert result["status"] == "BLOCKED", result
        assert result["status"] != "PASS"
    assert legacy_calls == []
    assert probe.callbacks == []
    assert adapter.calls == 0
    assert field not in store.state  # never re-derived / initialised
    assert store.state.get("repair_obligation", {}).get("kind") != "LEGACY_EXECUTION_IDENTITY"
    assert len(effects_for(world["aios"], world["contract_id"])) == effects_before


# --------------------------------------------------- 3. legacy effect scan

def _legacy_fresh_state(world) -> dict:
    return {"contract_id": world["contract_id"], "permit_id": world["permit_id"],
            "policy_digest": world["contract"]["policy_digest"], "step": 0, "status": "RUNNING", "history": []}


def _effects_dir(world) -> str:
    path = os.path.join(world["aios"], "effects")
    os.makedirs(path, exist_ok=True)
    return path


def _run_legacy(world):
    store = MemoryStateStore(_legacy_fresh_state(world))
    adapter = Adapter()
    result = run_governed_execution(
        executor=GovernedRuntimeExecutor(
            aios_dir=world["aios"], contract_id=world["contract_id"], permit_id=world["permit_id"],
            actor=world["actor"], adapter=adapter, observer=Probe.results["observer"],
            decider=Probe.results["decider"], verifier=Probe.results["verifier"]),
        store=store,
        policy=LoopPolicy(max_steps=1, terminal_evaluator=Probe.results["terminal_evaluator"],
                          action_authorizer=lambda d, s: None,
                          policy_digest=world["contract"]["policy_digest"],
                          terminal_states=frozenset(world["contract"]["terminal_states"])))
    return result, adapter, store


def _assert_legacy_blocked(result, adapter, store):
    assert result["status"] == "BLOCKED", result
    assert result["repair_obligation"]["kind"] == "LEGACY_EXECUTION_IDENTITY"
    assert adapter.calls == 0
    assert "execution_id" not in store.state


def test_scan_no_effects_directory_initialises(tmp_path):
    world = make_world(tmp_path)
    assert not os.path.exists(os.path.join(world["aios"], "effects"))
    result, adapter, _ = _run_legacy(world)
    assert result["status"] == "PASS", result
    assert result["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])


def test_scan_valid_effect_of_another_contract_does_not_block(tmp_path):
    other = make_world(tmp_path, task="other")
    world = make_world(tmp_path, task="current")
    assert other["contract_id"] != world["contract_id"]
    effect = ea.create_effect(other["aios"], other["contract_id"], "other-op", other["actor"],
                              other["permit_id"], "external_effect")
    ea.dispatch(other["aios"], effect["effect_id"], other["actor"], effect["effect_id"] + ":attempt:1",
                "try.research")
    result, adapter, _ = _run_legacy(world)
    assert result["status"] == "PASS", result
    assert adapter.calls == 1
    expected = oracle_identity(world["contract_id"], world["actor"], 0)
    assert result["history"][0]["action"]["effect_id"] == expected["effect_id"]


@pytest.mark.parametrize("state", ["planned", "dispatched"])
def test_scan_valid_effect_of_current_contract_blocks(tmp_path, state):
    world = make_world(tmp_path)
    effect = ea.create_effect(world["aios"], world["contract_id"], "legacy-op", world["actor"],
                              world["permit_id"], "external_effect")
    if state == "dispatched":
        ea.dispatch(world["aios"], effect["effect_id"], world["actor"], effect["effect_id"] + ":attempt:1",
                    "try.research")
    _assert_legacy_blocked(*_run_legacy(world))


@pytest.mark.parametrize("content", ["{not json", "", "\x00\x01", "[1, 2", "null", "[]", '"text"', "42"],
                         ids=["broken", "empty", "binary", "truncated", "null", "list", "string", "number"])
def test_scan_malformed_or_non_mapping_record_fails_closed(tmp_path, content):
    world = make_world(tmp_path)
    with open(os.path.join(_effects_dir(world), "EF-malformed.json"), "w", encoding="utf-8") as fh:
        fh.write(content)
    _assert_legacy_blocked(*_run_legacy(world))


def test_scan_invalid_utf8_record_fails_closed(tmp_path):
    world = make_world(tmp_path)
    with open(os.path.join(_effects_dir(world), "EF-bad-utf8.json"), "wb") as fh:
        fh.write(b'{"contract_id": "\xff\xfe"}')
    _assert_legacy_blocked(*_run_legacy(world))


@pytest.mark.xfail(strict=True, reason=(
    "DEFECT V-1 (NOT FIXED, production change not authorised in this verification): "
    "_contract_has_l6_effects treats a JSON object without a string contract_id as "
    "belonging to another contract, so an unidentifiable record does not fail closed "
    "(core/orchestrator.py:78)."))
@pytest.mark.parametrize("record", [
    {"record_type": "EXTERNAL_EFFECT", "state": "DISPATCHED"},
    {"record_type": "EXTERNAL_EFFECT", "contract_id": None, "state": "DISPATCHED"},
    {"record_type": "EXTERNAL_EFFECT", "contract_id": 123, "state": "DISPATCHED"},
    {"record_type": "EXTERNAL_EFFECT", "contract_id": "", "state": "DISPATCHED"},
], ids=["missing", "null", "non_string", "empty"])
def test_scan_record_without_identifiable_contract_fails_closed(tmp_path, record):
    world = make_world(tmp_path)
    with open(os.path.join(_effects_dir(world), "EF-unidentified.json"), "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    _assert_legacy_blocked(*_run_legacy(world))


def test_scan_unreadable_record_fails_closed_directory_named_json(tmp_path):
    world = make_world(tmp_path)
    os.makedirs(os.path.join(_effects_dir(world), "EF-is-a-directory.json"))
    _assert_legacy_blocked(*_run_legacy(world))


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="root bypasses file permission bits; covered by the directory-named record test")
def test_scan_unreadable_record_fails_closed_permission(tmp_path):
    world = make_world(tmp_path)
    path = os.path.join(_effects_dir(world), "EF-unreadable.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"contract_id": "CT-other"}, fh)
    os.chmod(path, 0)
    try:
        _assert_legacy_blocked(*_run_legacy(world))
    finally:
        os.chmod(path, 0o600)


def test_scan_unreadable_record_fails_closed_open_error(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    path = os.path.join(_effects_dir(world), "EF-io-error.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"contract_id": "CT-other"}, fh)
    import builtins
    real_open = builtins.open

    def failing_open(file, *args, **kwargs):
        if os.fspath(file) == path:
            raise PermissionError(13, "Permission denied", path)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", failing_open)
    _assert_legacy_blocked(*_run_legacy(world))


def test_scan_effects_path_is_a_file_fails_closed(tmp_path):
    world = make_world(tmp_path)
    with open(os.path.join(world["aios"], "effects"), "w", encoding="utf-8") as fh:
        fh.write("not a directory")
    _assert_legacy_blocked(*_run_legacy(world))


def test_scan_unlistable_effects_directory_fails_closed_without_effect(tmp_path, monkeypatch):
    """os.listdir failure is not caught by the scan: it raises out of
    run_governed_execution. That is fail-closed (no callback, no effect, state
    unchanged) but it is not a durable BLOCKED state. Reported as V-2."""
    world = make_world(tmp_path)
    effects = _effects_dir(world)
    real_listdir = os.listdir

    def failing_listdir(path="."):
        if os.fspath(path) == effects:
            raise PermissionError(13, "Permission denied", effects)
        return real_listdir(path)

    monkeypatch.setattr(orch.os, "listdir", failing_listdir)
    store = MemoryStateStore(_legacy_fresh_state(world))
    adapter = Adapter()
    with pytest.raises(PermissionError):
        run_governed_execution(
            executor=GovernedRuntimeExecutor(
                aios_dir=world["aios"], contract_id=world["contract_id"], permit_id=world["permit_id"],
                actor=world["actor"], adapter=adapter, observer=Probe.results["observer"],
                decider=Probe.results["decider"], verifier=Probe.results["verifier"]),
            store=store,
            policy=LoopPolicy(max_steps=1, terminal_evaluator=Probe.results["terminal_evaluator"],
                              action_authorizer=lambda d, s: None,
                              policy_digest=world["contract"]["policy_digest"],
                              terminal_states=frozenset(world["contract"]["terminal_states"])))
    monkeypatch.setattr(orch.os, "listdir", real_listdir)
    assert adapter.calls == 0
    assert "execution_id" not in store.state
    assert store.state["status"] == "RUNNING"
    assert effects_for(world["aios"], world["contract_id"]) == []


def test_scan_ignores_non_json_files(tmp_path):
    """Documented behaviour: only *.json names are records; others are ignored."""
    world = make_world(tmp_path)
    with open(os.path.join(_effects_dir(world), "EF-x.json.tmp"), "w", encoding="utf-8") as fh:
        fh.write("{not json")
    result, adapter, _ = _run_legacy(world)
    assert result["status"] == "PASS"
