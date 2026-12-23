"""D8b r3 v4.2 audit findings F-01..F-05 (AUTHOR-EXECUTED).

Each finding has positive, negative and (where it applies) crash tests; every
failure path is asserted to fail closed."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import core.effect_authority as ea
import core.issuer_lifecycle as il
import core.orchestrator as orch
from core.anchor import AnchorStuck, GovernedAnchor
from core.anchor_service import AnchorState, init
from core.durable_wal import DurableTransitionLog, DurableWalIntegrityError, WAL_GENESIS
from core.mutation import canonical_json
from core.wal_state_store import WalStateStore
from tests.test_d8b_r3_crash import _anchor_record, _child, _decision, _q_path
from tests.test_ws_a_authority_state import Adapter, governed, make_world

ROOT = Path(__file__).resolve().parents[1]


# ----------------------------------------------------------------- F-01 ----

def _k4(tmp_path):
    """WAL record durable, terminal confirm never sent."""
    assert _child(tmp_path, "run", "anchor_confirm_before", 2) is None
    record, world = _anchor_record(tmp_path)
    assert record["pending"]["terminal_status"] == "PASS"
    return world


def _decision_file(world):
    return Path(world["aios"]) / ea._terminal_rel(orch.derive_execution_id(world["contract_id"], world["actor"]))


def _assert_held(tmp_path, why):
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "BLOCKED" and resumed["calls"] == 0, resumed
    assert "refusing to confirm a terminal pending point" in resumed["reason"] and why in resumed["reason"], resumed
    record, world = _anchor_record(tmp_path)
    assert record["pending"]["terminal_status"] == "PASS"   # neither confirmed nor aborted
    assert record["committed"]["terminal_status"] is None
    assert _q_path(world).exists()                          # Q kept for the operator


def test_f01_positive_k4_confirms_when_l6_and_wal_match(tmp_path):
    world = _k4(tmp_path)
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "PASS" and resumed["calls"] == 0, resumed
    assert not _q_path(world).exists()


def test_f01_missing_l6_decision_blocks_confirm_and_keeps_q(tmp_path):
    world = _k4(tmp_path)
    saved = _decision_file(world).read_bytes()
    _decision_file(world).unlink()
    _assert_held(tmp_path, "missing")
    _decision_file(world).write_bytes(saved)  # regression: restoring the exact decision completes it
    assert _child(tmp_path, "resume")["status"] == "PASS"


def test_f01_l6_decision_with_another_digest_blocks_confirm(tmp_path):
    world = _k4(tmp_path)
    record = json.loads(_decision_file(world).read_text())
    record["decided_at"] = record["decided_at"] + 1.0  # still a valid L6 record, but not the anchored bytes
    _decision_file(world).write_text(canonical_json(record))
    _assert_held(tmp_path, "differs from the anchored digest")


def test_f01_unreadable_l6_decision_blocks_confirm(tmp_path):
    world = _k4(tmp_path)
    _decision_file(world).write_text("{not json")
    resumed = _child(tmp_path, "resume")  # refused before or at the confirm gate: both fail closed
    assert resumed["status"] == "BLOCKED" and resumed["calls"] == 0 and "unreadable" in resumed["reason"], resumed
    record, world = _anchor_record(tmp_path)
    assert record["pending"]["terminal_status"] == "PASS" and record["committed"]["terminal_status"] is None
    assert _q_path(world).exists()


class _Replay:
    def __init__(self, records):
        self.records = records


def _anchor_with_pending(decision, pending_digest="d" * 64, status="PASS"):
    a = GovernedAnchor.__new__(GovernedAnchor)
    a.aios_dir, a.store_id, a.execution_id, a.record = None, "AS-" + "1" * 32, "EX-" + "2" * 64, None
    a.read_decision = lambda: decision
    from core.anchor import digest
    pending = {"terminal_status": status, "terminal_decision_digest": digest(dict(decision)) if decision else None,
               "digest": pending_digest}
    return a, pending


@pytest.mark.parametrize("change,why", [
    (lambda d: d.update(execution_id="EX-" + "3" * 64), "another execution or store"),
    (lambda d: d.update(store_id="AS-" + "4" * 32), "another execution or store"),
])
def test_f01_foreign_binding_is_refused(change, why):
    decision = {"status": "PASS", "execution_id": "EX-" + "2" * 64, "store_id": "AS-" + "1" * 32}
    change(decision)
    a, pending = _anchor_with_pending(decision)
    with pytest.raises(AnchorStuck, match=why):
        a._check_terminal_before_confirm(None, pending)


def test_f01_status_mismatch_is_refused():
    decision = {"status": "BLOCKED", "execution_id": "EX-" + "2" * 64, "store_id": "AS-" + "1" * 32}
    a, pending = _anchor_with_pending(decision)
    with pytest.raises(AnchorStuck, match="terminal status"):
        a._check_terminal_before_confirm(None, pending)


def test_f01_wal_record_not_carrying_the_anchored_state_is_refused():
    from core.anchor import digest
    decision = {"status": "PASS", "execution_id": "EX-" + "2" * 64, "store_id": "AS-" + "1" * 32}
    a, pending = _anchor_with_pending(decision, pending_digest=digest({"n": 1}))
    wal = {"replay": _Replay([{"transition": "STATE_COMMITTED", "payload": {"namespace": "state", "state": {"n": 2}}}])}
    with pytest.raises(AnchorStuck, match="does not carry the anchored terminal state"):
        a._check_terminal_before_confirm(wal, pending)
    wal = {"replay": _Replay([{"transition": "STATE_COMMITTED", "payload": {"namespace": "state", "state": {"n": 1}}}])}
    a._check_terminal_before_confirm(wal, pending)  # positive


# ----------------------------------------------------------------- F-02 ----

AS, EX = "AS-" + "2" * 32, "EX-" + "1" * 64


def _record(version=2, generation=1):
    body = {"version": version, "sequence": 1, "transition": "STATE_COMMITTED",
            "payload": {"namespace": "state", "state": {"n": 1}}, "wal_id": "c" * 32, "generation": generation,
            "prev": WAL_GENESIS}
    return {**body, "checksum": DurableTransitionLog._checksum_v2(body)}


@pytest.mark.parametrize("version,generation,match", [
    (3, 1, "version"), (1, 1, "version"), (True, 1, "version"),
    (2, 2, "generation"), (2, 0, "generation"),
])
def test_f02_service_refuses_unsupported_records_before_any_pending_state(tmp_path, version, generation, match):
    init(str(tmp_path / "a"))
    st = AnchorState(str(tmp_path / "a"))
    st.enroll("ns", AS)
    req = {"op": "begin", "namespace": "ns", "nonce": "b" * 32, "store_id": AS, "execution_id": EX}
    rec = st.handle(req)["body"]["record"]
    from core.anchor import digest
    wal = _record(version, generation)
    pending = {"version": 1, "digest": digest({"n": 1}), "terminal_status": None, "terminal_decision_digest": None,
               "prev_wal_head": None, "prev_wal_sequence": 0, "target_wal_id": "c" * 32,
               "target_generation": generation if type(generation) is int and generation >= 1 else 1,
               "target_wal_head": wal["checksum"], "target_wal_sequence": 1}
    body = st.handle({**req, "op": "prepare", "expected_counter": rec["counter"], "pending": pending,
                      "wal_record": wal})["body"]
    assert body["ok"] is False and match in body["error"], body
    assert st.handle({**req, "op": "read"})["body"]["record"]["pending"] is None  # nothing pending created


def test_f02_service_accepts_the_supported_record(tmp_path):
    init(str(tmp_path / "a"))
    st = AnchorState(str(tmp_path / "a"))
    st.enroll("ns", AS)
    req = {"op": "begin", "namespace": "ns", "nonce": "b" * 32, "store_id": AS, "execution_id": EX}
    rec = st.handle(req)["body"]["record"]
    from core.anchor import digest
    wal = _record()
    pending = {"version": 1, "digest": digest({"n": 1}), "terminal_status": None, "terminal_decision_digest": None,
               "prev_wal_head": None, "prev_wal_sequence": 0, "target_wal_id": "c" * 32, "target_generation": 1,
               "target_wal_head": wal["checksum"], "target_wal_sequence": 1}
    body = st.handle({**req, "op": "prepare", "expected_counter": rec["counter"], "pending": pending,
                      "wal_record": wal})["body"]
    assert body["ok"], body


@pytest.mark.parametrize("field,value", [("version", 3), ("version", True), ("generation", 2),
                                          ("generation", True), ("sequence", True)])
def test_f02_writer_refuses_altered_records_even_with_a_valid_checksum(tmp_path, field, value):
    store = WalStateStore(str(tmp_path / "u.json"))
    rec = store.prepare_save_if({"n": 1}, 0)
    body = {k: v for k, v in rec.items() if k != "checksum"}
    body[field] = value
    forged = {**body, "checksum": DurableTransitionLog._checksum_v2(body)}
    with pytest.raises(DurableWalIntegrityError):
        store.wal.append_prepared(forged, lambda r: None)
    assert store.wal.replay().records == [] or len(store.wal.replay().records) == 0
    store.commit_prepared(rec, 0)  # positive: the genuine record is written


# ----------------------------------------------------------------- F-03 ----

def _hex(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


@pytest.mark.parametrize("value", [
    "AB" * 32, "ab" * 31, "ab" * 33, " " + "ab" * 32, "0x" + "ab" * 31, "ab" * 32 + "\n", 123, None, b"ab" * 32,
])
def test_f03_public_keys_are_parsed_strictly(value):
    with pytest.raises(il.IssuerLifecycleError):
        il.parse_public_key(value)


def test_f03_valid_key_parses():
    il.parse_public_key(_hex(Ed25519PrivateKey.generate()))


@pytest.fixture
def life(tmp_path, monkeypatch):
    monkeypatch.setenv(il.TEST_ONLY_ENV, "1")
    authority = Ed25519PrivateKey.generate()
    return {"authority": authority, "pub": _hex(authority),
            "store": il.LifecycleStore(str(tmp_path / "log.json"), _hex(authority),
                                       il.FileHeadCommitment(str(tmp_path / "head.json"))),
            "tmp": tmp_path}


def _enroll(life, entries, at=1000):
    return il.make_entry(life["authority"], entries, event="ENROLL", public_key=_hex(Ed25519PrivateKey.generate()),
                         valid_from=at, valid_until=None, at=at)


@pytest.mark.parametrize("field,value", [
    ("seq", True), ("seq", 1.0), ("seq", "1"), ("at", True), ("valid_from", -1), ("valid_until", 1.5),
    ("public_key", "AB" * 32), ("signature", None),
])
def test_f03_entries_with_loose_types_or_encodings_are_refused(life, field, value):
    entry = _enroll(life, [])
    life["store"].append(entry)
    bad = dict(entry, **{field: value})
    with pytest.raises(il.IssuerLifecycleError):
        il.verify_log([bad], life["pub"], life["store"].commitment)


def test_f03_uppercase_signature_is_refused(life):
    entry = _enroll(life, [])
    life["store"].append(entry)
    with pytest.raises(il.IssuerLifecycleError, match="signature"):
        il.verify_log([dict(entry, signature=entry["signature"].upper())], life["pub"], life["store"].commitment)


def test_f03_authority_key_is_parsed_strictly(life):
    life["store"].append(_enroll(life, []))
    entries, _ = life["store"].load()
    with pytest.raises(il.IssuerLifecycleError):
        il.verify_log(entries, life["pub"].upper(), life["store"].commitment)


# ----------------------------------------------------------------- F-04 ----

def _vetoed(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "veto"})
    return world, store


def _verify(world, store):
    orch.verify_terminal_decision(world["aios"], world["contract_id"], world["actor"], world["permit_id"],
                                  store.load(), max_steps=1)


def test_f04_positive_recorded_cause_equals_the_rederived_cause(tmp_path):
    world, store = _vetoed(tmp_path)
    _verify(world, store)


@pytest.mark.parametrize("kind", ["POLICY_TERMINAL", "EXECUTION_FAILURE", "BUDGET_EXHAUSTED", "AUTHORITY_BLOCK"])
def test_f04_well_formed_but_different_cause_is_refused(tmp_path, kind):
    world, store = _vetoed(tmp_path)
    path = _decision_file(world)
    record = json.loads(path.read_text())
    record["terminal_cause"] = {"kind": kind, "detail_digest": record["terminal_cause"]["detail_digest"]}
    record["decision_core_digest"] = ea.decision_core_digest(record)  # consistent, self-signed shape
    path.write_text(canonical_json(record))
    with pytest.raises(orch.GovernedStateMismatch, match="terminal_cause"):
        _verify(world, store)


def test_f04_same_kind_with_another_detail_digest_is_refused(tmp_path):
    world, store = _vetoed(tmp_path)
    path = _decision_file(world)
    record = json.loads(path.read_text())
    record["terminal_cause"]["detail_digest"] = "0" * 64
    record["decision_core_digest"] = ea.decision_core_digest(record)
    path.write_text(canonical_json(record))
    with pytest.raises(orch.GovernedStateMismatch, match="terminal_cause"):
        _verify(world, store)


def test_f04_mismatch_on_resume_fails_closed(tmp_path):
    world, store = _vetoed(tmp_path)
    path = _decision_file(world)
    record = json.loads(path.read_text())
    record["terminal_cause"]["detail_digest"] = "0" * 64
    record["decision_core_digest"] = ea.decision_core_digest(record)
    path.write_text(canonical_json(record))
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and adapter.calls == 0, result


# ----------------------------------------------------------------- F-05 ----

def test_f05_crash_between_log_and_commitment_rolls_forward(life, monkeypatch):
    life["store"].append(_enroll(life, []))
    entries, _ = life["store"].load()
    nxt = _enroll(life, entries, at=2000)

    def dies(*a, **k):
        raise KeyboardInterrupt("power loss after the log fsync")

    with monkeypatch.context() as m:
        m.setattr(il.FileHeadCommitment, "advance", dies)
        with pytest.raises(KeyboardInterrupt):
            life["store"].append(nxt)
    assert life["store"].commitment.read()[0] == 1           # head not advanced
    with pytest.raises(il.IssuerLifecycleError, match="never recorded"):
        il.verify_log(life["store"]._read(), life["pub"], life["store"].commitment)  # strict verify still refuses
    entries, keys = life["store"].load()                     # recovery: roll forward exactly one entry
    assert len(entries) == 2 and life["store"].commitment.read()[0] == 2 and len(keys) == 2
    assert life["store"].load()[0] == entries                # idempotent


def test_f05_crash_during_log_write_keeps_the_old_log(life):
    life["store"].append(_enroll(life, []))
    Path(life["store"].path + ".tmp").write_text("partial")
    entries, _ = life["store"].load()
    assert len(entries) == 1 and not Path(life["store"].path + ".tmp").exists()


def test_f05_two_uncommitted_entries_are_refused(life):
    life["store"].append(_enroll(life, []))
    entries = life["store"]._read()
    e2 = _enroll(life, entries, 2000)
    e3 = _enroll(life, entries + [e2], 3000)
    life["store"]._write(entries + [e2, e3])
    with pytest.raises(il.IssuerLifecycleError, match="never recorded"):
        life["store"].load()
    assert life["store"].commitment.read()[0] == 1


def test_f05_unsigned_extra_entry_is_not_rolled_forward(life):
    life["store"].append(_enroll(life, []))
    entries = life["store"]._read()
    rogue = il.make_entry(Ed25519PrivateKey.generate(), entries, event="ENROLL",
                          public_key=_hex(Ed25519PrivateKey.generate()), valid_from=2000, valid_until=None, at=2000)
    life["store"]._write(entries + [rogue])
    with pytest.raises(il.IssuerLifecycleError, match="signature"):
        life["store"].load()
    assert life["store"].commitment.read()[0] == 1


def test_f05_forked_extra_entry_is_not_rolled_forward(life):
    life["store"].append(_enroll(life, []))
    life["store"].append(_enroll(life, life["store"]._read(), 2000))
    entries = life["store"]._read()
    other = _enroll(life, entries[:1], 2500)
    life["store"]._write([entries[0], other, _enroll(life, [entries[0], other], 3000)])
    with pytest.raises(il.IssuerLifecycleError, match="fork"):
        life["store"].load()


def test_f05_restored_backup_is_still_refused(life):
    life["store"].append(_enroll(life, []))
    backup = life["store"]._read()
    life["store"].append(_enroll(life, backup, 2000))
    life["store"]._write(backup)
    with pytest.raises(il.IssuerLifecycleError, match="rollback"):
        life["store"].load()


def test_f05_unavailable_commitment_stays_blocked(life):
    life["store"].append(_enroll(life, []))
    life["store"].commitment = il.UnavailableHeadCommitment()
    with pytest.raises(il.IssuerLifecycleUnavailable):
        life["store"].load()


CHILD = """
import os, signal, sys
os.environ["AIOS_ISSUER_LIFECYCLE_TEST_ONLY"] = "1"
import core.issuer_lifecycle as il
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
d, auth_hex_file, mode = sys.argv[1:4]
raw = bytes.fromhex(open(auth_hex_file).read())
auth = Ed25519PrivateKey.from_private_bytes(raw)
pub = auth.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
store = il.LifecycleStore(d + "/log.json", pub, il.FileHeadCommitment(d + "/head.json"))
entries, _ = store.load()
new = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw,
                                                             serialization.PublicFormat.Raw).hex()
entry = il.make_entry(auth, entries, event="ENROLL", public_key=new, valid_from=1000 + len(entries),
                      valid_until=None, at=1000 + len(entries))
if mode == "kill":
    il.FileHeadCommitment.advance = lambda *a, **k: os.kill(os.getpid(), signal.SIGKILL)
store.append(entry)
print(len(store.load()[0]))
"""


def test_f05_sigkill_between_log_fsync_and_commitment_is_recoverable(tmp_path):
    key = Ed25519PrivateKey.generate()
    (tmp_path / "auth").write_text(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                     serialization.NoEncryption()).hex())
    env = {**os.environ, "PYTHONPATH": str(ROOT)}

    def run(mode):
        return subprocess.run([sys.executable, "-c", textwrap.dedent(CHILD), str(tmp_path), str(tmp_path / "auth"),
                               mode], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)

    assert run("ok").stdout.strip() == "1"
    assert run("kill").returncode == -9
    out = run("ok")  # recovers the killed append, then appends one more
    assert out.returncode == 0 and out.stdout.strip() == "3", out.stderr[-2000:]
