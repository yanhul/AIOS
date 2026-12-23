# AIOS-CONTRACT: D8b round 3 P0-1: anchor generation, service-boundary validation, WAL head continuity, singleton
# AIOS-REGRESSION: generation was hardcoded; service accepted malformed points; WAL history was not committed
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: services here run as the test UID; real-UID isolation is in test_d8b_r3_principal.py
# AIOS-BASELINE: D8b round-2 review findings at 309ae6f
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.anchor import AnchorClient, AnchorContinuityError, AnchorUnavailable, GovernedAnchor, ZERO_DIGEST, digest
from core.anchor_service import AnchorState, UnsafeServiceState, init
from core.orchestrator import ANCHOR_REASON, derive_execution_id
from core.wal_state_store import WalStateStore
from tests.conftest import start_anchor_service
from tests.test_ws_a_authority_state import Adapter, governed, make_world

ROOT = Path(__file__).resolve().parents[1]
H = "a" * 64
EX = "EX-" + "1" * 64
AS = "AS-" + "2" * 32


def _canon(body):
    return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _rows(store):
    return [json.loads(l) for l in Path(store.wal_path).read_text().splitlines() if l.strip()]


# --- generation is read, never synthesized -------------------------------------

def test_wal_identity_reads_generation_from_the_records(tmp_path):
    store = WalStateStore(str(tmp_path / "s.json"))
    store.save({"n": 1})
    replay = store.wal.replay()
    assert replay.generation == _rows(store)[0]["generation"] == 1
    wal = GovernedAnchor.wal_identity(store)
    assert (wal["wal_id"], wal["generation"], wal["head"], wal["sequence"]) == (
        replay.wal_id, replay.generation, replay.head, 1)


def test_legacy_v1_wal_has_no_identity_and_is_refused(tmp_path):
    store = WalStateStore(str(tmp_path / "s.json"))
    body = {"version": 1, "sequence": 1, "transition": "STATE_COMMITTED",
            "payload": {"namespace": "state", "state": {"n": 1}}}
    import hashlib
    Path(store.wal_path).write_bytes(_canon({**body, "checksum": hashlib.sha256(_canon(body)).hexdigest()}))
    assert store.wal.replay().generation is None
    with pytest.raises(AnchorContinuityError, match="no v2 identity"):
        GovernedAnchor.wal_identity(store)


# --- service-boundary validation (unit, AnchorState without a socket) ---------

@pytest.fixture
def state(tmp_path):
    directory = tmp_path / "anchor"
    init(str(directory))
    st = AnchorState(str(directory))
    st.enroll("ns", AS)
    return st


def _req(op, **extra):
    return {"op": op, "namespace": "ns", "nonce": "b" * 32, "store_id": AS, "execution_id": EX, **extra}


def _ok(st, op, **extra):
    body = st.handle(_req(op, **extra))["body"]
    assert body["ok"], body
    return body["record"]


def _refused(st, op, match, **extra):
    body = st.handle(_req(op, **extra))["body"]
    assert body["ok"] is False and match in body["error"], body
    return body


from core.durable_wal import DurableTransitionLog, WAL_GENESIS  # noqa: E402

WID = "c" * 32
S1, S2 = {"n": 1}, {"n": 2}


def _wal_rec(state_obj=None, seq=1, prev=None, wal_id=WID, gen=1, transition="STATE_COMMITTED"):
    body = {"version": 2, "sequence": seq, "transition": transition,
            "payload": {"namespace": "state", "state": S1 if state_obj is None else state_obj},
            "wal_id": wal_id, "generation": gen, "prev": prev or WAL_GENESIS}
    return {**body, "checksum": DurableTransitionLog._checksum_v2(body)}


def _pending(rec=None, **over):
    rec = rec or _wal_rec()
    p = {"version": rec["sequence"], "digest": digest(rec["payload"]["state"]), "terminal_status": None,
         "terminal_decision_digest": None, "prev_wal_head": None if rec["sequence"] == 1 else rec["prev"],
         "prev_wal_sequence": rec["sequence"] - 1, "target_wal_id": rec["wal_id"],
         "target_generation": rec["generation"], "target_wal_head": rec["checksum"],
         "target_wal_sequence": rec["sequence"]}
    p.update(over)
    return p


def _prep(st, counter, rec=None, **over):
    rec = rec or _wal_rec()
    return _ok(st, "prepare", expected_counter=counter, pending=_pending(rec, **over), wal_record=rec)


def _confirm(st, rec_anchor, rec):
    return _ok(st, "confirm", expected_counter=rec_anchor["counter"], version=rec["sequence"], wal_id=rec["wal_id"],
               generation=rec["generation"], wal_head=rec["checksum"], wal_sequence=rec["sequence"])


@pytest.mark.parametrize("over,match", [
    ({"extra": 1}, "fields"), ({"version": True}, "version"), ({"version": -1}, "version"),
    ({"version": 2}, "successor"), ({"digest": "A" * 64}, "digest"), ({"digest": ZERO_DIGEST}, "written state"),
    ({"terminal_status": "PASS"}, "inconsistent"), ({"terminal_decision_digest": H}, "inconsistent"),
    ({"terminal_status": "pass", "terminal_decision_digest": H}, "governed terminal status"),
    ({"terminal_status": "CUSTOM_DONE", "terminal_decision_digest": H}, "governed terminal status"),
    ({"terminal_status": "PASS", "terminal_decision_digest": "x"}, "terminal decision digest"),
    ({"prev_wal_head": H, "prev_wal_sequence": 0}, "WAL sequence"),
    ({"prev_wal_head": H, "prev_wal_sequence": 3}, "successor"),
    ({"prev_wal_sequence": -1}, "successor"),
    ({"target_wal_head": None}, "store without a WAL"),
    ({"target_wal_sequence": 2}, "successor"),
    ({"target_wal_id": "x"}, "identity"),
])
def test_prepare_rejects_malformed_or_inconsistent_points(state, over, match):
    rec = _ok(state, "begin")
    _refused(state, "prepare", match, expected_counter=rec["counter"], pending=_pending(**over),
             wal_record=_wal_rec())


@pytest.mark.parametrize("record,match", [
    ({**_wal_rec(), "checksum": "b" * 64}, "checksum"),
    (_wal_rec(S2), "checksum"),                                    # other state: other head than the target
    (_wal_rec(prev="d" * 64), "checksum"),
    ({k: v for k, v in _wal_rec().items() if k != "prev"}, "fields"),
    (None, "exact WAL record"),
])
def test_prepare_recomputes_and_binds_the_exact_wal_record(state, record, match):
    rec = _ok(state, "begin")
    _refused(state, "prepare", match, expected_counter=rec["counter"], pending=_pending(), wal_record=record)


def test_prepare_refuses_a_record_whose_state_is_not_the_pending_state(state):
    rec = _ok(state, "begin")
    wal = _wal_rec(S2)
    _refused(state, "prepare", "pending state digest", expected_counter=rec["counter"],
             pending=_pending(wal, digest=digest(S1)), wal_record=wal)


def test_prepare_refuses_a_non_state_record(state):
    rec = _ok(state, "begin")
    wal = _wal_rec(transition="NAMESPACE_COMMITTED")
    _refused(state, "prepare", "governed state record", expected_counter=rec["counter"], pending=_pending(wal),
             wal_record=wal)


@pytest.mark.parametrize("counter", [True, -1, 1.0, "0", 5])
def test_prepare_rejects_bad_or_stale_counters(state, counter):
    _ok(state, "begin")
    _refused(state, "prepare", "counter", expected_counter=counter, pending=_pending(), wal_record=_wal_rec())


def test_unknown_request_fields_and_ops_are_refused(state):
    _refused(state, "begin", "unexpected request fields", sneaky=True)
    body = state.handle({**_req("begin"), "op": "drop"})["body"]
    assert body["ok"] is False
    body = state.handle({**_req("begin"), "execution_id": "EX-nope"})["body"]
    assert body["ok"] is False and "execution id" in body["error"]


def _prepared(st, **over):
    rec = _ok(st, "begin")
    return _prep(st, rec["counter"], **over)


@pytest.mark.parametrize("over,match", [
    ({"version": 2}, "nothing pending"), ({"wal_id": "e" * 32}, "other than the one anchored"),
    ({"generation": 2}, "other than the one anchored"), ({"generation": True}, "WAL identity"),
    ({"wal_sequence": 2}, "other than the one anchored"), ({"wal_head": None}, "other than the one anchored"),
    ({"wal_head": "f" * 64}, "other than the one anchored"),
])
def test_confirm_rejects_any_wal_commitment_other_than_the_prepared_target(state, over, match):
    rec = _prepared(state)
    wal = _wal_rec()
    fields = {"version": 1, "wal_id": wal["wal_id"], "generation": 1, "wal_head": wal["checksum"], "wal_sequence": 1}
    fields.update(over)
    _refused(state, "confirm", match, expected_counter=rec["counter"], **fields)


def test_confirm_commits_the_target_and_prepared_at(state):
    rec = _prepared(state)
    assert type(rec["pending"]["prepared_at"]) is int
    done = _confirm(state, rec, _wal_rec())
    assert done["committed"]["wal_head"] == _wal_rec()["checksum"]
    assert done["committed"]["prepared_at"] == rec["pending"]["prepared_at"]


def test_next_record_cannot_switch_wal_identity(state):
    rec = _confirm(state, _prepared(state), _wal_rec())
    nxt = _wal_rec(S2, seq=2, prev=_wal_rec()["checksum"], wal_id="e" * 32)
    _refused(state, "prepare", "another WAL identity", expected_counter=rec["counter"], pending=_pending(nxt),
             wal_record=nxt)


def test_abort_requires_the_pending_transaction(state):
    rec = _prepared(state)
    _refused(state, "abort", "nothing pending", expected_counter=rec["counter"], version=2)
    rec = _ok(state, "abort", expected_counter=rec["counter"], version=1)
    _refused(state, "abort", "nothing pending", expected_counter=rec["counter"], version=1)


def test_terminal_pending_point_cannot_be_aborted(state):
    rec = _prepared(state, terminal_status="BLOCKED", terminal_decision_digest=H)
    _refused(state, "abort", "cannot be aborted", expected_counter=rec["counter"], version=1)
    assert _ok(state, "read")["pending"]["terminal_status"] == "BLOCKED"


def test_non_terminal_pending_expires_but_terminal_pending_does_not(tmp_path):
    directory = tmp_path / "anchor"
    init(str(directory))
    now = {"t": 1_000_000}
    st = AnchorState(str(directory), pending_ttl=60, clock=lambda: now["t"])
    st.enroll("ns", AS)
    rec = _prepared(st)
    now["t"] += 61
    _refused(st, "confirm", "lifetime", expected_counter=rec["counter"], version=1, wal_id=WID, generation=1,
             wal_head=_wal_rec()["checksum"], wal_sequence=1)
    rec = _ok(st, "abort", expected_counter=rec["counter"], version=1)
    rec = _prep(st, rec["counter"], terminal_status="PASS", terminal_decision_digest=H)
    now["t"] += 10 ** 6  # a delayed restart must still be able to complete a terminal write
    done = _confirm(st, rec, _wal_rec())
    assert done["committed"]["terminal_status"] == "PASS"


def test_signed_answer_carries_the_service_time(state):
    body = state.handle(_req("read"))["body"]
    assert type(body["response_time"]) is int and abs(body["response_time"] - int(time.time())) < 5


_C0 = {"version": 0, "digest": ZERO_DIGEST, "wal_id": None, "generation": None, "wal_head": None, "wal_sequence": 0,
       "terminal_status": None, "terminal_decision_digest": None, "prepared_at": None}


@pytest.mark.parametrize("committed,match", [
    ({"version": 1}, "fields"),
    ({**_C0, "version": 1, "digest": H, "wal_id": "c" * 32, "wal_head": H, "wal_sequence": 1}, "inconsistent"),
    ({**_C0, "terminal_status": "PASS", "terminal_decision_digest": H}, "version 0"),
    ({**_C0, "version": 2, "digest": H, "wal_sequence": 5}, "WAL sequence"),
    ({**_C0, "version": 1, "digest": H, "wal_id": WID, "generation": 1, "wal_head": H, "wal_sequence": 1,
      "terminal_status": "PASS", "terminal_decision_digest": H}, "cannot install a terminal point"),
])
def test_operator_adopt_validates_complete_point_contents(state, committed, match):
    with pytest.raises(ValueError, match=match):
        state.adopt("ns", AS, EX, committed)


def test_operator_adopt_cannot_replace_a_terminal_execution_or_pending_terminal(state):
    rec = _prepared(state, terminal_status="INCONCLUSIVE", terminal_decision_digest=H)
    with pytest.raises(ValueError, match="terminal pending"):
        state.adopt("ns", AS, EX, _C0)
    _confirm(state, rec, _wal_rec())
    with pytest.raises(ValueError, match="terminal execution"):
        state.adopt("ns", AS, EX, _C0)


def test_socket_adopt_is_refused_without_the_test_switch(state):
    _refused(state, "adopt", "operator action", committed=_C0)


def test_terminal_execution_cannot_be_prepared_again(state):
    rec = _prepared(state, terminal_status="INCONCLUSIVE", terminal_decision_digest=H)
    rec = _confirm(state, rec, _wal_rec())
    nxt = _wal_rec(S2, seq=2, prev=_wal_rec()["checksum"])
    _refused(state, "prepare", "terminal", expected_counter=rec["counter"], pending=_pending(nxt), wal_record=nxt)


# --- WAL head continuity in the governed path ----------------------------------

def _passed(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    assert governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False,
                                                                   "evidence": "veto"})["status"] == "INCONCLUSIVE"
    return world, store


def _blocked(world, store, fragment):
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(store.snapshot_path)))
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(ANCHOR_REASON), result
    assert fragment in result["block_reason"], result["block_reason"]
    assert adapter.calls == 0


def test_unanchored_non_state_append_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    store.wal.append(transition="NAMESPACE_COMMITTED", payload={"namespace": "memory", "value": {"x": 1}})
    _blocked(world, store, "records the anchor never committed")


def test_rewritten_history_with_the_same_final_state_is_detected(tmp_path):
    from core.durable_wal import WAL_DOMAIN, WAL_GENESIS
    import hashlib
    world, store = _passed(tmp_path)
    rows = _rows(store)
    rows[0]["payload"]["state"] = dict(rows[0]["payload"]["state"], note="rewritten")
    out, prev = [], WAL_GENESIS
    for i, r in enumerate(rows):
        body = {k: r[k] for k in ("version", "transition", "payload", "wal_id", "generation")}
        body.update(sequence=i + 1, prev=prev)
        prev = hashlib.sha256(WAL_DOMAIN + _canon(body)).hexdigest()
        out.append({**body, "checksum": prev})
    Path(store.wal_path).write_bytes(b"".join(_canon(r) for r in out))
    assert store.load_versioned() == WalStateStore(str(store.snapshot_path)).load_versioned()
    _blocked(world, store, "does not contain the anchored WAL head")


def test_unanchored_append_between_governed_transitions_stops_the_next_prepare(tmp_path, monkeypatch):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    real = GovernedAnchor.confirm
    done = []

    def confirm_then_inject(self, inner, version):
        real(self, inner, version)
        if not done:
            done.append(True)
            inner.wal.append(transition="NAMESPACE_COMMITTED", payload={"namespace": "memory", "value": {}})

    refused = []
    real_prepare = GovernedAnchor.prepare

    def watch_prepare(self, inner, version, state, decision, **kw):
        try:
            return real_prepare(self, inner, version, state, decision, **kw)
        except AnchorContinuityError as exc:
            refused.append(str(exc))
            raise

    monkeypatch.setattr(GovernedAnchor, "confirm", confirm_then_inject)
    monkeypatch.setattr(GovernedAnchor, "prepare", watch_prepare)
    with pytest.raises(Exception):  # fail closed: the run does not complete
        governed(world, Adapter(), store)
    assert refused and "records the anchor never committed" in refused[0]
    assert store.load_versioned()[1] == 1  # the terminal state was never written


# --- service process ownership and cross-process serialization ----------------

def _service_cmd(*args):
    return [sys.executable, "-m", "core.anchor_service", *args]


def test_second_service_on_the_same_state_refuses_to_start():
    directory = tempfile.mkdtemp(prefix="aios-r3-")
    proc, sock, public = start_anchor_service(directory, auto_enroll=False)
    try:
        second = subprocess.run(_service_cmd("serve", "--state", str(Path(directory) / "state"),
                                             "--socket", str(Path(directory) / "second.sock")),
                                cwd=str(ROOT), capture_output=True, text=True, timeout=30)
        assert second.returncode == 3 and "already owns this state" in second.stderr
    finally:
        proc.terminate()
        proc.wait(timeout=10)


ENROLL_LOOP = """
import sys
from core.anchor_service import AnchorState
state, tag = sys.argv[1], sys.argv[2]
st = AnchorState(state)
for i in range(20):
    st.enroll(f"ns-{tag}-{i}", "AS-" + "3" * 32)
"""


def test_competing_processes_serialize_state_mutations(tmp_path):
    directory = tmp_path / "anchor"
    init(str(directory))
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    procs = [subprocess.Popen([sys.executable, "-c", ENROLL_LOOP, str(directory), str(t)], cwd=str(ROOT),
                              env=env, stderr=subprocess.PIPE) for t in range(4)]
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err.decode()
    data = json.loads((directory / "anchor-state.json").read_text())
    assert len(data["namespaces"]) == 80  # no lost update across 4 processes


# --- startup fails closed -------------------------------------------------------

def _serve(directory, *extra, env_extra=None):
    env = {**os.environ, **(env_extra or {})}
    env.pop("AIOS_ANCHOR_SERVICE_TEST_ONLY", None) if not env_extra else None
    return subprocess.run(_service_cmd("serve", "--state", str(directory / "state"), "--socket",
                                       str(directory / "a.sock"), *extra),
                          cwd=str(ROOT), capture_output=True, text=True, timeout=30, env=env)


@pytest.fixture
def svc_dir():
    directory = Path(tempfile.mkdtemp(prefix="aios-r3s-"))
    init(str(directory / "state"))
    yield directory
    import shutil
    shutil.rmtree(directory, ignore_errors=True)


@pytest.mark.parametrize("damage,match", [
    (lambda d: os.chmod(d / "state", 0o755), "directory owned by the service UID"),
    (lambda d: os.chmod(d / "state" / "anchor.key", 0o644), "anchor.key"),
    (lambda d: ((d / "state" / "anchor.key").rename(d / "k"), (d / "state" / "anchor.key").symlink_to(d / "k")),
     "Too many levels|symlink|ELOOP"),
    (lambda d: (d / "state" / "anchor-state.json").write_text('{"namespaces": {"x": 1}}'), "malformed"),
    (lambda d: (d / "state" / "anchor-state.json").write_text('{"namespaces": {}, "namespaces": {}}'),
     "duplicate"),
    (lambda d: (d / "a.sock").write_text("not a socket"), "non-socket"),
    (lambda d: (d / "state" / "anchor-state.json").write_bytes(b'{"namespaces": {'), "Expecting|refused"),
])
def test_service_startup_fails_closed_on_insecure_or_corrupt_state(svc_dir, damage, match):
    damage(svc_dir)
    result = _serve(svc_dir)
    assert result.returncode == 3, result.stderr
    assert any(m in result.stderr for m in match.split("|")), result.stderr


def test_test_only_switches_are_refused_by_default_and_with_a_runtime_uid(svc_dir):
    plain = _serve(svc_dir, "--auto-enroll")
    assert plain.returncode == 3 and "test-only" in plain.stderr
    prod = _serve(svc_dir, "--allow-socket-adopt", "--runtime-uid", "12345",
                  env_extra={"AIOS_ANCHOR_SERVICE_TEST_ONLY": "1"})
    assert prod.returncode == 3 and "test-only" in prod.stderr


def test_service_refuses_to_run_as_the_runtime_uid(svc_dir):
    result = _serve(svc_dir, "--runtime-uid", str(os.geteuid()))
    assert result.returncode == 3 and "must not run as the runtime UID" in result.stderr


# --- client limits --------------------------------------------------------------

def test_oversized_anchor_answer_is_refused():
    path = tempfile.mktemp(prefix="aios-big-", suffix=".sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def flood():
        conn, _ = server.accept()
        conn.recv(65536)
        try:
            conn.sendall(b"x" * (2 << 20))
        except OSError:
            pass
        conn.close()

    thread = threading.Thread(target=flood)
    thread.start()
    try:
        client = AnchorClient(path, os.environ["AIOS_ANCHOR_PUBLIC_KEY"], "ns")
        with pytest.raises(AnchorUnavailable, match="maximum size"):
            client.call("read", store_id=AS, execution_id=EX)
    finally:
        thread.join(timeout=10)
        server.close()
        os.unlink(path)


def test_anchor_state_corrupted_while_serving_fails_closed(tmp_path, monkeypatch):
    directory = tempfile.mkdtemp(prefix="aios-r3c-")
    proc, sock, public = start_anchor_service(directory, auto_enroll=True)
    try:
        monkeypatch.setenv("AIOS_ANCHOR_SOCKET", sock)
        monkeypatch.setenv("AIOS_ANCHOR_PUBLIC_KEY", public)
        world = make_world(tmp_path / "aios")
        store = WalStateStore(str(tmp_path / "s.json"))
        assert governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False,
                                                                       "evidence": "v"})["status"] == "INCONCLUSIVE"
        state_file = Path(directory) / "state" / "anchor-state.json"
        data = json.loads(state_file.read_text())
        ns = next(iter(data["namespaces"].values()))
        rec = next(iter(ns["executions"].values()))
        rec["committed"]["wal_sequence"] = -5  # malformed: the service must refuse to answer from it
        state_file.write_text(json.dumps(data))
        result = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
        assert result["status"] == "BLOCKED" and "state unavailable" in result["block_reason"], result
    finally:
        proc.terminate()
        proc.wait(timeout=10)
