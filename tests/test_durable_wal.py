# AIOS-CONTRACT: durable append-only WAL sequencing, integrity, and tail recovery
# AIOS-REGRESSION: Prevent durable transition corruption from being silently accepted
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: Covers WAL replay, truncation, corruption, and receipt boundary
# AIOS-BASELINE: Tests target the existing durable WAL contract baseline

from pathlib import Path

import pytest

from core.durable_wal import DurableTransitionLog, DurableWalIntegrityError


def test_wal_append_is_replayable_and_sequenced(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / ".aios" / "durable" / "wal.jsonl"))
    first = wal.append(transition="ENQUEUED", payload={"workload_id": "w1"})
    second = wal.append(transition="STARTED", payload={"workload_id": "w1", "attempt_id": "A1"})

    replay = wal.replay()
    assert [r["sequence"] for r in replay.records] == [1, 2]
    assert [r["transition"] for r in replay.records] == ["ENQUEUED", "STARTED"]
    assert replay.dropped_tail_records == 0
    assert first["checksum"] != second["checksum"]


def test_wal_discards_only_a_truncated_final_record(tmp_path):
    path = Path(tmp_path / "wal.jsonl")
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    committed_prefix = path.read_bytes()
    with path.open("ab") as fh:
        fh.write(b'{"version":1,"sequence":2,"transition":"STARTED"')
        fh.flush()

    replay = wal.replay()
    assert len(replay.records) == 1
    assert replay.dropped_tail_records == 1

    wal.append(transition="STARTED", payload={"id": "w1"})
    replay = wal.replay()
    assert len(replay.records) == 2
    assert replay.records[-1]["sequence"] == 2
    assert replay.dropped_tail_records == 0
    repaired = path.read_bytes()
    assert repaired.startswith(committed_prefix)
    assert repaired.splitlines(keepends=True)[0] == committed_prefix


def test_wal_rejects_malformed_newline_terminated_final_record(tmp_path):
    path = Path(tmp_path / "wal.jsonl")
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    with path.open("ab") as fh:
        fh.write(b'{"version":1,"sequence":2,broken}\n')
        fh.flush()

    with pytest.raises(DurableWalIntegrityError, match="invalid committed WAL record"):
        wal.replay()


def test_wal_rejects_corruption_before_final_tail(tmp_path):
    path = Path(tmp_path / "wal.jsonl")
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    wal.append(transition="STARTED", payload={"id": "w1"})
    lines = path.read_bytes().splitlines(keepends=True)
    lines[0] = b'{"corrupt":true}\n'
    path.write_bytes(b"".join(lines))

    with pytest.raises(DurableWalIntegrityError, match="checksum"):
        wal.replay()


def test_wal_append_once_serializes_duplicate_idempotency_keys(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))
    first, appended = wal.append_once(
        transition="NAMESPACE_APPENDED",
        payload={"namespace": "memory", "item": {"mutation_id": "M-1", "value": 1}},
        unique_path=("item", "mutation_id"),
        unique_value="M-1",
        scope_path=("namespace",),
        scope_value="memory",
    )
    assert appended is True
    replay, appended = wal.append_once(
        transition="NAMESPACE_APPENDED",
        payload={"namespace": "memory", "item": {"mutation_id": "M-1", "value": 2}},
        unique_path=("item", "mutation_id"),
        unique_value="M-1",
        scope_path=("namespace",),
        scope_value="memory",
    )
    assert appended is False
    assert replay == first
    assert len(wal.replay().records) == 1


def test_wal_is_not_an_execution_receipt(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))
    record = wal.append(
        transition="STARTED",
        payload={"effect_id": "e1", "attempt_id": "A1"},
    )
    assert record["transition"] == "STARTED"
    assert record["payload"]["effect_id"] == "e1"
    assert "status" not in record


def test_wal_append_fsyncs_parent_directory_after_file_fsync(tmp_path, monkeypatch):
    import core.durable_wal as durable_wal

    path = tmp_path / "nested" / "wal.jsonl"
    calls = []
    original = durable_wal._fsync_parent_dir

    def checked_fsync_parent(target):
        assert path.exists()
        assert path.read_bytes().endswith(b"\n")
        calls.append(target)
        original(target)

    monkeypatch.setattr(durable_wal, "_fsync_parent_dir", checked_fsync_parent)
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    assert calls == [str(path)]


def test_wal_truncation_fsyncs_parent_directory(tmp_path, monkeypatch):
    import core.durable_wal as durable_wal

    path = tmp_path / "wal.jsonl"
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    with path.open("ab") as fh:
        fh.write(b'{"partial":')

    calls = []
    original = durable_wal._fsync_parent_dir

    def checked_fsync_parent(target):
        calls.append(target)
        original(target)

    monkeypatch.setattr(durable_wal, "_fsync_parent_dir", checked_fsync_parent)
    wal.append(transition="STARTED", payload={"id": "w1"})
    assert calls == [str(path), str(path)]
    assert [r["sequence"] for r in wal.replay().records] == [1, 2]


# --- D8b-B: chained, domain-separated v2 records ------------------------------

import hashlib as _hashlib
import json
import json as _json

from core.durable_wal import WAL_DOMAIN, WAL_GENESIS


def _canon(body):
    return (_json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _rows(path):
    return [_json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _reseal(body, *, domain=WAL_DOMAIN):
    body = {k: v for k, v in body.items() if k != "checksum"}
    return {**body, "checksum": _hashlib.sha256(domain + _canon(body)).hexdigest()}


def _write(path, rows):
    path.write_bytes(b"".join(_canon(r) for r in rows))


def _wal(tmp_path, n=3, name="journal.wal", **kw):
    path = tmp_path / name
    wal = DurableTransitionLog(str(path), **kw)
    for i in range(n):
        wal.append(transition="T", payload={"i": i})
    return wal, path


def test_v2_records_form_a_hash_chain_with_one_identity(tmp_path):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    assert [r["version"] for r in rows] == [2, 2, 2]
    assert rows[0]["prev"] == WAL_GENESIS
    assert [r["prev"] for r in rows[1:]] == [r["checksum"] for r in rows[:-1]]
    assert len({r["wal_id"] for r in rows}) == 1
    replay = wal.replay()
    assert replay.wal_id == rows[0]["wal_id"] and replay.head == rows[-1]["checksum"]


def test_reordered_records_break_the_chain(tmp_path):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    a, b = dict(rows[1]), dict(rows[2])
    a["sequence"], b["sequence"] = 3, 2
    _write(path, [rows[0], _reseal(b), _reseal(a)])
    with pytest.raises(DurableWalIntegrityError, match="chain broken"):
        wal.replay()


def test_record_spliced_from_another_wal_is_refused(tmp_path):
    wal, path = _wal(tmp_path)
    _, other = _wal(tmp_path, name="other.wal")
    rows, foreign = _rows(path), _rows(other)
    spliced = _reseal({**foreign[2], "sequence": 4, "prev": rows[-1]["checksum"]})
    _write(path, rows + [spliced])
    with pytest.raises(DurableWalIntegrityError, match="identity changed"):
        wal.replay()


def test_checksum_without_domain_separation_is_refused(tmp_path):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    rows[-1] = _reseal(rows[-1], domain=b"")
    _write(path, rows)
    with pytest.raises(DurableWalIntegrityError, match="checksum"):
        wal.replay()


def test_legacy_v1_record_after_the_v2_chain_is_refused(tmp_path):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    body = {"version": 1, "sequence": 4, "transition": "T", "payload": {}}
    legacy = {**body, "checksum": _hashlib.sha256(_canon(body)).hexdigest()}
    _write(path, rows + [legacy])
    with pytest.raises(DurableWalIntegrityError, match="legacy WAL record after v2"):
        wal.replay()


def test_legacy_v1_prefix_is_accepted_and_the_chain_continues_from_it(tmp_path):
    path = tmp_path / "legacy.wal"
    body = {"version": 1, "sequence": 1, "transition": "T", "payload": {"old": True}}
    legacy = {**body, "checksum": _hashlib.sha256(_canon(body)).hexdigest()}
    _write(path, [legacy])
    wal = DurableTransitionLog(str(path))
    wal.append(transition="T", payload={"new": True})
    rows = _rows(path)
    assert rows[1]["version"] == 2 and rows[1]["prev"] == legacy["checksum"]
    assert len(wal.replay().records) == 2


@pytest.mark.parametrize("field,value,match", [
    ("generation", 2, "generation"), ("generation", True, "generation"),
    ("wal_id", "X" * 32, "identity invalid"), ("prev", "f" * 64, "chain broken"),
    ("sequence", 7, "sequence"), ("version", True, "unsupported"),
])
def test_resealed_field_tampering_is_refused(tmp_path, field, value, match):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    rows[-1] = _reseal({**rows[-1], field: value})
    _write(path, rows)
    with pytest.raises(DurableWalIntegrityError, match=match):
        wal.replay()


def test_extra_field_in_v2_record_is_refused(tmp_path):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    rows[-1] = _reseal({**rows[-1], "signer": "trusted"})
    _write(path, rows)
    with pytest.raises(DurableWalIntegrityError, match="fields invalid"):
        wal.replay()


def test_expected_identity_refuses_a_wholesale_replaced_log(tmp_path):
    wal, path = _wal(tmp_path)
    pinned = wal.replay().wal_id
    _, other = _wal(tmp_path, name="other.wal")
    path.write_bytes(other.read_bytes())
    with pytest.raises(DurableWalIntegrityError, match="identity mismatch"):
        DurableTransitionLog(str(path), expected_wal_id=pinned).replay()
    with pytest.raises(ValueError):
        DurableTransitionLog(str(path), expected_wal_id="nope")


def test_residual_same_uid_writer_can_forge_a_fully_valid_v2_chain(tmp_path):
    """Writer authentication is BLOCKED: an unkeyed chain is recomputable."""
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    forged = _reseal({**rows[-1], "sequence": 4, "prev": rows[-1]["checksum"],
                      "payload": {"forged": True}})
    _write(path, rows + [forged])
    assert wal.replay().records[-1]["payload"] == {"forged": True}


def test_residual_tail_truncation_is_an_undetected_rollback(tmp_path):
    """Rollback detection needs the external anchor (D8b-C, out of scope)."""
    wal, path = _wal(tmp_path)
    _write(path, _rows(path)[:1])
    assert len(wal.replay().records) == 1


# --- D8b-B round 2: strict parser -------------------------------------------

def _raw_lines(path):
    return path.read_bytes().splitlines(keepends=True)


@pytest.mark.parametrize("field,value", [
    ("sequence", True), ("sequence", 3.0), ("generation", 1.0), ("generation", True),
    ("version", 2.0), ("version", True),
])
def test_resealed_non_integer_types_are_refused(tmp_path, field, value):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    rows[-1] = _reseal({**rows[-1], field: value})
    _write(path, rows)
    with pytest.raises(DurableWalIntegrityError):
        wal.replay()


def test_duplicate_json_keys_are_refused(tmp_path):
    wal, path = _wal(tmp_path)
    lines = _raw_lines(path)
    lines[1] = lines[1].replace(b'{"checksum"', b'{"sequence":2,"checksum"', 1)
    path.write_bytes(b"".join(lines))
    with pytest.raises(DurableWalIntegrityError, match="duplicate key"):
        wal.replay()


@pytest.mark.parametrize("constant", [b"NaN", b"Infinity", b"-Infinity"])
def test_non_finite_numbers_are_refused_when_parsing(tmp_path, constant):
    wal, path = _wal(tmp_path)
    lines = _raw_lines(path)
    lines[-1] = lines[-1].replace(b'"payload":{"i":2}', b'"payload":{"i":' + constant + b"}")
    path.write_bytes(b"".join(lines))
    with pytest.raises(DurableWalIntegrityError, match="non-finite"):
        wal.replay()


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_numbers_are_refused_when_appending(tmp_path, value):
    wal = DurableTransitionLog(str(tmp_path / "journal.wal"))
    with pytest.raises(ValueError):
        wal.append(transition="T", payload={"x": value})
    assert wal.replay().records == ()


@pytest.mark.parametrize("rewrite", [
    lambda raw: raw.replace(b'":', b'": ', 1),                    # whitespace
    lambda raw: raw.replace(b'"T"', b'"\\u0054"', 1),             # escaped but equal string
    lambda raw: b"{" + raw[raw.index(b'"payload"'):-2] + b"," + raw[1:raw.index(b'"payload"') - 1] + b"}\n",
])
def test_non_canonical_encodings_of_a_valid_record_are_refused(tmp_path, rewrite):
    wal, path = _wal(tmp_path)
    lines = _raw_lines(path)
    lines[-1] = rewrite(lines[-1])
    assert json.loads(lines[-1]) == _rows(path)[-1]  # same object, different bytes
    path.write_bytes(b"".join(lines))
    with pytest.raises(DurableWalIntegrityError, match="canonical"):
        wal.replay()


def test_complete_final_record_missing_only_its_newline_is_kept(tmp_path):
    wal, path = _wal(tmp_path)
    path.write_bytes(path.read_bytes()[:-1])
    assert len(wal.replay().records) == 3


def test_complete_but_invalid_final_record_is_an_integrity_error_not_a_torn_tail(tmp_path):
    wal, path = _wal(tmp_path)
    rows = _rows(path)
    rows[-1] = {**rows[-1], "payload": {"i": 99}}  # complete JSON, checksum now wrong
    path.write_bytes(b"".join(_canon(r) for r in rows)[:-1])  # and unterminated
    with pytest.raises(DurableWalIntegrityError, match="checksum"):
        wal.replay()
