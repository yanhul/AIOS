"""D8b r3 v4.2: M2 attestation (incl. B time rules) and Procedure V (AUTHOR-EXECUTED).

These exercise the libraries with a TEST verifier key. No deployed M2 verifier
principal exists (Host/Reviewer OPEN), and no lifecycle mode is Owner-approved
(DR-15 OPEN), so production Procedure V returns BLOCKED for every PASS."""
from __future__ import annotations

import copy

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import core.effect_authority as ea
import core.m2_attestation as m2
from core.anchor import AnchorClient
from core.issuer_lifecycle import key_id_of
from core.orchestrator import derive_execution_id
from core.procedure_v import evidence_bundle_digest, procedure_v, sign_witness
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world

T = 1_800_000_000


def _hex(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _entry(k, status="ACTIVE", activated=0, retired=None, revoked=None, since=None):
    return {"key_id": key_id_of(_hex(k)), "pubkey": _hex(k), "status": status, "activated_at": activated,
            "retired_at": retired, "revoked_at": revoked, "compromised_since": since}


def _body(**over):
    b = {"type": m2.ATT_TYPE, "v": 1, "CD": "a" * 64, "verdict": "ACCEPT", "target_status": "PASS", "ns": "ns",
         "store": "AS-" + "1" * 32, "EX": "EX-" + "2" * 64, "contract_id": "CT-x", "permit_id": "PT-y",
         "actor": "agent", "step": 1, "effect_ids": ["EF-" + "3" * 64], "receipt_digests": ["4" * 64],
         "predicates": {"receipt_valid": True}, "lifecycle_mode": "TEST", "lifecycle_evidence_digest": "5" * 64,
         "issuer_attestation_digest": "6" * 64, "evidence_digest": "7" * 64, "evidence_bundle_digest": "8" * 64,
         "from": {"counter": 3, "version": 2, "wal_head": "9" * 64, "wal_sequence": 2},
         "target": {"version": 3, "digest": "b" * 64, "wal_head": "c" * 64, "wal_sequence": 3},
         "key_id": None, "issued_at": T}
    b.update(over)
    return b


@pytest.fixture
def v():
    k = Ed25519PrivateKey.generate()
    return {"key": k, "ring": m2.parse_keyring([_entry(k)]), "kid": key_id_of(_hex(k))}


def _att(vv, **over):
    return m2.sign_attestation(vv["key"], _body(**{"key_id": vv["kid"], **over}))


def _expected(**over):
    b = _body()
    e = {k: b[k] for k in m2.BINDING_FIELDS + m2.TRANSITION_FIELDS + ("evidence_bundle_digest",)}
    e.update(over)
    return e


def test_m2_positive_at_prepare(v):
    body = m2.verify_attestation(_att(v), v["ring"], expected=_expected(), now=T + 10, max_age=60, max_skew=5)
    assert body["_key_validity"] == "VALID"


@pytest.mark.parametrize("now,match", [(T + 61, "older"), (T - 6, "future")])
def test_b_stale_or_future_attestation_is_refused_at_prepare(v, now, match):
    with pytest.raises(m2.AttestationError, match=match):
        m2.verify_attestation(_att(v), v["ring"], expected=_expected(), now=now, max_age=60, max_skew=5)


@pytest.mark.parametrize("prepared_at,ok", [(T + 60, True), (T + 61, False), (T - 5, True), (T - 6, False)])
def test_b_later_checks_judge_freshness_at_prepared_at(v, prepared_at, ok):
    call = lambda: m2.verify_attestation(_att(v), v["ring"], expected=_expected(), now=T + 10 ** 6, max_age=60,
                                         max_skew=5, prepared_at=prepared_at)
    if ok:
        call()  # a much later re-check still passes: the anchor's prepared_at decides
    else:
        with pytest.raises(m2.AttestationError, match="not fresh"):
            call()


@pytest.mark.parametrize("bad", [None, -1, True, 1.5])
def test_b_time_parameters_are_required_strict_ints(v, bad):
    with pytest.raises(m2.AttestationError, match="time parameters"):
        m2.verify_attestation(_att(v), v["ring"], expected=_expected(), now=T, max_age=bad, max_skew=5)


@pytest.mark.parametrize("field,value", [
    ("CD", "f" * 64), ("ns", "other"), ("store", "AS-" + "9" * 32), ("EX", "EX-" + "9" * 64), ("step", 2),
    ("effect_ids", []), ("actor", "x"), ("permit_id", "PT-z"), ("contract_id", "CT-z"),
    ("from", {"counter": 4, "version": 2, "wal_head": "9" * 64, "wal_sequence": 2}),
    ("target", {"version": 3, "digest": "e" * 64, "wal_head": "c" * 64, "wal_sequence": 3}),
    ("evidence_bundle_digest", "0" * 64),
])
def test_m2_replayed_or_foreign_attestation_is_refused(v, field, value):
    with pytest.raises(m2.AttestationError, match="does not match"):
        m2.verify_attestation(_att(v), v["ring"], expected=_expected(**{field: value}), now=T, max_age=60, max_skew=5)


def test_m2_missing_expected_binding_is_refused(v):
    e = _expected()
    e.pop("CD")
    with pytest.raises(m2.AttestationError, match="not supplied"):
        m2.verify_attestation(_att(v), v["ring"], expected=e, now=T, max_age=60, max_skew=5)


@pytest.mark.parametrize("over,match", [
    ({"verdict": "REJECT"}, "PASS target requires an ACCEPT"),
    ({"predicates": {"receipt_valid": False}}, "contradictory"),
    ({"step": True}, "strict integer"), ({"issued_at": 1.0}, "strict integer"),
    ({"target": {"version": 4, "digest": "b" * 64, "wal_head": "c" * 64, "wal_sequence": 3}}, "successor"),
    ({"v": 2}, "version"),
])
def test_m2_malformed_bodies_cannot_be_signed(v, over, match):
    with pytest.raises(m2.AttestationError, match=match):
        m2.sign_attestation(v["key"], _body(**{"key_id": v["kid"], **over}))


def test_m2_signature_unknown_key_and_tamper(v):
    att = _att(v)
    bad = copy.deepcopy(att)
    bad["body"]["issued_at"] += 1
    with pytest.raises(m2.AttestationError, match="signature"):
        m2.verify_attestation(bad, v["ring"], expected=_expected(), now=T, max_age=60, max_skew=5)
    other = m2.parse_keyring([_entry(Ed25519PrivateKey.generate())])
    with pytest.raises(m2.AttestationError, match="not in the pinned keyring"):
        m2.verify_attestation(att, other, expected=_expected(), now=T, max_age=60, max_skew=5)
    with pytest.raises(m2.AttestationError, match="signature"):
        m2.verify_attestation({**att, "signature": att["signature"].upper()}, v["ring"], expected=_expected(),
                              now=T, max_age=60, max_skew=5)


def test_m2_keyring_history_rules():
    k = Ed25519PrivateKey.generate()
    kid = key_id_of(_hex(k))
    assert m2.key_validity(m2.parse_keyring([_entry(k, "RETIRED", 10, retired=100)]), kid, 50) == "VALID"
    assert m2.key_validity(m2.parse_keyring([_entry(k, "RETIRED", 10, retired=100)]), kid, 100) == "INVALID"
    ring = m2.parse_keyring([_entry(k, "REVOKED", 10, revoked=300, since=200)])
    assert m2.key_validity(ring, kid, 150) == "VALID"
    assert m2.key_validity(ring, kid, 200) == "SUSPENDED"
    unknown_since = m2.parse_keyring([_entry(k, "REVOKED", 10, revoked=300)])
    assert m2.key_validity(unknown_since, kid, 11) == "SUSPENDED"  # unknown compromise: since activation
    assert m2.key_validity(ring, kid, 5) == "INVALID"


@pytest.mark.parametrize("entry", [
    lambda k: {**_entry(k), "status": "UNKNOWN"},
    lambda k: {**_entry(k), "key_id": "ed25519:" + "0" * 32},
    lambda k: {**_entry(k), "pubkey": _hex(k).upper()},
    lambda k: {**_entry(k), "retired_at": 5},
    lambda k: {**_entry(k, "REVOKED", revoked=None)},
    lambda k: {**_entry(k), "activated_at": True},
])
def test_m2_keyring_is_parsed_strictly(entry):
    with pytest.raises(m2.AttestationError):
        m2.parse_keyring([entry(Ed25519PrivateKey.generate())])


# --------------------------------------------------------------- Procedure V

def _run(tmp_path, verifier=None):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    result = governed(world, Adapter(), store, **({"verifier": verifier} if verifier else {}))
    client = AnchorClient.from_environment()
    store_id = ea.load_store_identity(world["aios"])
    ex = derive_execution_id(world["contract_id"], world["actor"])
    record = client.call("read", store_id=store_id, execution_id=ex)["record"]
    decision = ea.read_terminal_decision(world["aios"], ex)
    return {"world": world, "result": result, "record": record, "decision": decision, "ns": client.namespace,
            "store_id": store_id, "wal": list(store.wal.replay().records)}


def _pv_att(run, key, kid, **over):
    d, c = run["decision"], run["record"]["committed"]
    prev = run["wal"][-1]["prev"]
    bundle = {"receipts": ["r"], "issuer": "i"}
    body = _body(CD=d["decision_core_digest"], ns=run["ns"], store=run["store_id"], EX=d["execution_id"],
                 contract_id=d["contract_id"], permit_id=d["permit_id"], actor=d["actor"], step=d["step"],
                 effect_ids=d["effect_ids"], evidence_digest=d["caller_verification"]["evidence_digest"],
                 evidence_bundle_digest=evidence_bundle_digest(bundle),
                 **{"from": {"counter": run["record"]["counter"] - 2, "version": c["version"] - 1,
                             "wal_head": prev, "wal_sequence": c["wal_sequence"] - 1}},
                 target={"version": c["version"], "digest": c["digest"], "wal_head": c["wal_head"],
                         "wal_sequence": c["wal_sequence"]},
                 key_id=kid, issued_at=c["prepared_at"])
    body.update(over)
    return m2.sign_attestation(key, body), bundle


def _pv(run, att=None, bundle=None, ring=None, witnesses=None, modes=frozenset({"TEST"}), **over):
    args = dict(record=run["record"], namespace=run["ns"], store_id=run["store_id"], decision=run["decision"],
                wal_records=run["wal"], attestation=att, evidence_bundle=bundle, keyring=ring, witnesses=witnesses,
                max_steps=1, max_age=60, max_skew=5, accepted_lifecycle_modes=modes)
    args.update(over)
    return procedure_v(**args)


@pytest.fixture
def passed(tmp_path, v):
    run = _run(tmp_path)
    assert run["result"]["status"] == "PASS"
    att, bundle = _pv_att(run, v["key"], v["kid"])
    return run, att, bundle


def test_pv_governed_pass_when_everything_holds(passed, v):
    run, att, bundle = passed
    assert _pv(run, att, bundle, v["ring"])["result"] == "GOVERNED_PASS"


def test_pv_pass_without_attestation_is_not_governed(passed):
    run, _att, _bundle = passed
    assert _pv(run)["result"] == "NOT_GOVERNED"


def test_pv_production_has_no_approved_lifecycle_mode(passed, v):
    run, att, bundle = passed
    out = _pv(run, att, bundle, v["ring"], modes=None)
    assert out["result"] == "BLOCKED" and "DR-15" in out["reasons"][0]


@pytest.mark.parametrize("mutate,why", [
    (lambda r, a, b: r["decision"].update(decided_at=r["decision"]["decided_at"] + 1), "anchored decision"),
    (lambda r, a, b: r.update(decision=None), "missing"),
    (lambda r, a, b: r["wal"].pop(), "committed head"),
    (lambda r, a, b: r["wal"][-1].update(checksum="0" * 64), "chain"),
    (lambda r, a, b: r["record"].update(pending={"x": 1}), "pending"),
    (lambda r, a, b: b.update(receipts=["other"]), "evidence_bundle_digest"),
    (lambda r, a, b: r.update(store_id="AS-" + "9" * 32), "store"),
    (lambda r, a, b: r.update(ns="other-ns"), "ns"),
])
def test_pv_any_inconsistency_blocks(passed, v, mutate, why):
    run, att, bundle = passed
    run = copy.deepcopy(run)
    bundle = copy.deepcopy(bundle)
    mutate(run, att, bundle)
    out = _pv(run, att, bundle, v["ring"])
    assert out["result"] == "BLOCKED" and why in out["reasons"][0], out


def test_pv_missing_bundle_or_keyring_blocks(passed, v):
    run, att, bundle = passed
    assert _pv(run, att, None, v["ring"])["result"] == "BLOCKED"
    assert _pv(run, att, bundle, None)["result"] == "BLOCKED"


def test_pv_attestation_signed_stale_blocks(passed, v):
    run, _att, _b = passed
    att, bundle = _pv_att(run, v["key"], v["kid"], issued_at=run["record"]["committed"]["prepared_at"] - 3600)
    out = _pv(run, att, bundle, v["ring"])
    assert out["result"] == "BLOCKED" and "fresh" in out["reasons"][0]


def test_pv_compromised_key_needs_an_accept_witness_and_reject_is_permanent(passed, v):
    run, att, bundle = passed
    prepared = run["record"]["committed"]["prepared_at"]
    new = Ed25519PrivateKey.generate()
    ring = m2.parse_keyring([_entry(v["key"], "REVOKED", 0, revoked=prepared + 10, since=prepared - 1),
                             _entry(new, "ACTIVE", 0)])
    out = _pv(run, att, bundle, ring)
    assert out["result"] == "BLOCKED" and "no ACCEPT witness" in out["reasons"][0]
    d, c = run["decision"], run["record"]["committed"]
    from core.anchor import digest
    wbody = {"type": "AIOS_CALLER_REVERIFICATION", "v": 1, "EX": d["execution_id"], "ns": run["ns"],
             "store": run["store_id"], "DD": digest(dict(d)), "CD": d["decision_core_digest"],
             "committed_counter": run["record"]["counter"], "committed_version": c["version"], "prepared_at": prepared,
             "original_key_id": v["kid"], "new_key_id": key_id_of(_hex(new)),
             "evidence_bundle_digest": evidence_bundle_digest(bundle), "verdict": "ACCEPT", "issued_at": prepared + 20}
    accept = sign_witness(new, wbody)
    # the witness op increments the anchor counter; model that in the record PV reads
    rec = dict(run["record"], counter=run["record"]["counter"] + 1)
    assert _pv(run, att, bundle, ring, witnesses=[accept], record=rec)["result"] == "GOVERNED_PASS"
    reject = sign_witness(new, dict(wbody, verdict="REJECT"))
    rec2 = dict(run["record"], counter=run["record"]["counter"] + 2)
    out = _pv(run, att, bundle, ring, witnesses=[accept, reject], record=rec2)
    assert out["result"] == "BLOCKED" and "REJECTED" in out["reasons"][0]
    self_witness = sign_witness(v["key"], dict(wbody, new_key_id=v["kid"]))
    out = _pv(run, att, bundle, ring, witnesses=[self_witness], record=rec)
    assert out["result"] == "BLOCKED"


def test_pv_non_pass_terminal_is_reported_as_such(tmp_path, v):
    run = _run(tmp_path, verifier=lambda r, s: {"verified": False, "evidence": "veto"})
    assert _pv(run)["result"] == "TERMINAL_NON_PASS" and _pv(run)["status"] == "INCONCLUSIVE"


def test_pv_projection_mismatch_blocks(passed, v):
    run, att, bundle = passed
    run = copy.deepcopy(run)
    run["decision"]["history_digest"] = "0" * 64
    run["decision"]["decision_core_digest"] = ea.decision_core_digest(run["decision"])
    from core.anchor import digest
    run["record"]["committed"]["terminal_decision_digest"] = digest(dict(run["decision"]))
    out = _pv(run, att, bundle, v["ring"])
    assert out["result"] == "BLOCKED" and "Pi" in out["reasons"][0], out
