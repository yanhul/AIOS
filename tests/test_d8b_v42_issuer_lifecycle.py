"""D8b r3 v4.2 (C, E5): issuer lifecycle rollback protection (AUTHOR-EXECUTED).
The file commitment is TEST-ONLY; production needs a TPM-class source (BLOCKED)."""
from __future__ import annotations

import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import core.issuer_lifecycle as il

T0 = 1_000_000


def _hex(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv(il.TEST_ONLY_ENV, "1")
    authority = Ed25519PrivateKey.generate()
    commitment = il.FileHeadCommitment(str(tmp_path / "head.json"))
    log = []
    k1, k2 = _hex(Ed25519PrivateKey.generate()), _hex(Ed25519PrivateKey.generate())
    for event, key, vf, vu, at in [("ENROLL", k1, T0, None, T0), ("ENROLL", k2, T0 + 10, T0 + 1000, T0 + 10),
                                   ("RETIRE", k1, T0, None, T0 + 100)]:
        log = il.append(log, il.make_entry(authority, log, event=event, public_key=key, valid_from=vf,
                                           valid_until=vu, at=at), _hex(authority), commitment)
    return {"authority": authority, "pub": _hex(authority), "commitment": commitment, "log": log, "k1": k1, "k2": k2,
            "tmp": tmp_path}


def test_full_chain_verifies_at_the_committed_head(world):
    keys = il.verify_log(world["log"], world["pub"], world["commitment"])
    assert keys[il.key_id_of(world["k1"])]["status"] == "RETIRED"
    assert keys[il.key_id_of(world["k2"])]["status"] == "ACTIVE"


def test_restored_backup_is_detected_as_rollback(world):
    with pytest.raises(il.IssuerLifecycleError, match="rollback or restored backup"):
        il.verify_log(world["log"][:2], world["pub"], world["commitment"])


def test_same_length_fork_is_detected(world):
    other = il.append([], il.make_entry(world["authority"], [], event="ENROLL", public_key=world["k2"],
                                        valid_from=T0, valid_until=None, at=T0),
                      world["pub"], il.FileHeadCommitment(str(world["tmp"] / "other.json")))
    forked = copy.deepcopy(world["log"][:2])
    forked[-1] = il.make_entry(world["authority"], forked[:1], event="ENROLL", public_key=world["k2"],
                               valid_from=T0 + 11, valid_until=T0 + 1000, at=T0 + 10)
    forked.append(il.make_entry(world["authority"], forked, event="RETIRE", public_key=world["k1"],
                                valid_from=T0, valid_until=None, at=T0 + 100))
    assert other and len(forked) == len(world["log"])
    with pytest.raises(il.IssuerLifecycleError, match="forked or rewritten"):
        il.verify_log(forked, world["pub"], world["commitment"])


def test_uncommitted_append_is_refused(world):
    extra = world["log"] + [il.make_entry(world["authority"], world["log"], event="REVOKE", public_key=world["k2"],
                                          valid_from=T0 + 50, valid_until=None, at=T0 + 200)]
    with pytest.raises(il.IssuerLifecycleError, match="never recorded"):
        il.verify_log(extra, world["pub"], world["commitment"])


@pytest.mark.parametrize("mutate,match", [
    (lambda log: log.__setitem__(1, {**log[1], "valid_until": T0 + 5000}), "signature"),
    (lambda log: log.reverse(), "chain"),
    (lambda log: log.__setitem__(0, {**log[0], "signature": "00" * 64}), "signature"),
    (lambda log: log[0].pop("at"), "fields"),
])
def test_tampered_entries_are_refused(world, mutate, match):
    log = copy.deepcopy(world["log"])
    mutate(log)
    with pytest.raises(il.IssuerLifecycleError, match=match):
        il.verify_log(log, world["pub"], world["commitment"])


def test_a_foreign_authority_cannot_sign_entries(world):
    rogue = Ed25519PrivateKey.generate()
    log = copy.deepcopy(world["log"][:1])
    log.append(il.make_entry(rogue, log, event="ENROLL", public_key=world["k2"], valid_from=T0, valid_until=None,
                             at=T0 + 1))
    with pytest.raises(il.IssuerLifecycleError, match="signature"):
        il.verify_log(log, world["pub"], il.FileHeadCommitment(str(world["tmp"] / "x.json")))


def test_commitment_never_moves_backwards(world):
    head = world["commitment"].read()
    with pytest.raises(il.IssuerLifecycleError, match="forward"):
        world["commitment"].advance(head, (head[0], head[1]))


def test_tpm_unavailable_is_blocked_never_unknown_pass(world):
    none = il.UnavailableHeadCommitment()
    assert il.capability(none) == "BLOCKED"
    with pytest.raises(il.IssuerLifecycleUnavailable):
        il.verify_log(world["log"], world["pub"], none)
    assert il.capability(world["commitment"]) == "AVAILABLE"


def test_file_commitment_refuses_outside_tests(tmp_path, monkeypatch):
    monkeypatch.delenv(il.TEST_ONLY_ENV, raising=False)
    with pytest.raises(il.IssuerLifecycleUnavailable, match="test-only"):
        il.FileHeadCommitment(str(tmp_path / "h.json"))


def test_retired_keys_reverify_old_signatures_and_revoked_keys_do_not(world):
    log = il.append(world["log"], il.make_entry(world["authority"], world["log"], event="REVOKE",
                                                public_key=world["k2"], valid_from=T0 + 50, valid_until=None,
                                                at=T0 + 200), world["pub"], world["commitment"])
    keys = il.verify_log(log, world["pub"], world["commitment"])
    k1, k2 = il.key_id_of(world["k1"]), il.key_id_of(world["k2"])
    assert il.key_status(keys, k1, T0 + 50) == "RETIRED"      # made before retirement: re-verifiable
    assert il.key_status(keys, k1, T0 + 100) == "INVALID"     # made after retirement
    assert il.key_status(keys, k2, T0 + 60) == "REVOKED"      # at/after compromise
    assert il.key_status(keys, k2, T0 + 20) == "UNKNOWN"      # before compromise: needs a time witness
    assert il.key_status(keys, k2, T0 + 5) == "UNKNOWN"       # before its validity window
    assert il.key_status(keys, "ed25519:" + "0" * 32, T0) == "UNKNOWN"


def test_lifecycle_transitions_are_checked(world):
    bad = il.make_entry(world["authority"], world["log"], event="RETIRE", public_key=world["k1"], valid_from=T0,
                        valid_until=None, at=T0 + 300)
    with pytest.raises(il.IssuerLifecycleError, match="not active"):
        il.append(world["log"], bad, world["pub"], world["commitment"])
    back = il.make_entry(world["authority"], world["log"], event="REVOKE", public_key=world["k2"], valid_from=T0,
                         valid_until=None, at=T0 + 1)
    with pytest.raises(il.IssuerLifecycleError, match="back in time"):
        il.append(world["log"], back, world["pub"], world["commitment"])
    assert world["commitment"].read()[0] == len(world["log"])  # refused appends never advanced the head
