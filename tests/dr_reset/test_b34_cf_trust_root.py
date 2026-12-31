"""B34: CF authority trust-root hardening (offline; fixture only; no upstream, no model, no credential).

F1: a CF evidence source (the signer that vouches "free + provider hard cap" before a provider send) must be
    a trust domain of its own: its name and key disjoint from every principal and every journal observer,
    one source id <-> one key, checked at EVERY boot (a fresh ledger's first boot included).
F2: a non-empty CF qualification registry is part of the anchored trust root: a reorder of equivalent entries
    reopens; any add/remove/change (key, model, timeout, any qualification field) or empty<->non-empty after
    first boot is refused (HOLD) before any admission, with no reset, migration or history change.
"""
import ast
import hashlib
from pathlib import Path
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core import vnext_cf_admission as cfa
from core.vnext_authority import Denied, Kernel, digest
from core.vnext_ledger import Ledger
from tests.dr_reset.test_b30_cf_admission import World

ROOT = Path(__file__).resolve().parents[2]
# Timon B31 pin of a v2 qualification (same constants as the B32 suite; independently qualified pin).
V2 = {"version": "aios.cf-qualification.v2", "timon_commit": "6df0fe0dcb6abc1497c617242b3acecca6513772",
      "timon_tree": "879ceca5c20396599e0be81a2b1765f2aab5b477"}
VERSIONS = {"v1": None, "v2": V2}
PRINCIPALS = ("owner", "issuer", "worker", "other_worker", "broker", "oracle", "witness", "receiver")


def pub(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def boot(w, path, entries, **kw):
    """One Kernel boot on ledger `path` with this world's principals (the trusted wiring under test)."""
    return Kernel(Ledger(path), w.h.principals, w.h.witness, clock=lambda: w.h.time,
                  cf_qualifications=tuple(entries), cf_clock_ms=lambda: w.ms, **kw)


def reopen(w, entries, **kw):
    return Kernel(Ledger(w.h.path), w.h.principals, w.h.witness, clock=lambda: w.h.time, anchor=w.h.anchor,
                  cf_qualifications=tuple(entries), cf_clock_ms=lambda: w.ms, **kw)


def dump(path):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return "\n".join(con.iterdump())
    finally:
        con.close()


def trust_row(path):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT value FROM metadata WHERE name='trust_registry'").fetchone()
        return None if row is None else row[0]
    finally:
        con.close()


def second(entry, **patch):
    """A second, valid, DISTINCT qualification (own model, own evidence source id and key)."""
    return {**entry, "model": "@cf/fixture/b34-second-model", "evidence_source": "fixture-second-evidence-source",
            "evidence_key": pub(Ed25519PrivateKey.generate()), **patch}


# ============================================================ Dot's NO-WIRE repro (F1 + F2)
def test_B34_dot_repro_receiver_self_evidence_never_reaches_provider_send(tmp_path):
    """Exact repro from the B34 task on the exact tree: restart with the receiver's own key as the evidence
    key. Pre-B34 this kept trust_digest and admitted ONE_PROVIDER_SEND with wire 0 (self-evidence)."""
    w = World(tmp_path)
    before = w.h.kernel.trust_digest
    w.source_key = w.h.keys["receiver"]
    w.entry = {**w.entry, "evidence_key": w.h.principals["receiver"].key.hex()}
    try:
        w.h.kernel = Kernel(Ledger(w.h.path), w.h.principals, w.h.witness, clock=lambda: w.h.time, anchor=w.h.anchor,
                            cf_qualifications=(w.entry,), cf_clock_ms=lambda: w.ms)
    except Denied:
        exploit = None
    else:  # the pre-B34 path, kept so the red run shows exactly what was reproduced
        unchanged = w.h.kernel.trust_digest == before
        w.admit()
        granted = w.native_exec()["ok"]
        opened = w.open(1)
        a = w.admit_send(1, opened["opened"])
        exploit = ("REPRODUCED_SELF_EVIDENCE", a["authority"], "wire", w.wire_count(), "roster_unchanged", unchanged,
                   "native_exec_ok", granted)
    assert exploit is None, exploit
    assert w.wire_count() == 0 and w.mode() == [] and w.reserved() is False


# ============================================== F1: first-boot disjointness (fresh ledger)
@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("what", ["key", "name"])
@pytest.mark.parametrize("principal", PRINCIPALS)
def test_B34_F1_evidence_source_colliding_with_any_principal_refused_at_first_boot(tmp_path, version, what, principal):
    w = World(tmp_path / "w", entry_patch=VERSIONS[version])
    bad = ({**w.entry, "evidence_key": w.h.principals[principal].key.hex()} if what == "key"
           else {**w.entry, "evidence_source": principal})
    path = tmp_path / "fresh.sqlite"
    with pytest.raises(Denied, match="CF evidence source name or key collides with a principal"):
        boot(w, path, (bad,))
    assert trust_row(path) is None  # nothing adopted: a refused first boot does not poison the ledger
    # ... also as a SECOND entry beside a valid one, and in either order
    for entries in ((w.entry, second(w.entry, **{("evidence_key" if what == "key" else "evidence_source"):
                                                 (w.h.principals[principal].key.hex() if what == "key" else principal)})),):
        for order in (entries, entries[::-1]):
            with pytest.raises(Denied, match="collides with a principal"):
                boot(w, path, order)
    assert trust_row(path) is None
    k = boot(w, path, (w.entry,))  # control: the valid distinct source boots the same fresh ledger
    assert trust_row(path) == k.trust_digest


@pytest.mark.parametrize("what", ["key", "name"])
def test_B34_F1_evidence_source_colliding_with_journal_observer_refused_at_first_boot(tmp_path, what):
    w = World(tmp_path / "w", entry_patch=V2)
    obs = (("fixture-journal-observer", w.entry["evidence_key"]) if what == "key"
           else (w.entry["evidence_source"], pub(Ed25519PrivateKey.generate())))
    with pytest.raises(Denied, match="journal observer name or key collides with an evidence source"):
        boot(w, tmp_path / "fresh.sqlite", (w.entry,), cf_journal_observers=(obs,))
    assert trust_row(tmp_path / "fresh.sqlite") is None


MALFORMED = {
    "source-id-two-keys": lambda e: (e, second(e, evidence_source=e["evidence_source"])),
    "source-id-same-key-twice": lambda e: (e, second(e, evidence_source=e["evidence_source"], evidence_key=e["evidence_key"])),
    "key-shared-by-two-sources": lambda e: (e, second(e, evidence_key=e["evidence_key"])),
    "identical-entry-twice": lambda e: (e, dict(e)),
    "registry-is-a-dict": lambda e: {"x": e},
    "registry-is-an-entry": lambda e: e,
    "registry-is-a-string": lambda e: "registry",
    "entry-not-a-dict": lambda e: (tuple(e.items()),),
    "empty-entry": lambda e: ({},),
    "missing-field": lambda e: ({k: v for k, v in e.items() if k != "evidence_source"},),
    "extra-field": lambda e: ({**e, "trusted": True},),
    "uppercase-key": lambda e: ({**e, "evidence_key": e["evidence_key"].upper()},),
    "short-key": lambda e: ({**e, "evidence_key": e["evidence_key"][:62]},),
    "bytes-key": lambda e: ({**e, "evidence_key": bytes.fromhex(e["evidence_key"])},),
    "bad-source-id": lambda e: ({**e, "evidence_source": "has space"},),
    "empty-source-id": lambda e: ({**e, "evidence_source": ""},),
    "bool-timeout": lambda e: ({**e, "request_timeout_ms": True},),
    "zero-timeout": lambda e: ({**e, "request_timeout_ms": 0},),
    "wrong-version": lambda e: ({**e, "version": "aios.cf-qualification.v9"},),
}


@pytest.mark.parametrize("case", MALFORMED)
def test_B34_F1_malformed_or_ambiguous_registry_refused_without_authority(tmp_path, case):
    w = World(tmp_path / "w")
    path = tmp_path / "fresh.sqlite"
    raw = MALFORMED[case](w.entry)
    with pytest.raises(Denied):
        boot(w, path, raw if isinstance(raw, (tuple, list)) else raw)
    assert trust_row(path) is None
    with pytest.raises(Denied):  # same refusal straight at the registry, independent of the Kernel wiring
        try:
            cfa.freeze_registry(raw)
        except cfa.CfDenied as exc:
            raise Denied(str(exc)) from exc


def test_B34_F1_source_id_bound_to_two_keys_has_its_own_reason(tmp_path):
    w = World(tmp_path / "w")
    with pytest.raises(cfa.CfDenied, match="evidence source id bound to two different keys"):
        cfa.freeze_registry((w.entry, second(w.entry, evidence_source=w.entry["evidence_source"])))


# ========================================== F2: the registry is an anchored trust root
def _changes(e1, e2):
    k = pub(Ed25519PrivateKey.generate())
    return {
        "add": (e1, e2, second(e1, model="@cf/fixture/b34-third-model", evidence_source="third-source",
                                 evidence_key=pub(Ed25519PrivateKey.generate()))),
        "remove": (e1,),
        "empty": (),
        "change-key": ({**e1, "evidence_key": k}, e2),
        "change-source-id": ({**e1, "evidence_source": "renamed-evidence-source"}, e2),
        "change-model": ({**e1, "model": "@cf/fixture/b34-other-model"}, e2),
        "change-timeout": ({**e1, "request_timeout_ms": e1["request_timeout_ms"] + 1}, e2),
        "change-binding": ({**e1, "binding_sha256": "c" * 64}, e2),
        "change-token-id": ({**e1, "token_id": "f" * 16}, e2),
        "change-version": ({**e1, **V2}, e2),
        "swap-keys": ({**e1, "evidence_key": e2["evidence_key"]}, {**e2, "evidence_key": e1["evidence_key"]}),
    }


@pytest.mark.parametrize("version", VERSIONS)
def test_B34_F2_registry_change_after_first_boot_refused_before_any_admission(tmp_path, version):
    w = World(tmp_path / "w", entry_patch=VERSIONS[version])
    e1, e2 = w.entry, second(w.entry)
    path = tmp_path / "anchored.sqlite"
    first = boot(w, path, (e1, e2))
    stored, before = trust_row(path), dump(path)
    assert stored == first.trust_digest
    assert boot(w, path, (e2, e1)).trust_digest == stored  # equivalent reorder reopens
    for name, entries in _changes(e1, e2).items():
        if name == "change-version" and version == "v2":
            entries = ({**e1, "version": "aios.cf-qualification.v1", "timon_commit": "db09a2caea834e84558ff9cb1f9ac27f74bc2d4b",
                        "timon_tree": "c1b7c17924ff5a5ace9b14c3bbd5b2c31858a0b5"}, e2)
        with pytest.raises(Denied, match="trust registry mismatch"):
            boot(w, path, entries)
        assert trust_row(path) == stored and dump(path) == before, name  # no reset, migration or rewrite
    assert boot(w, path, (e1, e2)).trust_digest == stored  # control: the anchored registry still reopens


def test_B34_F2_empty_to_nonempty_after_first_boot_refused(tmp_path):
    w = World(tmp_path / "w")
    path = tmp_path / "empty-first.sqlite"
    boot(w, path, ())
    stored, before = trust_row(path), dump(path)
    with pytest.raises(Denied, match="does not anchor this CF qualification registry"):
        boot(w, path, (w.entry,))
    assert trust_row(path) == stored and dump(path) == before
    boot(w, path, ())  # the empty (non-CF) wiring reopens unchanged


def test_B34_F2_change_after_admission_and_grant_refused_history_untouched(tmp_path):
    w = World(tmp_path, budget=2)
    w.admit()
    assert w.native_exec()["ok"] is True
    status = w.h.kernel.cf_send_status(w.effect)
    anchor_db = tmp_path / "kernel/independent-witness.sqlite"
    stored, before, anchor_before = trust_row(w.h.path), dump(w.h.path), dump(anchor_db)
    for entries in (({**w.entry, "evidence_key": pub(Ed25519PrivateKey.generate())},), (w.entry, second(w.entry)),
                    (), ({**w.entry, "request_timeout_ms": 1},)):
        with pytest.raises(Denied, match="trust registry"):
            reopen(w, entries)
        assert trust_row(w.h.path) == stored and dump(w.h.path) == before and dump(anchor_db) == anchor_before
    w.h.kernel = reopen(w, (w.entry,))  # exact anchored registry: same state, no second grant
    assert w.h.kernel.cf_send_status(w.effect) == status
    assert w.native_exec()["ok"] is False and w.wire_count() == 0


# ================================================================ compatibility
def test_B34_empty_registry_non_cf_digest_unchanged_and_reopens(tmp_path):
    w = World(tmp_path, qualify=False)
    roster = {n: {"role": p.role, "key": p.key.hex()} for n, p in w.h.principals.items()}
    assert w.h.kernel.trust_digest == digest(roster) == trust_row(w.h.path)  # pre-B34 formula, byte-identical
    w.h.kernel = reopen(w, ())
    obs = (("fixture-journal-observer", pub(Ed25519PrivateKey.generate())),)
    k = boot(w, tmp_path / "obs.sqlite", (), cf_journal_observers=obs)  # B32 observer-only digest unchanged
    assert k.trust_digest == digest({"version": "aios.trust.cf-journal-observers.v1", "principals": roster,
                                     "cf_journal_observers": dict(obs)})


def test_B34_pre_b34_qualified_ledger_holds_without_migration_or_history_loss(tmp_path):
    """A ledger first booted by pre-B34 code (registry not anchored: stored digest is the roster-only one)."""
    w = World(tmp_path, cf_kernel=False)  # first boot exactly as pre-B34 recorded it (roster-only trust row)
    roster = {n: {"role": p.role, "key": p.key.hex()} for n, p in w.h.principals.items()}
    assert trust_row(w.h.path) == digest(roster)
    anchor_db = tmp_path / "kernel/independent-witness.sqlite"
    before, anchor_before = dump(w.h.path), dump(anchor_db)
    for entries in ((w.entry,), (w.entry, second(w.entry))):
        with pytest.raises(Denied, match="does not anchor this CF qualification registry"):
            reopen(w, entries)
        assert dump(w.h.path) == before and dump(anchor_db) == anchor_before
    # The non-CF wiring still opens it (history intact); CF stays HOLD there.
    w.h.kernel = reopen(w, ())
    with pytest.raises(Denied, match="HOLD"):
        w.admit()
    assert w.native_exec()["ok"] is False and w.wire_count() == 0
    # Same for a B32-era ledger (observer digest v1, registry not anchored).
    obs = (("fixture-journal-observer", pub(Ed25519PrivateKey.generate())),)
    path = tmp_path / "b32-era.sqlite"
    boot(w, path, (), cf_journal_observers=obs)
    b32 = dump(path)
    with pytest.raises(Denied, match="does not anchor this CF qualification registry"):
        boot(w, path, (w.entry,), cf_journal_observers=obs)
    assert dump(path) == b32


# ===================================================== production wiring bypass
def test_B34_production_wiring_cannot_inject_a_cf_registry(tmp_path, monkeypatch):
    import inspect
    assert cfa.CF_QUALIFIED_ROUTES == () and cfa.CF_JOURNAL_OBSERVERS == ()
    params = inspect.signature(Kernel.__init__).parameters
    assert params["cf_qualifications"].default == () and params["cf_journal_observers"].default == ()
    # No non-test Kernel construction passes a CF registry, observers or **kwargs.
    offenders = []
    for src in sorted((ROOT / "core").glob("*.py")) + sorted((ROOT / "scripts").glob("*.py")):
        for node in ast.walk(ast.parse(src.read_text(), str(src))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "Kernel":
                bad = [k.arg for k in node.keywords if k.arg is None or k.arg.startswith("cf_")]
                if bad:
                    offenders.append((src.name, node.lineno, bad))
    assert offenders == []
    # The production fixture service ignores any CF registry named in its config.
    from core import vnext_service as svc
    seen = {}
    w = World(tmp_path / "w")
    Ledger(tmp_path / "svc.sqlite")  # the provisioned ledger file exists (serve_kernel requires it)
    monkeypatch.setattr(svc, "Ledger", lambda p: type("L", (), {"store_id": "fixture-store"})())
    monkeypatch.setattr(svc.os, "getuid", lambda: 4242)
    monkeypatch.setattr(svc, "RemoteAnchor", lambda *a, **k: type("A", (), {"checkpoint": None})())
    monkeypatch.setattr(svc, "Kernel", lambda *a, **k: seen.update(args=a, kwargs=k) or object())
    monkeypatch.setattr(svc, "KernelService", lambda *a, **k: type("S", (), {"serve": lambda self, p: None})())
    keys = {n: {"role": p.role, "key": p.key.hex(), "uid": 5000 + i} for i, (n, p) in enumerate(w.h.principals.items())}
    cfg = {"principals": keys, "kernel_uid": 4242, "ledger": str(tmp_path / "svc.sqlite"), "store": "fixture-store",
           "witness": "witness", "witness_socket": str(tmp_path / "w.sock"), "kernel_socket": str(tmp_path / "k.sock"),
           "cf_qualifications": [w.entry], "cf_journal_observers": [["x", "0" * 64]]}
    svc.serve_kernel(cfg)
    assert not any(k.startswith("cf_") for k in seen["kwargs"]), seen["kwargs"]
