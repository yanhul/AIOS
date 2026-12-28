"""B6 operator status at the real signed endpoint, no self-scored PASS."""
import json
import pytest
from core.vnext_authority import Denied, canonical, digest
from core.vnext_endpoint import ReferenceEndpoint
from tests.dr_reset.test_reference_kernel import Harness


def status(h, *, signer="owner", **overrides):
    body = {"store": h.ledger.store_id, "contract": h.cd, "effect": h.effect}
    body.update(overrides)
    return ReferenceEndpoint(h.kernel).handle(canonical({
        "request": h.sign(signer, "effect-status", body)}).encode())


def head(h):
    with h.ledger.transaction() as db:
        return h.ledger.state_digest(db)


def test_status_is_read_only_and_terminal_evidence_is_required(tmp_path):
    h = Harness(tmp_path, anchored=True)
    original = head(h)
    s = status(h)
    assert s["state"] == "REGISTERED" and s["result"] is None
    assert s["operation"] is None and s["authority"] == "NONE"
    assert head(h) == original
    assert h.claim() == "CLAIMED"
    assert status(h)["state"] == "CLAIMED"
    assert h.send() == "OBSERVED"
    s = status(h)
    assert s["result"] is None and s["receipt"] and s["decision"] is None
    d = h.decision()
    assert h.kernel.finalize(h.sign("oracle", "decision", d)) == "PASS"
    s = status(h)
    assert s["state"] == "TERMINAL" and s["result"] == "PASS"
    stored = json.loads(h.sql("SELECT decision FROM effects")[0][0])
    assert s["decision"] == digest(stored)
    original = head(h)
    h.kernel = h.new_kernel()
    assert status(h) == s and head(h) == original and h.count() == 1


def test_local_stop_and_independent_stop_are_not_false_cancellation(tmp_path):
    h = Harness(tmp_path, anchored=True)
    h.claim()
    # W can be updated while the kernel is offline.  The ledger has not
    # committed a cancellation event yet.
    h.anchor.record_negative(h.ledger.store_id, "permit", h.permit["id"],
                             h.sign("owner", "revoke", {"domain":"permit","subject":h.permit["id"]}))
    s = status(h)
    assert s["state"] == "CLAIMED" and s["revocation"] == "OBSERVED"
    assert s["cancellation"] == "NOT_CONFIRMED"
    with pytest.raises(Denied):
        h.send()
    assert h.count() == 0
    h.revoke()
    s = status(h)
    assert s["state"] == "CANCELLED_BEFORE_SEND"
    assert s["cancellation"] == "CONFIRMED_BEFORE_SEND"
    assert s["result"] is None and h.count() == 0


def test_stop_after_submission_preserves_operation_and_uncertainty(tmp_path):
    h = Harness(tmp_path, anchored=True, cooperative=True)
    h.claim()
    submission = h.kernel.begin_cooperative(h.sign("broker","submit",{"effect":h.effect}))["submission"]
    first = status(h)
    assert first["state"] == "SUBMITTING" and first["operation"] == submission["operation"]
    h.revoke()
    s = status(h)
    assert s["state"] == "SUBMITTING" and s["operation"] == first["operation"]
    assert s["revocation"] == "OBSERVED" and s["cancellation"] == "NOT_CONFIRMED"
    h.kernel.mark_unknown(h.sign("broker","unknown",{"effect":h.effect,"operation":s["operation"]}))
    h.kernel = h.new_kernel()
    s = status(h)
    assert s["state"] == "UNKNOWN_AFTER_SEND" and s["operation"] == first["operation"]
    assert s["result"] is None and s["receipt"] is None
    assert h.kernel.begin_cooperative(h.sign("broker","submit",{"effect":h.effect}))["submission"] is None


@pytest.mark.parametrize("signer",["worker","broker","oracle","issuer","witness","other_worker"])
def test_status_does_not_grant_other_roles_access(tmp_path, signer):
    h = Harness(tmp_path, anchored=True)
    with pytest.raises(Denied):
        status(h, signer=signer)


@pytest.mark.parametrize("overrides",[{"store":"a"*64},{"contract":"b"*64},{"effect":"c"*64},{"unexpected":True}])
def test_status_exact_scope(tmp_path, overrides):
    h=Harness(tmp_path,anchored=True)
    with pytest.raises(Denied):
        status(h,**overrides)


def test_status_denies_unanchored_and_divergent_state(tmp_path):
    (tmp_path/"unanchored").mkdir(); (tmp_path/"anchored").mkdir()
    h=Harness(tmp_path/"unanchored")
    with pytest.raises(Denied):
        status(h)
    h=Harness(tmp_path/"anchored",anchored=True)
    h.claim()
    # Simulate storage corruption/rollback without touching W.
    with h.ledger.transaction() as db:
        db.execute("UPDATE effects SET state='CANCELLED_BEFORE_SEND'")
    with pytest.raises(Denied):
        status(h)


def test_signed_status_cannot_be_rebound_to_a_different_contract(tmp_path):
    h=Harness(tmp_path,anchored=True)
    h.claim()
    other={**h.contract,"source":"b"*64}
    cd=h.kernel.register(h.sign("owner","contract",other))
    assert h.kernel.effect_id(other)==h.effect
    with pytest.raises(Denied):
        status(h,contract=cd)
    assert status(h)["contract"]==h.cd


def test_status_after_late_revocation_preserves_terminal_history(tmp_path):
    h=Harness(tmp_path,anchored=True)
    h.claim();h.send()
    h.kernel.finalize(h.sign("oracle","decision",h.decision()))
    before=status(h)
    h.revoke()
    assert status(h) == {**before,"revocation":"OBSERVED"}
    assert h.count()==1


def test_status_denies_witness_outage(tmp_path,monkeypatch):
    from core.vnext_anchor import AnchorDenied
    h=Harness(tmp_path,anchored=True)
    h.claim()
    def unavailable(*args):
        raise AnchorDenied("offline")
    monkeypatch.setattr(h.anchor,"is_negative",unavailable)
    with pytest.raises(Denied,match="independent revocation journal unavailable"):
        status(h)
    assert h.count()==0


def test_client_no_implicit_fallback_after_transport_error(monkeypatch,tmp_path):
    from scripts import dr_reset_operator as op
    from core.vnext_ipc import IPCError
    h=Harness(tmp_path,anchored=True)
    uid=1234
    monkeypatch.setattr(op.os,"getuid",lambda:uid)
    cfg={"store":h.ledger.store_id,"kernel_socket":"/kernel.sock","kernel_uid":4321,
         "witness_socket":"/witness.sock","witness":"witness",
         "principals":{n:{"role":p.role,"key":p.key.hex(),"uid":uid+i}
                       for i,(n,p) in enumerate(h.principals.items())}}
    calls=[]
    def broken(*args):
        calls.append(args)
        raise IPCError("lost response")
    monkeypatch.setattr(op,"request",broken)
    rev=h.sign("owner","revoke",{"domain":"permit","subject":"p1"})
    with pytest.raises(IPCError):
        op.invoke(cfg,"revoke-kernel",rev)
    assert len(calls)==1 and calls[0][0]=="/kernel.sock"
    with pytest.raises(Denied):
        op.invoke(cfg,"status",rev)
    assert len(calls)==1
