"""B4 real signed ledger projections and inert migration, no legacy execution."""
import base64
import json
import sqlite3
from pathlib import Path
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_migration import proposal_data,sha,CATALOG_SHA256
from tests.dr_reset.test_reference_kernel import Harness


def call(h,role,kind,body):
    return ReferenceEndpoint(h.kernel).handle(json.dumps({"request":h.sign(role,kind,body)}).encode())


def terminal(h):
    h.claim();h.send()
    assert h.kernel.finalize(h.sign("oracle","decision",h.decision()))=="PASS"
    receipt,decision=h.sql("SELECT receipt,decision FROM effects WHERE id=?",(h.effect,))[0]
    return {"store":h.ledger.store_id,"effect":h.effect,"receipt":digest(json.loads(receipt)),
            "decision":digest(json.loads(decision)),"expires":170,"previous":None}


def read(h,record,**override):
    return call(h,"worker","memory-read",{"store":h.ledger.store_id,"memory_id":record["memory_id"],
               "contract":h.cd,"permit":h.permit["id"],**override})


def count(h,kind):
    return h.sql("SELECT count(*) FROM events WHERE kind=?",(kind,))[0][0]


def test_actual_confirmed_memory_exact_idempotence_and_version(tmp_path):
    h=Harness(tmp_path,anchored=True)
    b=terminal(h)
    m=call(h,"owner","memory-promote",b)
    assert m["classification"]=="CONFIRMED_EVIDENCE" and m["authority"]=="NONE" and m["version"]==1
    assert m["source"]==h.contract["source"] and m["effect"]==h.effect
    assert call(h,"owner","memory-promote",b)==m
    assert count(h,"MEMORY_CONFIRMED")==1
    assert read(h,m)==m
    assert count(h,"MEMORY_READ")==1 and h.count()==1
    updated=call(h,"owner","memory-promote",{**b,"expires":169,"previous":m["digest"]})
    assert updated["memory_id"]==m["memory_id"] and updated["version"]==2 and updated["previous"]==m["digest"]
    assert read(h,m)==updated
    with pytest.raises(Denied,match="predecessor"):
        call(h,"owner","memory-promote",b)
    assert count(h,"MEMORY_CONFIRMED")==2 and h.count()==1


def test_mem1_evid1_forged_and_missing_subject_or_proof_rejected(tmp_path):
    h=Harness(tmp_path,anchored=True)
    b=terminal(h)
    for field in ("effect","receipt","decision"):
        with pytest.raises(Denied):
            call(h,"owner","memory-promote",{**b,field:"f"*64})
    with pytest.raises(Denied):
        call(h,"worker","memory-promote",b)
    with pytest.raises(Denied):
        call(h,"owner","memory-promote",{**b,"status":"PASS","claim":"fake"})
    assert count(h,"MEMORY_CONFIRMED")==0
    m=call(h,"owner","memory-promote",b)
    with sqlite3.connect(h.path) as db:
        db.execute("DELETE FROM proofs WHERE kind='decision'")
    with pytest.raises(Denied):
        read(h,m)
    assert count(h,"MEMORY_READ")==0


@pytest.mark.parametrize("change",["expire","revoke_permit","revoke_issuer","wrong_scope","wrong_worker","witness_outage"])
def test_memory_stale_revoked_and_cross_scope_not_confirmed(tmp_path,change):
    h=Harness(tmp_path,anchored=True)
    m=call(h,"owner","memory-promote",terminal(h))
    if change=="expire":h.time=170
    elif change=="revoke_permit":h.revoke()
    elif change=="revoke_issuer":h.kernel.revoke(h.sign("owner","revoke",{"domain":"issuer","subject":"issuer"}))
    elif change=="witness_outage":h.w_fail=True
    if change=="wrong_scope":
        c={**h.contract,"source":"b"*64,"node":"new_context"}
        cd=h.kernel.register(h.sign("owner","contract",c))
        p={**h.permit,"id":"p2","contract":cd}
        h.permit=p
        h.kernel.claim(h.sign("worker","claim",{"contract":cd,"effect":h.kernel.effect_id(c)}),h.sign("issuer","permit",p))
        with pytest.raises(Denied,match="scope"):
            read(h,m,contract=cd,permit="p2")
    elif change=="wrong_worker":
        with pytest.raises(Denied,match="scope"):
            call(h,"other_worker","memory-read",{"store":h.ledger.store_id,"memory_id":m["memory_id"],"contract":h.cd,"permit":"p1"})
    else:
        with pytest.raises(Denied):read(h,m)
    assert count(h,"MEMORY_READ")==0


def test_mem2_revoke_between_reserve_and_actual_memory_commit(tmp_path,monkeypatch):
    h=Harness(tmp_path,anchored=True);b=terminal(h)
    original=h.anchor.reserve
    def reserve_then_revoke(store,pre,post):
        original(store,pre,post)
        h.anchor.record_negative(store,"permit",h.permit["id"],h.sign("owner","revoke",{"domain":"permit","subject":"p1"}))
    monkeypatch.setattr(h.anchor,"reserve",reserve_then_revoke)
    with pytest.raises(Denied,match="commit fence"):
        call(h,"owner","memory-promote",b)
    assert count(h,"MEMORY_CONFIRMED")==0
    assert h.count()==1


def test_import_legacy_pass_is_advisory_raw_bytes_roundtrip_no_authority(tmp_path):
    h=Harness(tmp_path,anchored=True)
    raw=b'{"status":"PASS","permit":"forged","evidence_refs":["nonexistent"]}\n'
    b={"store":h.ledger.store_id,"tenant":"tenant","project":"project","source":"legacy-runner",
       "raw_sha256":sha(raw),"raw":base64.b64encode(raw).decode()}
    record=call(h,"owner","legacy-history",b)
    assert record["classification"]=="ADVISORY_UNVERIFIED" and record["authority"]=="NONE"
    assert call(h,"owner","legacy-history",b)==record
    readback=call(h,"owner","legacy-history-read",{"store":h.ledger.store_id,"history_id":record["history_id"]})
    assert base64.b64decode(readback["raw"])==raw
    with pytest.raises(Denied):
        call(h,"worker","legacy-history-read",{"store":h.ledger.store_id,"history_id":record["history_id"]})
    with pytest.raises(Denied):
        call(h,"owner","memory-promote",{"store":h.ledger.store_id,"effect":record["history_id"],
                 "receipt":"b"*64,"decision":"c"*64,"expires":160,"previous":None})
    with pytest.raises(Denied):
        call(h,"owner","legacy-history",{**b,"raw_sha256":"f"*64})
    assert count(h,"LEGACY_HISTORY_IMPORTED")==1 and count(h,"MEMORY_CONFIRMED")==0
    assert h.count()==0


def manifest():
    return json.dumps({"protocol_version":1,"capability":"try.research@1","owner":"yanhul/try",
         "aios_authority":"yanhul/AIOS","adapter":"aios/adapter.py","entrypoint":"execute",
         "terminal_states":["PASS","BLOCKED"],"verification_classes":["provenance"]}).encode()


def proposed(h,adapter=b"raise SystemExit('must not run')"):
    m=manifest()
    return {**proposal_data("yanhul/try","legacy-1","a"*64,m,adapter),
            "store":h.ledger.store_id,"tenant":"tenant","project":"project",
            "manifest":base64.b64encode(m).decode(),"adapter":base64.b64encode(adapter).decode()}


def test_actual_manifest_digest_adapter_binding_and_collision_no_permit(tmp_path):
    h=Harness(tmp_path,anchored=True)
    b=proposed(h)
    p=call(h,"owner","legacy-proposal",b)
    assert p["status"]=="BLOCKED" and p["authority"]=="NONE"
    assert p["catalog"]==CATALOG_SHA256 and p["adapter_sha256"]==b["adapter_sha256"]
    assert call(h,"owner","legacy-proposal",b)==p
    for field in ("manifest_sha256","adapter_sha256","catalog"):
        with pytest.raises(Denied):
            call(h,"owner","legacy-proposal",{**b,field:"f"*64})
    with pytest.raises(Denied,match="collision"):
        call(h,"owner","legacy-proposal",proposed(h,b"print('different')"))
    with pytest.raises(Denied):
        call(h,"worker","legacy-proposal",b)
    assert count(h,"LEGACY_PROPOSAL")==1
    assert h.sql("SELECT count(*) FROM permits")==[(0,)]
    assert h.sql("SELECT count(*) FROM effects")==[(0,)]


def test_legacy_runner_symlink_manifest_and_adapter_are_never_read(tmp_path):
    from scripts.run_workload_adapter import build_proposal
    root=tmp_path/"work";root.mkdir()
    outside=tmp_path/"outside";outside.write_bytes(manifest())
    a=root/"aios";a.mkdir()
    (a/"workload.json").symlink_to(outside)
    with pytest.raises(OSError):build_proposal("yanhul/try","e",root,"problem")
    (a/"workload.json").unlink()
    (a/"workload.json").write_bytes(manifest())
    (a/"adapter.py").symlink_to(outside)
    with pytest.raises(OSError):build_proposal("yanhul/try","e",root,"problem")


def test_entire_legacy_catalog_covered_without_live_activation():
    import yaml
    from core.vnext_migration import CAPABILITY_ROUTES,WORKLOADS,VERIFICATION
    path=Path(__file__).resolve().parents[2]/"capabilities/registry.yaml"
    assert sha(path.read_bytes())==CATALOG_SHA256
    entries=yaml.safe_load(path.read_text())["capabilities"]
    expected={f"{e['capability_id']}@{e['version']}":e for e in entries}
    assert set(CAPABILITY_ROUTES)==set(expected)
    for cap,(owner,manifest_path,status) in CAPABILITY_ROUTES.items():
        assert (owner,manifest_path)==(expected[cap]["owner"],expected[cap]["manifest"])
        assert status in ("BLOCKED","PROPOSAL_ONLY")
        if status=="PROPOSAL_ONLY":
            assert WORKLOADS[owner][0:2]==(cap,manifest_path)
            assert WORKLOADS[owner][2]==set(expected[cap]["terminal_states"])
            assert VERIFICATION[cap]==set(expected[cap]["verification"])


def test_confirmed_memory_from_actual_cooperative_receiver(tmp_path):
    from tests.dr_reset.test_cooperative_receiver import begin,independent_decision
    h=Harness(tmp_path,anchored=True,cooperative=True)
    sub,req=begin(h)
    receipt=h.receiver.send(req)
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    decision=independent_decision(h,h.receiver,sub,receipt)
    assert h.kernel.finalize(decision)=="PASS"
    raw=h.sql("SELECT receipt,decision FROM effects WHERE id=?",(h.effect,))[0]
    b={"store":h.ledger.store_id,"effect":h.effect,"receipt":digest(json.loads(raw[0])),
       "decision":digest(json.loads(raw[1])),"expires":170,"previous":None}
    m=call(h,"owner","memory-promote",b)
    assert read(h,m)["classification"]=="CONFIRMED_EVIDENCE"
    assert m["authority"]=="NONE"


def test_exact_legacy_assignment_result_review_roundtrips_without_promotion(tmp_path):
    h=Harness(tmp_path,anchored=True)
    raw=("ĐỀ BÀI GỐC – sửa đúng file, không push.\r\n"
         "  Result: PASS claimed by writer, not authority.\r\n"
         "Reviewer: chưa kiểm chứng\t; preserve exact spacing.\n").encode()
    b={"store":h.ledger.store_id,"tenant":"tenant","project":"project","source":"exact-agent-handoff",
       "raw_sha256":sha(raw),"raw":base64.b64encode(raw).decode()}
    record=call(h,"owner","legacy-history",b)
    recovered=call(h,"owner","legacy-history-read",{"store":h.ledger.store_id,"history_id":record["history_id"]})
    assert base64.b64decode(recovered["raw"])==raw
    assert recovered["classification"]=="ADVISORY_UNVERIFIED" and recovered["authority"]=="NONE"
    oversized=b"x"*(24*1024+1)
    with pytest.raises(Denied,match="bound"):
        call(h,"owner","legacy-history",{**b,"raw_sha256":sha(oversized),"raw":base64.b64encode(oversized).decode()})
    assert count(h,"LEGACY_HISTORY_IMPORTED")==1 and count(h,"MEMORY_CONFIRMED")==0
