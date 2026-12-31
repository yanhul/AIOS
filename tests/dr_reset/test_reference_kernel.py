"""Black-box signed request + real SQLite effect observations, no live providers."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from core.vnext_authority import (
    CAPABILITY, MANIFEST, POLICY, VERSION, Denied, Kernel, Principal, canonical, digest,
)
from core.vnext_broker import FixtureBroker
from core.vnext_ledger import Ledger


class Harness:
    def __init__(self, tmp_path, anchored=False, cooperative=False, artifact=None, timon=False, kernel_kwargs=None):
        self.path = tmp_path / "ledger.sqlite"
        # Trusted wiring given to EVERY Kernel from the ledger's first boot (e.g. a CF qualification
        # registry, which B34 anchors in the trust registry): never swapped in after first boot.
        self.kernel_kwargs = dict(kernel_kwargs or {})
        self.keys = {n: Ed25519PrivateKey.generate() for n in
                     ("owner", "issuer", "worker", "other_worker", "broker", "oracle", "witness")}
        if cooperative or timon:
            self.keys["receiver"]=Ed25519PrivateKey.generate()
        self.principals = {n: Principal("worker" if n == "other_worker" else n,
                                       k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
                           for n,k in self.keys.items()}
        self.time = 100
        self.w_status = "ACTIVE"
        self.w_epoch = 1
        self.w_clock = None
        self.w_fail = False
        self.ledger = Ledger(self.path)
        self.anchor = None
        if anchored:
            from core.vnext_anchor import FixtureAnchor
            self.anchor = FixtureAnchor(tmp_path/"independent-witness.sqlite")
            with self.ledger.transaction() as db:
                self.anchor.bootstrap(self.ledger.store_id,self.ledger.state_digest(db))
        self.kernel = self.new_kernel()
        self.broker = FixtureBroker(self.kernel)
        self.contract = dict(version=VERSION, store=self.ledger.store_id, owner="owner", tenant="tenant", project="project",
                             mission="mission", node="one", worker="worker", issuer="issuer",
                             capability=CAPABILITY, manifest=MANIFEST, policy=POLICY,
                             target="counter", receiver="local", receiver_instance=None, action="increment", source="a"*64, proposal_input=None, oracle_suite=None, oracle_runner=None,
                             cost_usd=0, max_attempts=1, expires=200)
        if cooperative:
            from core.vnext_authority import COOPERATIVE_CAPABILITY,COOPERATIVE_MANIFEST
            from core.vnext_receiver import FixtureReceiver
            self.receiver=FixtureReceiver(self.kernel,tmp_path/"receiver.sqlite","receiver",
                                          self.keys["receiver"],provision=True)
            self.contract.update(capability=COOPERATIVE_CAPABILITY,manifest=COOPERATIVE_MANIFEST,
                                 receiver="receiver",receiver_instance=self.receiver.instance)
        if timon:
            from core.vnext_authority import TIMON_CAPABILITY,TIMON_MANIFEST
            from core.vnext_timon_stage import TimonProposalReceiver,BEFORE
            from core.vnext_oracle_contract import artifact_tree
            self.receiver=TimonProposalReceiver(self.kernel,tmp_path/"receiver.sqlite","receiver",
                                                 self.keys["receiver"],provision=True)
            self.contract.update(capability=TIMON_CAPABILITY,manifest=TIMON_MANIFEST,
                receiver="receiver",receiver_instance=self.receiver.instance,target="candidate.py",
                action="propose",proposal_input=artifact_tree(BEFORE))
        if artifact is not None:
            self.contract.update(source=artifact["tree"],oracle_suite=artifact["suite"],oracle_runner=artifact["runner"])
        self.cd = self.kernel.register(self.sign("owner","contract",self.contract))
        self.effect = self.kernel.effect_id(self.contract)
        self.permit = dict(id="p1", contract=self.cd, worker="worker", issuer_epoch=1,
                           permit_epoch=1, expires=180)

    def sign(self, name, kind, body):
        payload = dict(version=VERSION, kind=kind, signer=name, body=body)
        sig = self.keys[name].sign(canonical(payload).encode()).hex()
        return dict(kind=kind, signer=name, body=body, signature=sig)

    def witness(self, issuer, permit, challenge):
        if self.w_fail:
            raise OSError("test outage")
        return self.sign("witness", "checkpoint", dict(
            issuer=issuer, permit=permit, issuer_epoch=self.w_epoch, permit_epoch=1, challenge=challenge,
            permit_digest=digest(self.permit), status=self.w_status,
            observed_at=self.time if self.w_clock is None else self.w_clock))

    def new_kernel(self):
        return Kernel(Ledger(self.path), self.principals, self.witness, clock=lambda: self.time, anchor=self.anchor,
                      **self.kernel_kwargs)

    def claim(self, worker="worker", body=None, permit=None):
        return self.kernel.claim(self.sign(worker,"claim", body if body is not None else
                                           {"contract":self.cd, "effect":self.effect}),
                                 self.sign("issuer","permit",permit if permit is not None else self.permit))

    def send(self, name="broker", body=None):
        return self.broker.dispatch(self.sign(name,"send", body if body is not None else
                                             {"effect":self.effect}))

    def revoke(self, domain="permit", subject="p1", name="owner"):
        return self.kernel.revoke(self.sign(name,"revoke",{"domain":domain,"subject":subject}))

    def sql(self, query, values=()):
        # Independent read-only observation of persisted facts; no kernel status oracle.
        with sqlite3.connect(f"file:{self.path}?mode=ro", uri=True) as db:
            return db.execute(query, values).fetchall()

    def count(self):
        return self.sql("SELECT count(*) FROM fixture_sends")[0][0]

    def decision(self):
        # Fixture oracle reads actual ledger from a separate read-only connection.
        observed = self.sql("SELECT receipt FROM effects WHERE id=? AND state='OBSERVED'", (self.effect,))
        sends = self.sql("SELECT request FROM fixture_sends WHERE effect=?", (self.effect,))
        assert len(observed) == len(sends) == 1
        r, s = json.loads(observed[0][0]), json.loads(sends[0][0])
        assert r == {"request":s,"observed":"fixture.counter.inserted"}
        return dict(effect=self.effect, receipt=digest(r), evidence=digest(s), result="PASS")


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


def test_positive_exact_end_to_end(h):
    assert h.claim() == "CLAIMED"
    assert h.count() == 0
    assert h.send() == "OBSERVED"
    assert h.count() == 1
    d = h.decision()
    assert h.kernel.finalize(h.sign("oracle","decision",d)) == "PASS"
    assert h.send() == "TERMINAL"
    assert h.kernel.finalize(h.sign("oracle","decision",d)) == "PASS"
    assert h.count() == 1
    assert h.sql("SELECT kind FROM events ORDER BY seq") == [
        ("CONTRACT",), ("CLAIMED",), ("OBSERVED",), ("TERMINAL",)]


def test_a4_separate_connections_concurrent_claim_send(h):
    barrier = threading.Barrier(8)
    def race(_):
        k = h.new_kernel()
        barrier.wait(timeout=10)
        k.claim(h.sign("worker","claim",{"contract":h.cd,"effect":h.effect}),
                h.sign("issuer","permit",h.permit))
        return FixtureBroker(k).dispatch(h.sign("broker","send",{"effect":h.effect}))
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(race, range(8))) == ["OBSERVED"]*8
    assert h.count() == 1
    assert h.sql("SELECT kind,count(*) FROM events GROUP BY kind ORDER BY kind") == [
        ("CLAIMED",1),("CONTRACT",1),("OBSERVED",1)]


@pytest.mark.parametrize("field,value",[
    ("target","different"),("manifest","0"*64),("capability","shell"),
    ("tenant","different"),("worker","other_worker"),("source","b"*64),
    ("action","exec"),("cost_usd",1),("max_attempts",2),("expires",99)])
def test_contract_tamper_and_unsupported(h,field,value):
    original = h.sign("owner","contract",h.contract)
    tampered = {**original,"body":{**h.contract,field:value}}
    with pytest.raises(Denied):
        h.kernel.register(tampered)
    assert h.count() == 0


@pytest.mark.parametrize("field,value",[
    ("manifest","0"*64),("capability","shell"),("action","exec"),
    ("cost_usd",1),("cost_usd",False),("max_attempts",2),("expires",99),
    ("worker","missing"),("issuer","missing")])
def test_validly_signed_unsupported_policy_denied(h,field,value):
    with pytest.raises(Denied):
        h.kernel.register(h.sign("owner","contract",{**h.contract,field:value}))
    assert h.count() == 0


def test_rb_no_caller_supplied_adapter_or_foreign_worker(h):
    with pytest.raises(Denied):
        h.claim("other_worker")
    with pytest.raises(Denied):
        h.claim(body={"contract":h.cd,"effect":"0"*64})
    h.claim()
    with pytest.raises(Denied):
        h.send(body={"effect":h.effect,"adapter":"evil"})
    with pytest.raises(Denied):
        h.send("worker")
    assert h.count() == 0
    assert h.send()=="OBSERVED" and h.count()==1


@pytest.mark.parametrize("domain,subject",[("permit","p1"),("issuer","issuer")])
def test_f2_1_revoke_before_claim(h,domain,subject):
    h.revoke(domain,subject)
    with pytest.raises(Denied,match="revoked"):
        h.claim()
    assert h.count()==0
    assert h.sql("SELECT count(*) FROM effects")==[(0,)]


@pytest.mark.parametrize("domain,subject",[("permit","p1"),("issuer","issuer")])
def test_f2_2_ra_bridge_revoke_after_claim_before_send(h,domain,subject):
    h.claim()
    # Barrier establishes ordering across separate broker and authority instances.
    ready = threading.Event()
    go = threading.Event()
    def dispatch():
        ready.set()
        assert go.wait(5)
        return FixtureBroker(h.new_kernel()).dispatch(h.sign("broker","send",{"effect":h.effect}))
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(dispatch)
        assert ready.wait(5)
        h.revoke(domain,subject)
        go.set()
        assert future.result(timeout=10) == "CANCELLED_BEFORE_SEND"
    assert h.sql("SELECT state FROM effects")==[("CANCELLED_BEFORE_SEND",)]
    assert h.count()==0
    assert h.sql("SELECT count(*) FROM events WHERE kind='OBSERVED'")==[(0,)]


def test_revoke_after_actual_transactional_effect_no_replay(h):
    h.claim(); h.send(); h.revoke()
    assert h.send()=="OBSERVED"
    assert h.count()==1
    assert h.sql("SELECT kind FROM events ORDER BY seq")[-2:]==[("OBSERVED",),("REVOKED",)]


@pytest.mark.parametrize("change,value",[("w_status","PERMIT_REVOKED"),("w_epoch",2),("w_fail",True),
                                         ("w_clock",94),("w_clock",101),("time",180)])
def test_witness_freshness_outage_epoch_and_expiry(h,change,value):
    h.claim()
    setattr(h,change,value)
    with pytest.raises(Denied):
        h.send()
    assert h.count()==0


def test_f2_3_restored_local_snapshot_still_refused_by_live_witness(h,tmp_path):
    h.claim()
    snapshot=tmp_path/"snapshot.sqlite"
    with sqlite3.connect(h.path) as src, sqlite3.connect(snapshot) as dst:
        src.backup(dst)
    h.revoke()
    h.w_status="PERMIT_REVOKED"
    with sqlite3.connect(snapshot) as src, sqlite3.connect(h.path) as dst:
        src.backup(dst)
    assert h.sql("SELECT count(*) FROM revoked")==[(0,)]  # actual local rollback
    with pytest.raises(Denied,match="witness"):
        FixtureBroker(h.new_kernel()).dispatch(h.sign("broker","send",{"effect":h.effect}))
    assert h.count()==0


def test_receipt_no_false_terminal_missing_and_forged(h):
    h.claim()
    fake=dict(effect=h.effect,receipt="a"*64,evidence="b"*64,result="PASS")
    with pytest.raises(Denied):
        h.kernel.finalize(h.sign("oracle","decision",fake))
    h.send()
    good=h.decision()
    for field in ("receipt","effect","evidence"):
        with pytest.raises(Denied):
            h.kernel.finalize(h.sign("oracle","decision",{**good,field:"f"*64}))
    with pytest.raises(Denied):
        h.kernel.finalize(h.sign("worker","decision",good))
    assert h.sql("SELECT state FROM effects")==[("OBSERVED",)]
    assert h.kernel.finalize(h.sign("oracle","decision",good))=="PASS"
    with pytest.raises(Denied,match="conflicting"):
        h.kernel.finalize(h.sign("oracle","decision",{**good,"result":"FAIL"}))


def test_same_logical_effect_cannot_swap_contract_or_permit(h):
    h.claim()
    c={**h.contract,"source":"b"*64}
    cd=h.kernel.register(h.sign("owner","contract",c))
    p={**h.permit,"id":"p2","contract":cd}
    h.permit=p
    with pytest.raises(Denied,match="collision"):
        h.claim(body={"contract":cd,"effect":h.effect},permit=p)
    assert h.count()==0


def test_restart_same_effect_no_replay(h):
    h.claim(); h.send()
    assert FixtureBroker(h.new_kernel()).dispatch(h.sign("broker","send",{"effect":h.effect}))=="OBSERVED"
    assert h.count()==1


def test_worker_cannot_issue_revoke_or_forge_signature(h):
    with pytest.raises(Denied):
        h.revoke(name="worker")
    with pytest.raises(Denied):
        h.kernel.register(h.sign("worker","contract",h.contract))
    bad=h.sign("issuer","permit",h.permit); bad["signature"]="0"*128
    with pytest.raises(Denied):
        h.kernel.claim(h.sign("worker","claim",{"contract":h.cd,"effect":h.effect}),bad)
    assert h.count()==0


def test_reused_key_rejected(h):
    principals={**h.principals,"oracle":Principal("oracle",h.principals["worker"].key)}
    with pytest.raises(Denied,match="independent"):
        Kernel(h.ledger,principals,h.witness)


def test_transaction_failure_rolls_back_actual_effect(h):
    h.claim()
    with sqlite3.connect(h.path) as db:
        db.execute("CREATE TRIGGER fixture_fault BEFORE UPDATE OF state ON effects BEGIN SELECT RAISE(ABORT,'fixture fault'); END")
    with pytest.raises(sqlite3.IntegrityError,match="fixture fault"):
        h.send()
    assert h.count()==0
    assert h.sql("SELECT state FROM effects")==[("CLAIMED",)]
    with sqlite3.connect(h.path) as db:
        db.execute("DROP TRIGGER fixture_fault")
    assert h.send()=="OBSERVED"
    assert h.count()==1


def test_cached_signed_active_checkpoint_cannot_be_replayed(h):
    old=h.witness("issuer","p1","0"*64)
    h.claim()
    k=Kernel(h.ledger,h.principals,lambda *_:old,clock=lambda:h.time)
    with pytest.raises(Denied,match="witness mismatch"):
        FixtureBroker(k).dispatch(h.sign("broker","send",{"effect":h.effect}))
    assert h.count()==0


def test_witness_wrong_key_or_permit_digest(h):
    h.claim()
    def fake(issuer,permit,challenge):
        legit=h.witness(issuer,permit,challenge)
        return h.sign("worker","checkpoint",legit["body"])
    k=Kernel(h.ledger,h.principals,fake,clock=lambda:h.time)
    with pytest.raises(Denied,match="role"):
        FixtureBroker(k).dispatch(h.sign("broker","send",{"effect":h.effect}))
    assert h.count()==0


@pytest.mark.parametrize("status",["PERMIT_REVOKED","ISSUER_REVOKED"])
def test_trusted_negative_sticky_even_if_witness_later_active(h,status):
    h.claim()
    h.w_status=status
    h.w_clock=1  # negative does not require fresh ACTIVE proof
    with pytest.raises(Denied,match="witness revoked"):
        h.send()
    assert h.sql("SELECT state FROM effects")==[("CANCELLED_BEFORE_SEND",)]
    assert h.sql("SELECT count(*) FROM revoked")==[(1,)]
    h.w_status="ACTIVE"; h.w_clock=None
    assert h.send()=="CANCELLED_BEFORE_SEND"
    assert h.count()==0


def test_independent_witness_can_revoke_when_active_service_down(h):
    h.claim()
    h.w_fail=True
    h.revoke("issuer","issuer","witness")
    assert h.send()=="CANCELLED_BEFORE_SEND"
    assert h.count()==0


def test_json_endpoint_full_flow_and_strict_ingress(h):
    from core.vnext_endpoint import ReferenceEndpoint
    ep=ReferenceEndpoint(h.kernel)
    def request(name,kind,body,**extra):
        return ep.handle(canonical({"request":h.sign(name,kind,body),**extra}).encode())
    assert request("owner","contract",h.contract)==h.cd
    with pytest.raises(Denied):
        request("worker","send",{"effect":h.effect})
    with pytest.raises(Denied):
        ep.handle(b'{"request":{},"request":{}}')
    with pytest.raises(Denied):
        ep.handle(b'{"request":{"body":NaN}}')
    with pytest.raises(Denied):
        ep.handle(b' '*131073)
    assert request("worker","claim",{"contract":h.cd,"effect":h.effect},
                   permit=h.sign("issuer","permit",h.permit))=="CLAIMED"
    assert request("broker","send",{"effect":h.effect})=="OBSERVED"
    assert request("oracle","decision",h.decision())=="PASS"
    assert h.count()==1


def test_json_endpoint_cannot_route_legacy_or_raw_provider(h):
    from core.vnext_endpoint import ReferenceEndpoint
    ep=ReferenceEndpoint(h.kernel)
    for kind in ("runtime.submit","execute_attempt","shell","push","legacy"):
        with pytest.raises(Denied,match="unsupported"):
            ep.handle(canonical({"request":h.sign("worker",kind,{"effect":h.effect})}).encode())
    assert h.count()==0


def test_ledger_private_and_legacy_rejected(h,tmp_path):
    from stat import S_IMODE
    assert S_IMODE(h.path.stat().st_mode)==0o600
    legacy=tmp_path/"legacy.sqlite"; legacy.touch(mode=0o600)
    with sqlite3.connect(legacy) as db:
        db.execute("CREATE TABLE legacy(id INTEGER)")
    with pytest.raises(ValueError,match="non-vNext"):
        Ledger(legacy)
    unsafe=tmp_path/"unsafe.sqlite"; unsafe.touch(mode=0o600); unsafe.chmod(0o660)
    with pytest.raises(ValueError,match="private"):
        Ledger(unsafe)
    link=tmp_path/"symlink.sqlite"; link.symlink_to(h.path)
    with pytest.raises(OSError):
        Ledger(link)


def test_headless_entrypoint_subprocess():
    import subprocess
    import sys
    p=subprocess.run([sys.executable,"-m","scripts.dr_reset_reference_demo"],
                     capture_output=True,text=True,timeout=20)
    assert p.returncode==0,p.stderr
    assert json.loads(p.stdout)=={"scope":"model-free transactional fixture","terminal":"PASS",
                                 "actual_effects":1,"replay_state":"TERMINAL","cost_usd":0}


def test_a4_independent_interpreters_same_effect(h):
    import subprocess
    import sys
    from cryptography.hazmat.primitives.serialization import PrivateFormat, NoEncryption
    h.claim()
    input_data=canonical(dict(
        ledger=str(h.path),
        principals={name:[p.role,p.key.hex()] for name,p in h.principals.items()},
        fixture_witness_key=h.keys["witness"].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex(),
        checkpoint=dict(issuer_epoch=1,permit_epoch=1,permit_digest=digest(h.permit),
                        status="ACTIVE",observed_at=h.time),
        time=h.time,request=h.sign("broker","send",{"effect":h.effect})))
    peers=[subprocess.Popen([sys.executable,"-m","tests.dr_reset.process_peer"],
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
           for _ in range(4)]
    try:
        # Release all four interpreters before waiting for any.
        for p in peers:
            p.stdin.write(input_data+"\n"); p.stdin.flush()
        for p in peers:
            out,err=p.communicate(timeout=20)
            assert p.returncode==0,err
            assert out.strip()=="OBSERVED"
    finally:
        for p in peers:
            if p.poll() is None:
                p.kill(); p.wait(timeout=5)
    assert h.count()==1
    assert h.sql("SELECT count(*) FROM events WHERE kind='OBSERVED'")==[(1,)]


def test_valid_signature_wrong_witness_binding(h):
    h.claim()
    for field,value in [("permit_digest","f"*64),("issuer","foreign"),("permit","p2")]:
        def misbound(issuer,permit,challenge):
            actual=h.witness(issuer,permit,challenge)["body"]
            return h.sign("witness","checkpoint",{**actual,field:value})
        k=Kernel(h.ledger,h.principals,misbound,clock=lambda:h.time)
        with pytest.raises(Denied,match="witness mismatch"):
            FixtureBroker(k).dispatch(h.sign("broker","send",{"effect":h.effect}))
        assert h.count()==0


def test_negative_at_claim_is_durable_even_if_active_later(h):
    h.w_status="PERMIT_REVOKED"
    with pytest.raises(Denied,match="witness revoked"):
        h.claim()
    assert h.sql("SELECT domain,subject FROM revoked")==[("permit","p1")]
    h.w_status="ACTIVE"
    with pytest.raises(Denied,match="revoked"):
        h.claim()
    assert h.count()==0
