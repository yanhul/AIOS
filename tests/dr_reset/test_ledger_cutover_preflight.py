"""Reference preflight: signed predecessor + rebuilt candidate, never custody."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import Principal, VERSION, canonical
from core.vnext_ledger import Ledger
from core.vnext_witness_ipc import WitnessService, LEDGER_STATUS_REQUEST, LEDGER_STATUS_RECEIPT
from scripts.dr_reset_ledger_migration_prepare import prepare
from scripts.dr_reset_ledger_cutover_preflight import preflight
from tests.dr_reset.test_ledger_migration_prepare import STORE, make_old, byteset

CHALLENGE="f"*64


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux reference preflight")
class CutoverPreflight(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.source=self.root/"v2.sqlite"
        self.pre,_=make_old(self.source)
        self.candidate=self.root/"candidate"
        self.manifest=prepare(self.source,self.candidate,expected_store=STORE,expected_head=self.pre)
        self.anchor=FixtureAnchor(self.root/"witness.sqlite")
        self.anchor.bootstrap(STORE,self.pre)
        roles=("owner","issuer","witness")
        self.keys={r:Ed25519PrivateKey.generate() for r in roles}
        self.principals={r:Principal(r,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
                         for r,k in self.keys.items()}
        actual=os.getuid()
        self.uids={"owner":actual,"issuer":actual+1,"witness":actual+2}
        grant=self.sign("owner","witness-fixture-grant",{"store":STORE,"issuer":"issuer",
                        "permit":"p","permit_digest":"d"*64,"expires":2**40})
        self.service=WitnessService(self.anchor,STORE,self.principals,self.uids,actual+3,
                                    "witness",self.keys["witness"],[grant])
        self.request=self.sign("owner",LEDGER_STATUS_REQUEST,{"store":STORE,"challenge":CHALLENGE})
        self.receipt=self.service._ledger_status(self.request,actual)

    def sign(self,role,kind,body):
        payload={"version":VERSION,"signer":role,"kind":kind,"body":body}
        return {k:v for k,v in payload.items() if k!="version"}|{"signature":self.keys[role].sign(canonical(payload).encode()).hex()}

    def check(self,**changes):
        args={"store":STORE,"principals":self.principals,"witness":"witness",
              "request":self.request,"receipt":self.receipt,"expected_challenge":CHALLENGE}
        args.update(changes)
        return preflight(self.source,self.candidate,**args)

    def candidate_files(self):
        return {p.name:p.read_bytes() for p in self.candidate.iterdir()}

    def write_manifest(self,m):
        (self.candidate/"MANIFEST.json").write_text(json.dumps(m))

    def test_valid_signed_observation_and_candidate_no_write_or_authority(self):
        source=byteset(self.source); candidate=self.candidate_files()
        head=self.anchor.head_status(STORE)
        result=self.check()
        self.assertEqual((result["status"],result["authority"],result["production"]),
                         ("PREFLIGHT_EVIDENCE_ONLY","NONE","HOLD"))
        self.assertEqual(result["candidate_head"],self.manifest["candidate_head"])
        self.assertEqual(result["candidate_sha256"],hashlib.sha256(candidate["ledger.sqlite"]).hexdigest())
        self.assertEqual(result["offline_exclusivity"],"NOT_VERIFIED")
        self.assertEqual(self.anchor.head_status(STORE),head)
        self.assertEqual(byteset(self.source),source)
        self.assertEqual(self.candidate_files(),candidate)

    def test_pending_cannot_be_implicitly_resolved(self):
        self.anchor.reserve(STORE,self.pre,self.manifest["candidate_head"])
        receipt=self.service._ledger_status(self.request,os.getuid())
        with self.assertRaisesRegex(ValueError,"unresolved pending"):
            self.check(receipt=receipt)
        self.assertEqual(self.anchor.head_status(STORE)["pending"],self.manifest["candidate_head"])

    def test_tampered_receipt_and_wrong_challenge_denied(self):
        receipt=copy.deepcopy(self.receipt);receipt["body"]["head"]="0"*64
        with self.assertRaises(ValueError): self.check(receipt=receipt)
        with self.assertRaisesRegex(ValueError,"wrong observation"):
            self.check(expected_challenge="e"*64)

    def test_stale_observation_rejected(self):
        old={**self.receipt["body"],"observed_at":self.receipt["body"]["observed_at"]-31}
        with self.assertRaisesRegex(ValueError,"stale"):
            self.check(receipt=self.sign("witness",LEDGER_STATUS_RECEIPT,old))

    def test_candidate_hash_change_detected_before_sqlite(self):
        with (self.candidate/"ledger.sqlite").open("ab") as fh: fh.write(b"changed")
        with self.assertRaisesRegex(ValueError,"candidate bytes"):
            self.check()

    def test_rehashed_forged_cutoff_cannot_pass_reconstruction(self):
        path=self.candidate/"ledger.sqlite"
        with sqlite3.connect(path) as db:
            db.execute("UPDATE schema_guard SET launch_mode_cutoff=0")
            db.commit()
            head=Ledger.state_digest(db)
        m={**self.manifest,"launch_mode_cutoff":0,"candidate_head":head,
           "candidate_sha256":hashlib.sha256(path.read_bytes()).hexdigest()}
        self.write_manifest(m)
        with self.assertRaisesRegex(ValueError,"independent reconstruction"):
            self.check()

    def test_rehashed_forged_history_cannot_pass_reconstruction(self):
        path=self.candidate/"ledger.sqlite"
        with sqlite3.connect(path) as db:
            db.execute("UPDATE events SET payload='forged' WHERE seq=1")
            db.commit()
            head=Ledger.state_digest(db)
        self.write_manifest({**self.manifest,"candidate_head":head,
                             "candidate_sha256":hashlib.sha256(path.read_bytes()).hexdigest()})
        with self.assertRaisesRegex(ValueError,"independent reconstruction"):
            self.check()

    def test_mutated_source_cannot_match_signed_predecessor(self):
        with sqlite3.connect(self.source) as db:
            db.execute("UPDATE events SET payload='new' WHERE seq=1")
            db.commit()
        with self.assertRaisesRegex(ValueError,"witness predecessor"):
            self.check()

    def test_missing_manifest_and_extra_sidecar_block(self):
        path=self.candidate/"MANIFEST.json"
        data=path.read_bytes();path.unlink()
        with self.assertRaisesRegex(ValueError,"complete standalone"):
            self.check()
        path.write_bytes(data);path.chmod(0o600)
        (self.candidate/"ledger.sqlite-wal").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError,"complete standalone"):
            self.check()

    def test_rechecks_freshness_after_slow_reconstruction(self):
        import scripts.dr_reset_ledger_cutover_preflight as target
        real=target.verify_ledger_status
        calls=[]
        def expire(*a,**k):
            calls.append(1)
            if len(calls)==2:
                k["now"]=self.receipt["body"]["observed_at"]+31
            return real(*a,**k)
        with patch.object(target,"verify_ledger_status",expire):
            with self.assertRaisesRegex(ValueError,"stale"):
                self.check()
        self.assertEqual(len(calls),2)

    def test_candidate_changed_during_reconstruction_blocks(self):
        import scripts.dr_reset_ledger_cutover_preflight as target
        real=target.prepare
        def mutate(*a,**kw):
            result=real(*a,**kw)
            with (self.candidate/"ledger.sqlite").open("ab") as fh:
                fh.write(b"changed during verify")
            return result
        with patch.object(target,"prepare",mutate):
            with self.assertRaisesRegex(ValueError,"snapshot changed"):
                self.check()

    def test_crash_wal_snapshot_preflight_keeps_original_bytes(self):
        source=self.root/"wal-v2.sqlite"
        head_file=self.root/"wal-head"
        pid=os.fork()
        if pid==0:
            os.umask(0o077)
            head,conn=make_old(source,wal=True)
            head_file.write_text(head)
            os._exit(0)
        self.assertEqual(os.waitpid(pid,0)[1],0)
        head=head_file.read_text()
        before=byteset(source)
        self.assertIn("-wal",before)
        self.assertEqual(int.from_bytes(before[""][60:64],"big"),0)
        cand=self.root/"wal-candidate"
        out=prepare(source,cand,expected_store=STORE,expected_head=head)
        archive=FixtureAnchor(self.root/"wal-witness.sqlite")
        archive.bootstrap(STORE,head)
        grant=self.sign("owner","witness-fixture-grant",{"store":STORE,"issuer":"issuer",
                        "permit":"p","permit_digest":"d"*64,"expires":2**40})
        service=WitnessService(archive,STORE,self.principals,self.uids,os.getuid()+3,
                               "witness",self.keys["witness"],[grant])
        receipt=service._ledger_status(self.request,os.getuid())
        verified=preflight(source,cand,store=STORE,principals=self.principals,witness="witness",
                           request=self.request,receipt=receipt,expected_challenge=CHALLENGE)
        self.assertEqual(verified["candidate_head"],out["candidate_head"])
        self.assertEqual(archive.head_status(STORE),{"head":head,"pending":None})
        self.assertEqual(byteset(source),before)

    def test_cli_entrypoint_reference_only(self):
        if os.getuid()==0:
            self.skipTest("CLI registry requires nonroot owner")
        cfg={"mode":"B5_ISOLATED_FIXTURE","store":STORE,"kernel_uid":os.getuid()+3,
             "witness":"witness","principals":{r:{"role":p.role,"uid":self.uids[r],"key":p.key.hex()}
                                                 for r,p in self.principals.items()}}
        config=self.root/"config.json";config.write_text(json.dumps(cfg));config.chmod(0o600)
        p=subprocess.run([sys.executable,"-m","scripts.dr_reset_ledger_cutover_preflight",
                          "--config",str(config),"--offline-snapshot",str(self.source),
                          "--candidate",str(self.candidate),"--expected-challenge",CHALLENGE],
                         input=json.dumps({"request":self.request,"receipt":self.receipt}),
                         env={"PATH":os.environ["PATH"],"PYTHONDONTWRITEBYTECODE":"1"},
                         capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)["authority"],"NONE")


if __name__=="__main__":
    unittest.main()
