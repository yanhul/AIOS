"""Read-only, challenge-bound ledger status authority regression."""
import copy
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from core.vnext_anchor import FixtureAnchor, AnchorDenied
from core.vnext_authority import Principal, VERSION, canonical, digest
from core.vnext_witness_ipc import (WitnessService, verify_ledger_status,
                                   LEDGER_STATUS_REQUEST, LEDGER_STATUS_RECEIPT)
from scripts.dr_reset_operator import invoke

STORE="a"*64
PRE="b"*64
POST="c"*64


class WitnessLedgerStatus(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.anchor=FixtureAnchor(Path(temp.name)/"anchor.sqlite")
        self.anchor.bootstrap(STORE, PRE)
        roles=("owner","issuer","witness","worker","witness2")
        self.keys={r:Ed25519PrivateKey.generate() for r in roles}
        self.principals={r:Principal("witness" if r=="witness2" else r,
                                    k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
                         for r,k in self.keys.items()}
        self.uids={r:1000+i for i,r in enumerate(roles)}
        self.kernel_uid=2000
        grant=self.sign("owner","witness-fixture-grant",
                        {"store":STORE,"issuer":"issuer","permit":"p","permit_digest":"d"*64,"expires":2**40})
        self.service=WitnessService(self.anchor,STORE,self.principals,self.uids,self.kernel_uid,
                                    "witness",self.keys["witness"],[grant])
        self.request=self.sign("owner",LEDGER_STATUS_REQUEST,{"store":STORE,"challenge":"e"*64})
        self.cfg={"store":STORE,"kernel_uid":self.kernel_uid,"witness":"witness","witness_socket":"/fixture/w",
                  "principals":{r:{"role":p.role,"uid":self.uids[r],"key":p.key.hex()} for r,p in self.principals.items()}}

    def sign(self,role,kind,body):
        payload={"version":VERSION,"signer":role,"kind":kind,"body":body}
        return {k:v for k,v in payload.items() if k!="version"}|{"signature":self.keys[role].sign(canonical(payload).encode()).hex()}

    def status(self,query=None,uid=None):
        return self.service._ledger_status(query or self.request, self.uids["owner"] if uid is None else uid)

    def verify(self,reply,query=None,now=None):
        return verify_ledger_status(self.principals, query or self.request,reply,"witness",now=now)

    def facts(self):
        with sqlite3.connect(self.anchor.filename) as db:
            return tuple(db.execute("SELECT * FROM "+table).fetchall() for table in
                         ("stores","history","negative","receivers","receiver_enrollments","graph_stops","receiver_ops"))

    def test_committed_observation_no_authority_or_state_change(self):
        before=self.facts()
        b=self.verify(self.status())
        self.assertEqual((b["head"],b["pending"],b["authority"]),(PRE,None,"NONE"))
        self.assertEqual(b["request"],digest(self.request))
        self.assertEqual(self.facts(),before)

    def test_pending_read_does_not_resolve_or_reissue(self):
        self.anchor.reserve(STORE,PRE,POST)
        before=self.facts()
        b=self.verify(self.status())
        self.assertEqual((b["head"],b["pending"]),(PRE,POST))
        self.assertEqual(self.facts(),before)
        with self.assertRaises(AnchorDenied):
            self.anchor.verify(STORE,PRE)

    def test_owner_signature_and_exact_peer_required(self):
        for uid in (self.uids["worker"],self.kernel_uid,self.uids["witness"]):
            with self.assertRaises(AnchorDenied):
                self.status(uid=uid)
        with self.assertRaises(AnchorDenied):
            self.status(self.sign("worker",LEDGER_STATUS_REQUEST,self.request["body"]),self.uids["worker"])
        bad=copy.deepcopy(self.request)
        bad["signature"]="0"*128
        with self.assertRaises(AnchorDenied):
            self.status(bad)

    def test_store_challenge_and_exact_fields(self):
        for body in ({"store":"f"*64,"challenge":"e"*64},
                     {"store":STORE,"challenge":"short"},
                     {**self.request["body"],"head":PRE}):
            with self.assertRaises(ValueError):
                self.status(self.sign("owner",LEDGER_STATUS_REQUEST,body))

    def test_wrong_challenge_reply_and_wrong_witness_are_rejected(self):
        reply=self.status()
        q2=self.sign("owner",LEDGER_STATUS_REQUEST,{"store":STORE,"challenge":"f"*64})
        with self.assertRaises(AnchorDenied):
            self.verify(reply,q2)
        wrong=self.sign("witness2",LEDGER_STATUS_RECEIPT,reply["body"])
        with self.assertRaises(AnchorDenied):
            self.verify(wrong)

    def test_tampering_stale_future_and_authority_claim_denied(self):
        reply=self.status()
        body=reply["body"]
        now=body["observed_at"]
        for forged in ({**body,"authority":"GO"},{**body,"pending":PRE},
                       {**body,"observed_at":now-31},{**body,"observed_at":now+1},
                       {**body,"request":"0"*64}):
            with self.assertRaises(ValueError):
                self.verify(self.sign("witness",LEDGER_STATUS_RECEIPT,forged),now=now)
        bad=copy.deepcopy(reply);bad["body"]["head"]=POST
        with self.assertRaises(AnchorDenied):
            self.verify(bad,now=now)

    def test_operator_unavailable_witness_does_not_fallback(self):
        with patch("scripts.dr_reset_operator.os.getuid",return_value=self.uids["owner"]), \
             patch("scripts.dr_reset_operator.request",side_effect=OSError("unavailable")) as call:
            with self.assertRaises(OSError):
                invoke(self.cfg,"ledger-witness-status",self.request)
            self.assertEqual(call.call_count,1)
            self.assertEqual(call.call_args.args[0],"/fixture/w")

    def test_operator_checks_signed_reply_not_just_ok(self):
        valid=self.status()
        with patch("scripts.dr_reset_operator.os.getuid",return_value=self.uids["owner"]), \
             patch("scripts.dr_reset_operator.request",return_value={"ok":True,"value":valid}) as call:
            out=invoke(self.cfg,"ledger-witness-status",self.request)
            self.assertEqual(out["value"],valid)
            self.assertEqual(call.call_count,1)
            self.assertEqual(call.call_args.args,("/fixture/w",self.uids["witness"],
                             {"op":"ledger-status","args":[self.request]}))
            forged=copy.deepcopy(valid)
            forged["body"]["head"]=POST
            call.return_value={"ok":True,"value":forged}
            with self.assertRaises(AnchorDenied):invoke(self.cfg,"ledger-witness-status",self.request)


if __name__=="__main__":
    unittest.main()
