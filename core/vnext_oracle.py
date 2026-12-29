"""Independent model-free black-box verifier for explicitly registered fixtures.

Unknown code is never executed. Actual arbitrary-code isolation, external
trusted suite storage, and production oracle key custody are B5 gates.
"""
import json
from pathlib import Path
import subprocess
import sqlite3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sys
import tempfile
from core.vnext_oracle_contract import artifact_tree,hash_bytes,hash_json,validate_suite,check_decision
from core.vnext_authority import VERSION,canonical
from core import vnext_horde_contract as horde


def runner_manifest():
    python=Path(sys.executable).resolve()
    return {"version":"fixture-blackbox-v1","scope":"registered-fixtures-only",
            "python_sha256":hash_bytes(python.read_bytes()),"python_version":sys.version,
            "command":["python","-I","-S","candidate.py"],
            "environment":{"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":"<temporary>"},
            "timeout_ms":2000}


class ArtifactOracle:
    def __init__(self,fixture_trees,suite,oracle,key,*,receiver_db,receiver,receiver_key):
        self._allow=frozenset(fixture_trees)
        # Freeze trusted test inventory. It does not come from candidate output.
        validate_suite(suite)
        self._suite=json.loads(canonical(suite))
        self._runner=runner_manifest()
        self._oracle=oracle
        self._key=key
        self._receiver_db=Path(receiver_db).resolve()
        self._receiver=receiver
        self._receiver_key=Ed25519PublicKey.from_public_bytes(receiver_key)

    def _observe_receiver(self,effect,operation,data):
        """Independent read-only fixture evidence, never use a caller PASS."""
        with sqlite3.connect(self._receiver_db.as_uri()+"?mode=ro",uri=True) as db:
            row=db.execute("SELECT submission,receipt FROM applied WHERE operation=?",(operation,)).fetchone()
            actual_artifact=None;raw_horde=None
            if row is not None and "proposal" in json.loads(row[1])["body"]:
                actual_artifact=db.execute("SELECT data,proof FROM proposal_artifacts WHERE operation=?",(operation,)).fetchone()
                if json.loads(row[0]).get("capability")==horde.CAPABILITY:
                    raw_horde=db.execute("SELECT response FROM horde_attempts WHERE operation=? AND state='OBSERVED'",(operation,)).fetchone()
        if row is None:
            raise ValueError("receiver evidence missing")
        sub,receipt=map(json.loads,row)
        if (sub["effect"],sub["operation"],sub["receiver"])!=(effect,operation,self._receiver):
            raise ValueError("receiver evidence identity")
        body=receipt["body"]
        facts={"operation":operation,"submission":sub}
        if "proposal" in body:
            if actual_artifact is None or actual_artifact[0]!=data or json.loads(actual_artifact[1])!=body["proposal"]:
                raise ValueError("actual proposal artifact mismatch")
            if artifact_tree(data)!=body["proposal"]["candidate_tree"]:
                raise ValueError("proposal tree mismatch")
            if sub.get("capability")==horde.CAPABILITY and (raw_horde is None or
                    horde.check_response(raw_horde[0])!=(data,body["proposal"])):
                raise ValueError("Horde raw response evidence differs")
            facts["proposal"]=body["proposal"]
        evidence=hash_json(facts)
        if (receipt["signer"],receipt["kind"],body["store"],body["effect"],body["operation"],
            body["submission"],body["receiver_instance"],body["evidence"],body["outcome"])!=(
                self._receiver,"receipt",sub["store"],effect,operation,hash_json(sub),sub["receiver_instance"],evidence,"OBSERVED_SUCCESS"):
            raise ValueError("receiver evidence mismatch")
        payload={"version":VERSION,"signer":self._receiver,"kind":"receipt","body":body}
        self._receiver_key.verify(bytes.fromhex(receipt["signature"]),canonical(payload).encode())
        return hash_json(receipt),evidence

    def verify(self,data,*,expected_tree,effect,operation):
        if type(data) is not bytes or not 0<len(data)<=16384:
            raise ValueError("invalid fixture artifact")
        tree=artifact_tree(data)
        if tree!=expected_tree or tree not in self._allow:
            raise ValueError("unregistered or mismatched exact artifact tree")
        if runner_manifest()!=self._runner:
            raise ValueError("runner identity changed")
        receipt,evidence=self._observe_receiver(effect,operation,data)
        results=[]
        # The registered fixtures are known, bounded, synthetic source only;
        # never extend the allowlist from a candidate-supplied manifest.
        with tempfile.TemporaryDirectory(prefix="aios-oracle-fixture-") as directory:
            candidate=Path(directory)/"candidate.py"
            candidate.write_bytes(data)
            candidate.chmod(0o400)
            for case in self._suite["cases"]:
                if artifact_tree(candidate.read_bytes())!=tree:
                    raise ValueError("snapshot changed before test")
                try:
                    run=subprocess.run([sys.executable,"-I","-S",str(candidate)],
                        input=case["input"].encode(),capture_output=True,timeout=2,cwd=directory,
                        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":directory})
                    result={"id":case["id"],"exit":run.returncode,
                            "stdout":hash_bytes(run.stdout),"stderr":hash_bytes(run.stderr),
                            "status":"COMPLETED"}
                except subprocess.TimeoutExpired:
                    result={"id":case["id"],"exit":None,"stdout":None,"stderr":None,"status":"TIMEOUT"}
                if artifact_tree(candidate.read_bytes())!=tree:
                    raise ValueError("snapshot changed during test")
                results.append(result)
        if self._observe_receiver(effect,operation,data)!=(receipt,evidence):
            raise ValueError("receiver evidence changed during verification")
        passed=all(r["status"]=="COMPLETED" and r["exit"]==0 and r["stdout"]==case["expected"]
                   for r,case in zip(results,self._suite["cases"]))
        body={"effect":effect,"receipt":receipt,"evidence":evidence,
              "tree":tree,"suite":self._suite,"runner":self._runner,"results":results,
              "result":"PASS" if passed else "FAIL"}
        check_decision(body,tree,hash_json(self._suite),hash_json(self._runner))
        payload={"version":VERSION,"signer":self._oracle,"kind":"artifact-decision","body":body}
        return {"signer":self._oracle,"kind":"artifact-decision","body":body,
                "signature":self._key.sign(canonical(payload).encode()).hex()}
