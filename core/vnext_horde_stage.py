"""L2 fixed public-only proposal; separate provider identity, one local launch.

Application-level reference, not an upstream acceptance/revocation fence.
Never pass private source or arbitrary prompts to volunteer inference workers.
"""
import sqlite3
import subprocess
import sys
from pathlib import Path
from core import vnext_horde_contract as cfg
from core.vnext_authority import Denied, VERSION, canonical, digest
from core.vnext_oracle_contract import artifact_tree
from core.vnext_receiver import FixtureReceiver

def validate_response(raw):
    try:return cfg.check_response(raw)
    except ValueError as exc:raise Denied(str(exc)) from exc

def launch_fixed():
    # Trusted operator source; no provider creds or worker inputs inherited.
    root=Path(__file__).resolve().parents[1]
    return subprocess.Popen([sys.executable,"-E","-s","-m","core.vnext_horde_http"],
          cwd=root,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

class HordeReceiver(FixtureReceiver):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        with sqlite3.connect(self.filename) as db:
            db.execute("CREATE TABLE IF NOT EXISTS horde_attempts(operation TEXT PRIMARY KEY,state TEXT NOT NULL,response BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS proposal_artifacts(operation TEXT PRIMARY KEY,data BLOB NOT NULL,proof TEXT NOT NULL)")

    def run(self,envelope,sub,*,launch=launch_fixed):
        if (sub.get("capability"),sub.get("manifest"),sub.get("receiver_instance"),sub.get("target"),
            sub.get("proposal_input"),sub.get("source"),sub.get("cost_usd"),sub.get("attempt"))!=(
            cfg.CAPABILITY,cfg.MANIFEST,self.instance,"candidate.py",artifact_tree(cfg.BEFORE),artifact_tree(cfg.AFTER),0,1):
            raise Denied("invalid fixed Horde submission")
        op=sub["operation"]
        with sqlite3.connect(self.filename) as db:
            if not db.execute("INSERT OR IGNORE INTO horde_attempts VALUES(?,'PREPARING',NULL)",(op,)).rowcount:
                raise Denied("Horde operation already attempted; no retry")
        proc=None
        try:
            with self.kernel.horde_proposal_gate(envelope,self.receiver,self.instance) as (actual,deadline):
                if actual!=sub:raise Denied("Horde submission rebound")
                self.kernel.check_receiver_deadline(deadline)
                with sqlite3.connect(self.filename) as db:
                    db.execute("UPDATE horde_attempts SET state='LAUNCH_UNKNOWN' WHERE operation=?",(op,))
                proc=launch()
            # No anchor/ledger locks held during network wait. Killing the
            # local child does NOT establish remote cancellation.
            try: raw,err=proc.communicate(timeout=75)
            except subprocess.TimeoutExpired as exc:
                proc.kill();proc.communicate()
                raise Denied("local API observation deadline; no retry") from exc
            if proc.returncode!=0:
                raise Denied("anonymous request not proven complete; no retry")
            data,proof=validate_response(raw)
            body={"store":sub["store"],"effect":sub["effect"],"operation":op,
                  "submission":digest(sub),"receiver_instance":self.instance,
                  "evidence":digest({"operation":op,"submission":sub,"proposal":proof}),
                  "outcome":"OBSERVED_SUCCESS","proposal":proof}
            payload={"version":VERSION,"signer":self.receiver,"kind":"receipt","body":body}
            receipt={"signer":self.receiver,"kind":"receipt","body":body,
                     "signature":self.key.sign(canonical(payload).encode()).hex()}
            with sqlite3.connect(self.filename) as db:
                db.execute("INSERT INTO applied VALUES(?,?,?)",(op,canonical(sub),canonical(receipt)))
                db.execute("INSERT INTO proposal_artifacts VALUES(?,?,?)",(op,data,canonical(proof)))
                db.execute("UPDATE horde_attempts SET state='OBSERVED',response=? WHERE operation=?",(raw,op))
            return receipt
        except BaseException:
            if proc is not None and proc.poll() is None:
                proc.kill();proc.communicate()
            with sqlite3.connect(self.filename) as db:
                db.execute("UPDATE horde_attempts SET state='UNKNOWN' WHERE operation=?",(op,))
            raise
