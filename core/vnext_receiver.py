"""L2 cooperative *fixture* receiver; a different DB is the effect target.

This is a test-only trusted receiver with its own key and unique operation
identity, not an arbitrary external API or a production sandbox.
"""
from pathlib import Path
import json
import os
import sqlite3
import secrets
import stat
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,canonical,digest


class FixtureReceiver:
    def __init__(self,kernel,filename,receiver,key,*,provision=False):
        self.kernel=kernel
        self.filename=Path(filename)
        self.receiver=receiver
        self.key=key
        principal=kernel.principals.get(receiver)
        if principal is None or principal.role!="receiver" or key.public_key().public_bytes(
                Encoding.Raw,PublicFormat.Raw)!=principal.key:
            raise Denied("receiver key not registered")
        if kernel.anchor is None or self.filename.resolve() in (
                kernel.ledger.filename.resolve(),kernel.anchor.filename.resolve()):
            raise Denied("receiver must have a distinct effect store")
        fd=os.open(self.filename,os.O_RDWR|os.O_NOFOLLOW|(os.O_CREAT|os.O_EXCL if provision else 0),0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
                raise Denied("receiver requires private file")
        finally:
            os.close(fd)
        if any(os.path.samefile(self.filename,p) for p in
               (kernel.ledger.filename,kernel.anchor.filename)):
            raise Denied("receiver storage aliases authority")
        with sqlite3.connect(self.filename) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            if provision:
                db.execute("CREATE TABLE metadata(instance TEXT PRIMARY KEY)")
                db.execute("CREATE TABLE applied(operation TEXT PRIMARY KEY,submission TEXT NOT NULL,receipt TEXT NOT NULL)")
                self.instance=secrets.token_hex(32)
                db.execute("INSERT INTO metadata VALUES(?)",(self.instance,))
            else:
                rows=db.execute("SELECT instance FROM metadata").fetchall()
                if len(rows)!=1:
                    raise Denied("missing receiver instance")
                self.instance=rows[0][0]
        if provision:
            kernel.anchor.register_receiver(kernel.ledger.store_id,receiver,self.instance)
        elif kernel.anchor.receiver_identity(kernel.ledger.store_id,receiver)!=self.instance:
            raise Denied("receiver instance not registered")

    def _receipt(self,sub):
        body={"store":sub["store"],"effect":sub["effect"],"operation":sub["operation"],
              "submission":digest(sub),"receiver_instance":sub["receiver_instance"],"evidence":digest({"operation":sub["operation"],"submission":sub}),
              "outcome":"OBSERVED_SUCCESS"}
        payload={"version":VERSION,"signer":self.receiver,"kind":"receipt","body":body}
        return {"signer":self.receiver,"kind":"receipt","body":body,
                "signature":self.key.sign(canonical(payload).encode()).hex()}

    def send(self,envelope):
        # The gate holds local and independent negative-authority locks until
        # this separate receiver DB commits. Never trust caller-supplied grant
        # fields or an earlier SUBMITTING log as effect authorization.
        with self.kernel.cooperative_receiver_gate(envelope,self.receiver,self.instance) as (sub,deadline):
            db=sqlite3.connect(self.filename,isolation_level=None,timeout=15)
            try:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                old=db.execute("SELECT submission,receipt FROM applied WHERE operation=?",
                               (sub["operation"],)).fetchone()
                if old is None:
                    receipt=self._receipt(sub)
                    db.execute("INSERT INTO applied VALUES(?,?,?)",
                               (sub["operation"],canonical(sub),canonical(receipt)))
                else:
                    if old[0]!=canonical(sub):
                        raise Denied("operation collision")
                    receipt=json.loads(old[1])
                self.kernel.check_receiver_deadline(deadline)
                db.commit()
                return receipt
            except BaseException:
                db.rollback()
                raise
            finally:
                db.close()

    def lookup(self,operation):
        """Read-only fixture reconciliation, never executes or retries an effect."""
        with sqlite3.connect(f"file:{self.filename}?mode=ro",uri=True) as db:
            row=db.execute("SELECT receipt FROM applied WHERE operation=?",(operation,)).fetchone()
        return None if row is None else json.loads(row[0])
