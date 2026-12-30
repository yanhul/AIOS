"""L6 independent *fixture* anchor journal, not a second AIOS effect ledger.

The reference journal keeps only commitment heads, one pending reservation and
negative authority facts; no missions, effects or terminal decisions. Deploying
it in an independent trust/rollback domain is a separate production gate.
"""
from contextlib import contextmanager
from pathlib import Path
import os
import json
import re
import sqlite3
import stat
from core.vnext_fence import transaction_lock


class AnchorDenied(ValueError):
    pass


def _digest(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}",value):
        raise AnchorDenied("invalid anchor digest")


class FixtureAnchor:
    def __init__(self, filename: Path):
        self.filename = Path(filename)
        fd=os.open(self.filename,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
                raise AnchorDenied("anchor requires private file")
        finally:
            os.close(fd)
        with self._transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS stores(store TEXT PRIMARY KEY,head TEXT NOT NULL,pending TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS history(store TEXT NOT NULL,head TEXT NOT NULL,PRIMARY KEY(store,head))")
            db.execute("CREATE TABLE IF NOT EXISTS negative(store TEXT NOT NULL,domain TEXT NOT NULL,subject TEXT NOT NULL,proof TEXT NOT NULL,PRIMARY KEY(store,domain,subject))")
            db.execute("CREATE TABLE IF NOT EXISTS receivers(store TEXT NOT NULL,receiver TEXT NOT NULL,instance TEXT NOT NULL,PRIMARY KEY(store,receiver))")
            db.execute("CREATE TABLE IF NOT EXISTS receiver_enrollments(store TEXT NOT NULL,receiver TEXT NOT NULL,instance TEXT NOT NULL,descriptor TEXT NOT NULL,owner_proof TEXT NOT NULL,PRIMARY KEY(store,receiver))")
            db.execute("CREATE TABLE IF NOT EXISTS graph_stops(store TEXT NOT NULL,graph TEXT NOT NULL,proof TEXT NOT NULL,PRIMARY KEY(store,graph))")
            db.execute("CREATE TABLE IF NOT EXISTS receiver_ops(store TEXT NOT NULL,operation TEXT NOT NULL,receiver TEXT NOT NULL,instance TEXT NOT NULL,submission TEXT NOT NULL,PRIMARY KEY(store,operation))")
            # One offline ledger cutover per store, bound at reserve time and immutable.
            db.execute("CREATE TABLE IF NOT EXISTS cutovers(store TEXT PRIMARY KEY,approval TEXT NOT NULL,identity TEXT NOT NULL,predecessor TEXT NOT NULL,new_head TEXT NOT NULL)")

    @contextmanager
    def _transaction(self,*,transferable=False):
        try:
            with transaction_lock(self.filename) as fence_fd:
                db=sqlite3.connect(self.filename,timeout=15,isolation_level=None)
                try:
                    db.execute("PRAGMA journal_mode=WAL")
                    db.execute("PRAGMA synchronous=FULL")
                    db.execute("BEGIN IMMEDIATE")
                    yield (db,fence_fd) if transferable else db
                    db.commit()
                except sqlite3.Error as exc:
                    db.rollback()
                    raise AnchorDenied("anchor storage unavailable") from exc
                except BaseException:
                    db.rollback()
                    raise
                finally:db.close()
        except (sqlite3.Error,OSError) as exc:
            raise AnchorDenied("anchor storage or fence unavailable") from exc

    def bootstrap(self,store,head):
        """Explicit trusted provisioning only; never invoked on kernel open."""
        _digest(store); _digest(head)
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM stores WHERE store=?",(store,)).fetchone():
                raise AnchorDenied("store already anchored; no rebootstrap")
            db.execute("INSERT INTO stores VALUES(?,?,NULL)",(store,head))
            db.execute("INSERT INTO history VALUES(?,?)",(store,head))

    @staticmethod
    def _get(db,store):
        row=db.execute("SELECT head,pending FROM stores WHERE store=?",(store,)).fetchone()
        if row is None:
            raise AnchorDenied("store never anchored")
        return row

    @staticmethod
    def _require_no_pending_cutover(db,store,pending):
        """A pending cutover is resolved only by finish_cutover with its exact binding."""
        if pending is not None and db.execute("SELECT 1 FROM cutovers WHERE store=? AND new_head=?",
                                              (store,pending)).fetchone():
            raise AnchorDenied("pending ledger cutover; only its exact cutover finish may resolve it")

    @staticmethod
    def _finish(db,store,head):
        db.execute("UPDATE stores SET head=?,pending=NULL WHERE store=?",(head,store))
        db.execute("INSERT OR IGNORE INTO history VALUES(?,?)",(store,head))

    def head_status(self,store):
        """Observe committed/pending digests without resolving either state."""
        _digest(store)
        with self._transaction() as db:
            head,pending=self._get(db,store)
            _digest(head)
            if pending is not None:
                _digest(pending)
                if pending==head:raise AnchorDenied("invalid pending head")
            return {"head":head,"pending":pending}

    def verify(self,store,local_head):
        """Automatic recovery only if exact prepared new state is present.

        Pending + old state is indistinguishable from rollback after commit;
        do not clear it and do not permit more effects.
        """
        _digest(store); _digest(local_head)
        with self._transaction() as db:
            head,pending=self._get(db,store)
            self._require_no_pending_cutover(db,store,pending)
            if pending is not None:
                if local_head!=pending:
                    raise AnchorDenied("ambiguous pending transition or rollback")
                self._finish(db,store,pending)
            elif local_head!=head:
                raise AnchorDenied("local state differs from independent head")

    def reserve(self,store,pre,post):
        for value in (store,pre,post): _digest(value)
        if pre==post:
            raise AnchorDenied("empty reservation")
        with self._transaction() as db:
            head,pending=self._get(db,store)
            if pending is not None or head!=pre:
                raise AnchorDenied("anchor predecessor conflict")
            if db.execute("SELECT 1 FROM history WHERE store=? AND head=?",(store,post)).fetchone():
                raise AnchorDenied("historical head reuse")
            db.execute("UPDATE stores SET pending=? WHERE store=?",(post,store))

    @contextmanager
    def fence(self,store,pre,post,admissions=()):
        """Hold the independent negative-writer lock through *local commit*.

        A reservation alone is not the effect point. A negative recorded before
        this lock is acquired must prevent the receiver transaction committing.
        The pending record already exists durably for crash recovery.
        """
        for value in (store,pre,post): _digest(value)
        with self._transaction() as db:
            head,pending=self._get(db,store)
            self._require_no_pending_cutover(db,store,pending)
            if head!=pre or pending!=post:
                raise AnchorDenied("anchor fence conflict")
            for admission in admissions:
                if len(admission)==2:issuer,permit=admission;graph=None
                elif len(admission)==3:issuer,permit,graph=admission
                else:raise AnchorDenied("invalid admission binding")
                self._require_graph_active(db,store,graph)
                if db.execute("SELECT 1 FROM negative WHERE store=? AND ((domain='issuer' AND subject=?) OR (domain='permit' AND subject=?))",
                              (store,issuer,permit)).fetchone():
                    raise AnchorDenied("revoked at independent commit fence")
            yield
            self._finish(db,store,post)

    def register_receiver(self,store,receiver,instance):
        """Explicit one-time trusted receiver provisioning, no replacement."""
        _digest(store);_digest(instance)
        with self._transaction() as db:
            self._get(db,store)
            if db.execute("SELECT 1 FROM receivers WHERE store=? AND receiver=?",(store,receiver)).fetchone():
                raise AnchorDenied("receiver already registered")
            db.execute("INSERT INTO receivers VALUES(?,?,?)",(store,receiver,instance))

    def enroll_receiver(self,store,receiver,instance,descriptor,owner_proof):
        """Atomic immutable identity plus exact verified endorsement envelopes.

        The independent witness authenticates both signatures before calling
        this trusted storage method. No legacy identity is silently upgraded.
        """
        _digest(store);_digest(instance)
        with self._transaction() as db:
            self._get(db,store)
            if db.execute("SELECT 1 FROM receivers WHERE store=? AND receiver=?",(store,receiver)).fetchone() or db.execute("SELECT 1 FROM receiver_enrollments WHERE store=? AND receiver=?",(store,receiver)).fetchone():
                raise AnchorDenied("receiver already registered; check status")
            db.execute("INSERT INTO receivers VALUES(?,?,?)",(store,receiver,instance))
            db.execute("INSERT INTO receiver_enrollments VALUES(?,?,?,?,?)",(store,receiver,instance,
                json.dumps(descriptor,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False),
                json.dumps(owner_proof,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)))

    def receiver_enrollment(self,store,receiver):
        with self._transaction() as db:
            self._get(db,store)
            identity=db.execute("SELECT instance FROM receivers WHERE store=? AND receiver=?",(store,receiver)).fetchone()
            proof=db.execute("SELECT instance,descriptor,owner_proof FROM receiver_enrollments WHERE store=? AND receiver=?",(store,receiver)).fetchone()
            if identity is None and proof is None:return None
            if identity is None or proof is None or identity[0]!=proof[0]:
                raise AnchorDenied("missing or mismatched receiver enrollment evidence")
            return {"instance":proof[0],"descriptor":json.loads(proof[1]),"owner":json.loads(proof[2])}

    def receiver_identity(self,store,receiver):
        with self._transaction() as db:
            self._get(db,store)
            row=db.execute("SELECT instance FROM receivers WHERE store=? AND receiver=?",(store,receiver)).fetchone()
            return None if row is None else row[0]

    def reserve_receiver(self,store,operation,receiver,instance,submission):
        """One-shot external admission marker, committed before effect.

        A marker without a receipt is ambiguous, not permission to try again.
        It is deliberately retained even if the receiver DB never commits.
        """
        for value in (store,operation,instance,submission): _digest(value)
        with self._transaction() as db:
            self._get(db,store)
            if db.execute("SELECT instance FROM receivers WHERE store=? AND receiver=?",(store,receiver)).fetchone()!=(instance,):
                raise AnchorDenied("receiver instance mismatch")
            if not db.execute("INSERT OR IGNORE INTO receiver_ops VALUES(?,?,?,?,?)",
                              (store,operation,receiver,instance,submission)).rowcount:
                raise AnchorDenied("operation already reserved; reconcile only")

    def receiver_reservation(self,store,operation,receiver,instance,submission):
        with self._transaction() as db:
            return db.execute("SELECT receiver,instance,submission FROM receiver_ops WHERE store=? AND operation=?",
                              (store,operation)).fetchone()==(receiver,instance,submission)

    @contextmanager
    def receiver_fence(self,store,local_head,issuer,permit,operation,receiver,instance,submission,graph=None,*,transferable=False):
        """Cooperative fixture receiver linearizes its commit against negatives."""
        _digest(store);_digest(local_head)
        with self._transaction(transferable=transferable) as resource:
            db,fd=resource if transferable else (resource,None)
            head,pending=self._get(db,store)
            if pending is not None or head!=local_head:
                raise AnchorDenied("receiver requires exact committed head")
            self._require_graph_active(db,store,graph)
            if db.execute("SELECT receiver,instance,submission FROM receiver_ops WHERE store=? AND operation=?",
                          (store,operation)).fetchone()!=(receiver,instance,submission):
                raise AnchorDenied("receiver reservation mismatch")
            if db.execute("SELECT 1 FROM negative WHERE store=? AND ((domain='issuer' AND subject=?) OR (domain='permit' AND subject=?))",
                          (store,issuer,permit)).fetchone():
                raise AnchorDenied("revoked at receiver")
            yield fd

    @staticmethod
    def _require_graph_active(db,store,graph):
        if graph is None:return
        _digest(graph)
        if db.execute("SELECT 1 FROM graph_stops WHERE store=? AND graph=?",(store,graph)).fetchone():
            raise AnchorDenied("mission stopped at independent fence")

    def record_graph_stop(self,store,graph,envelope):
        # Negative-only, monotonic. Witness's signed owner ingress validates
        # the exact store/graph. A STOP requires no live kernel or permit.
        _digest(store);_digest(graph)
        with self._transaction() as db:
            self._get(db,store)
            proof=json.dumps(envelope,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
            db.execute("INSERT OR IGNORE INTO graph_stops VALUES(?,?,?)",(store,graph,proof))
            return json.loads(db.execute("SELECT proof FROM graph_stops WHERE store=? AND graph=?",(store,graph)).fetchone()[0])

    def is_graph_stopped(self,store,graph):
        _digest(store);_digest(graph)
        with self._transaction() as db:
            self._get(db,store)
            return db.execute("SELECT 1 FROM graph_stops WHERE store=? AND graph=?",(store,graph)).fetchone() is not None

    def reserve_cutover(self,store,pre,post,approval,identity):
        """Compare-and-reserve pre->post AND persist the exact cutover binding,
        in ONE anchor transaction. Never clears, never resets, one per store."""
        for value in (store,pre,post,approval): _digest(value)
        if type(identity) is not str or not identity:
            raise AnchorDenied("cutover identity required")
        if pre==post:
            raise AnchorDenied("empty reservation")
        with self._transaction() as db:
            head,pending=self._get(db,store)
            if pending is not None or head!=pre:
                raise AnchorDenied("anchor predecessor conflict")
            if db.execute("SELECT 1 FROM history WHERE store=? AND head=?",(store,post)).fetchone():
                raise AnchorDenied("historical head reuse")
            if db.execute("SELECT 1 FROM cutovers WHERE store=?",(store,)).fetchone():
                raise AnchorDenied("ledger cutover already reserved for this store")
            db.execute("UPDATE stores SET pending=? WHERE store=?",(post,store))
            db.execute("INSERT INTO cutovers VALUES(?,?,?,?,?)",(store,approval,identity,pre,post))

    def cutover_reservation(self,store):
        """Observe the persisted cutover binding and W state; resolves nothing."""
        _digest(store)
        with self._transaction() as db:
            head,pending=self._get(db,store)
            row=db.execute("SELECT approval,identity,predecessor,new_head FROM cutovers WHERE store=?",(store,)).fetchone()
        if row is None:
            return None
        return {"approval":row[0],"identity":row[1],"predecessor":row[2],"new_head":row[3],
                "head":head,"pending":pending}

    def finish_cutover(self,store,approval,identity,post):
        """Finish only the exact reserved binding; idempotent after a lost ACK."""
        for value in (store,approval,post): _digest(value)
        with self._transaction() as db:
            row=db.execute("SELECT approval,identity,predecessor,new_head FROM cutovers WHERE store=?",(store,)).fetchone()
            if row is None or (row[0],row[1],row[3])!=(approval,identity,post):
                raise AnchorDenied("cutover binding differs from the reserved approval")
            head,pending=self._get(db,store)
            if (head,pending)==(row[2],post):
                self._finish(db,store,post); return "COMMITTED"
            if (head,pending)==(post,None):
                return "ALREADY_COMMITTED"
            raise AnchorDenied("W state is not the exact reserved cutover")

    def finish(self,store,post):
        for value in (store,post): _digest(value)
        with self._transaction() as db:
            _,pending=self._get(db,store)
            self._require_no_pending_cutover(db,store,pending)
            if pending==post:
                self._finish(db,store,post)
            elif not db.execute("SELECT 1 FROM history WHERE store=? AND head=?",(store,post)).fetchone():
                raise AnchorDenied("no matching reservation")
            # A peer already recovered/finalized this exact head: idempotent.
            # Never set current head back to a historical digest.

    def record_negative(self,store,domain,subject,envelope):
        if domain not in ("permit","issuer"):
            raise AnchorDenied("invalid negative domain")
        with self._transaction() as db:
            self._get(db,store)
            # Preserve the exact already-verified negative envelope; independent
            # signature trust enforcement across processes belongs to B5.
            proof=json.dumps(envelope,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
            db.execute("INSERT OR IGNORE INTO negative VALUES(?,?,?,?)",(store,domain,subject,proof))

    def is_negative(self,store,issuer,permit):
        with self._transaction() as db:
            self._get(db,store)
            return db.execute("SELECT 1 FROM negative WHERE store=? AND ((domain='issuer' AND subject=?) OR (domain='permit' AND subject=?))",
                              (store,issuer,permit)).fetchone() is not None
