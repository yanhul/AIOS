"""L6: DR-RESET B1 reference authorization, synthetic transactional effects only.

This is an in-process trusted-service reference API, NOT an OS security boundary.
No legacy adapter, raw shell, network provider or arbitrary callable is accepted.
"""
from dataclasses import dataclass
import hashlib
import json
import re
import secrets
import time
from types import MappingProxyType
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from core.vnext_ledger import Ledger

VERSION = "aios.dr-reset.v1"
CAPABILITY = "fixture.counter"
MANIFEST = hashlib.sha256(b"aios.dr-reset.v1:fixture.counter:transactional:zero-cost").hexdigest()
POLICY = hashlib.sha256(b"B1:only fixture.counter; one attempt; zero USD; no retries").hexdigest()
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")


class Denied(ValueError):
    """A denied or malformed request; no permission granted."""


def canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def digest(body):
    return hashlib.sha256(canonical(body).encode()).hexdigest()


def exact(body, keys):
    if type(body) is not dict or set(body) != set(keys.split()):
        raise Denied("unexpected or missing fields")


def identifier(value):
    if type(value) is not str or not ID.fullmatch(value):
        raise Denied("invalid identifier")


def hex_digest(value):
    if type(value) is not str or not HEX.fullmatch(value):
        raise Denied("invalid digest")


def integer(value, minimum=0):
    if type(value) is not int or not minimum <= value <= 2**53 - 1:
        raise Denied("invalid integer")


@dataclass(frozen=True)
class Principal:
    role: str
    key: bytes


class Kernel:
    """Trusted wiring supplies immutable key registry, clock and live witness.

    Public operations accept signed envelopes. The broker and oracle keys must
    never be held by workers. Fixture witnesses have a deliberately short
    synthetic freshness window. Production is not implemented.
    """
    def __init__(self, ledger: Ledger, principals, witness, *, clock=None,
                 fixture_freshness=5):
        self.ledger = ledger
        self.principals = MappingProxyType(dict(principals))
        roles = {"owner", "issuer", "worker", "broker", "oracle", "witness"}
        if not self.principals or {p.role for p in self.principals.values()} != roles:
            raise Denied("all six principal roles required")
        for name, p in self.principals.items():
            identifier(name)
            if type(p) is not Principal or type(p.key) is not bytes or len(p.key) != 32:
                raise Denied("invalid principal")
        if sum(p.role == "owner" for p in self.principals.values()) != 1:
            raise Denied("one service owner required")
        if len({p.key for p in self.principals.values()}) != len(self.principals):
            raise Denied("independent keys required")
        if type(fixture_freshness) is not int or not 1 <= fixture_freshness <= 30:
            raise Denied("invalid fixture freshness")
        self.witness = witness
        self.clock = clock or (lambda: int(time.time()))
        self.freshness = fixture_freshness

    def _signed(self, envelope, role, kind):
        exact(envelope, "signer kind body signature")
        if envelope["kind"] != kind:
            raise Denied("wrong signed message type")
        signer = envelope["signer"]
        identifier(signer)
        principal = self.principals.get(signer)
        if principal is None or principal.role != role:
            raise Denied("wrong principal role")
        signature = envelope["signature"]
        if type(signature) is not str or not re.fullmatch(r"[0-9a-f]{128}", signature):
            raise Denied("invalid signature encoding")
        payload = {"version": VERSION, "kind": kind, "signer": signer,
                   "body": envelope["body"]}
        try:
            encoded = canonical(payload).encode()
            if len(encoded) > 65536:
                raise Denied("oversize envelope")
            Ed25519PublicKey.from_public_bytes(principal.key).verify(
                bytes.fromhex(signature), encoded)
        except (InvalidSignature, TypeError, ValueError) as exc:
            raise Denied("invalid signature") from exc
        # Return a detached snapshot of precisely the bytes verified.
        return signer, json.loads(encoded)["body"]

    def _now(self):
        value = self.clock()
        integer(value)
        return value

    def _event(self, db, kind, subject, payload):
        self.ledger.append(db, kind, subject, canonical(payload))

    def register(self, envelope):
        owner, contract = self._signed(envelope, "owner", "contract")
        exact(contract, "version owner tenant project mission node worker issuer capability manifest policy target action source cost_usd max_attempts expires")
        if contract["owner"] != owner or contract["version"] != VERSION:
            raise Denied("contract identity")
        for key in ("tenant", "project", "mission", "node", "worker", "issuer", "target"):
            identifier(contract[key])
        for key in ("source", "manifest", "policy"):
            hex_digest(contract[key])
        for key in ("cost_usd", "max_attempts", "expires"):
            integer(contract[key])
        if (contract["capability"], contract["manifest"], contract["policy"],
            contract["action"], contract["cost_usd"], contract["max_attempts"]) != (
                CAPABILITY, MANIFEST, POLICY, "increment", 0, 1):
            raise Denied("unsupported capability / budget / action")
        if self.principals.get(contract["worker"], Principal("", b"")).role != "worker":
            raise Denied("unknown worker")
        if self.principals.get(contract["issuer"], Principal("", b"")).role != "issuer":
            raise Denied("unknown issuer")
        cd = digest(contract)
        with self.ledger.transaction() as db:
            if contract["expires"] <= self._now():
                raise Denied("expired contract")
            if not db.execute("SELECT 1 FROM contracts WHERE digest=?", (cd,)).fetchone():
                db.execute("INSERT INTO contracts VALUES(?,?)", (cd, canonical(contract)))
                self._event(db, "CONTRACT", cd, contract)
        return cd

    @staticmethod
    def effect_id(contract):
        return digest({key: contract[key] for key in
                       ("tenant", "project", "mission", "node", "capability", "target", "action")})

    def _load(self, db, cd):
        row = db.execute("SELECT body FROM contracts WHERE digest=?", (cd,)).fetchone()
        if row is None:
            raise Denied("unknown contract")
        return json.loads(row["body"])

    def _permit(self, envelope, contract, cd):
        issuer, p = self._signed(envelope, "issuer", "permit")
        exact(p, "id contract worker issuer_epoch permit_epoch expires")
        identifier(p["id"])
        for key in ("issuer_epoch", "permit_epoch", "expires"):
            integer(p[key], 1)
        if p["issuer_epoch"] != 1 or p["permit_epoch"] != 1:
            raise Denied("fixture supports only epoch 1")
        if (issuer != contract["issuer"] or p["contract"] != cd
            or p["worker"] != contract["worker"] or p["expires"] > contract["expires"]):
            raise Denied("permit binding")
        return p

    def _active(self, db, contract, permit):
        now = self._now()
        if min(contract["expires"], permit["expires"]) <= now:
            raise Denied("expired authority")
        issuer = contract["issuer"]
        if db.execute("SELECT 1 FROM revoked WHERE (domain='issuer' AND subject=?) OR (domain='permit' AND subject=?)",
                      (issuer, permit["id"])).fetchone():
            raise Denied("revoked")
        # W is configured at trusted wiring, never supplied by the caller.
        # Any witness error or stale / mismatched checkpoint fails closed.
        try:
            challenge = secrets.token_hex(32)
            result = self.witness(issuer, permit["id"], challenge)
        except Exception as exc:
            raise Denied("witness unavailable") from exc
        witness_signer, w = self._signed(result, "witness", "checkpoint")
        exact(w, "issuer permit issuer_epoch permit_epoch permit_digest status observed_at challenge")
        for key in ("issuer_epoch", "permit_epoch", "observed_at"):
            integer(w[key])
        if (w["issuer"], w["permit"], w["challenge"]) != (issuer, permit["id"], challenge):
            raise Denied("witness mismatch")
        # Negative authority is monotone. Do not require a fresh ACTIVE proof
        # to learn REVOKE, and commit this tombstone even when denying the send.
        if w["status"] in ("PERMIT_REVOKED", "ISSUER_REVOKED"):
            domain, subject = (("permit", permit["id"]) if w["status"] == "PERMIT_REVOKED"
                               else ("issuer", issuer))
            self._record_revoke(db, domain, subject, witness_signer)
            return Denied("witness revoked")
        if (w["issuer_epoch"], w["permit_epoch"], w["permit_digest"], w["status"]) != (
                permit["issuer_epoch"], permit["permit_epoch"], digest(permit), "ACTIVE"):
            raise Denied("witness mismatch or revoked")
        # Check again after receiving W; time spent waiting cannot extend authority.
        now = self._now()
        if not 0 <= now - w["observed_at"] <= self.freshness or min(
                contract["expires"], permit["expires"]) <= now:
            raise Denied("stale/future witness or expired authority")

    def claim(self, envelope, permit_envelope):
        worker, request = self._signed(envelope, "worker", "claim")
        exact(request, "contract effect")
        hex_digest(request["contract"])
        hex_digest(request["effect"])
        with self.ledger.transaction() as db:
            c = self._load(db, request["contract"])
            p = self._permit(permit_envelope, c, request["contract"])
            if worker != c["worker"] or request["effect"] != self.effect_id(c):
                raise Denied("worker/effect mismatch")
            denial = self._active(db, c, p)
            if denial is None:
                return self._claim_locked(db, request, worker, p)
        raise denial

    def _claim_locked(self, db, request, worker, p):
        existing = db.execute("SELECT * FROM effects WHERE id=?", (request["effect"],)).fetchone()
        if existing is not None:
            if (existing["contract"], existing["permit"], existing["worker"]) != (
                request["contract"], p["id"], worker):
                raise Denied("logical effect collision")
            prior = db.execute("SELECT digest FROM permits WHERE id=?", (p["id"],)).fetchone()
            if prior["digest"] != digest(p):
                raise Denied("permit collision")
            return existing["state"]
        prior = db.execute("SELECT digest FROM permits WHERE id=?", (p["id"],)).fetchone()
        if prior is not None and prior["digest"] != digest(p):
            raise Denied("permit collision")
        db.execute("INSERT OR IGNORE INTO permits VALUES(?,?,?)",
                   (p["id"], digest(p), canonical(p)))
        db.execute("INSERT INTO effects VALUES(?,?,?,?,'CLAIMED',NULL,NULL)",
                   (request["effect"], request["contract"], p["id"], worker))
        self._event(db, "CLAIMED", request["effect"], request)
        return "CLAIMED"

    def _record_revoke(self, db, domain, subject, actor):
        if db.execute("INSERT OR IGNORE INTO revoked VALUES(?,?)", (domain, subject)).rowcount:
            self._event(db, "REVOKED", subject, {"actor": actor, "domain": domain})
            if domain == "permit":
                rows = db.execute("SELECT id FROM effects WHERE state='CLAIMED' AND permit=?",
                                  (subject,)).fetchall()
            else:
                # Python parses the stored, validated immutable contracts; no
                # dependence on optional SQLite JSON extensions.
                rows = [row for row in db.execute(
                    "SELECT effects.id, contracts.body FROM effects JOIN contracts "
                    "ON effects.contract=contracts.digest WHERE effects.state='CLAIMED'")
                        if json.loads(row["body"])["issuer"] == subject]
            for row in rows:
                db.execute("UPDATE effects SET state='CANCELLED_BEFORE_SEND' WHERE id=?",
                           (row["id"],))
                self._event(db, "CANCELLED_BEFORE_SEND", row["id"],
                            {"domain": domain, "subject": subject})

    def revoke(self, envelope):
        # Both independent trusted negative sources can revoke. A worker cannot.
        exact(envelope, "signer kind body signature")
        identifier(envelope["signer"])
        role = self.principals.get(envelope["signer"], Principal("", b"")).role
        if role not in ("owner", "witness"):
            raise Denied("wrong principal role")
        actor, request = self._signed(envelope, role, "revoke")
        exact(request, "domain subject")
        domain, subject = request["domain"], request["subject"]
        identifier(subject)
        if domain not in ("permit", "issuer"):
            raise Denied("unknown revocation domain")
        with self.ledger.transaction() as db:
            self._record_revoke(db, domain, subject, actor)

    def _prepare_fixture_send(self, db, envelope):
        """Trusted broker transaction entry; no external provider dispatch."""
        broker, request = self._signed(envelope, "broker", "send")
        exact(request, "effect")
        effect = request["effect"]
        hex_digest(effect)
        row = db.execute("SELECT * FROM effects WHERE id=?", (effect,)).fetchone()
        if row is None:
            raise Denied("unknown effect")
        if row["state"] != "CLAIMED":
            return row, None, None
        c = self._load(db, row["contract"])
        p = json.loads(db.execute("SELECT body FROM permits WHERE id=?", (row["permit"],)).fetchone()["body"])
        denial = self._active(db, c, p)
        if denial is not None:
            return row, None, denial
        return row, {"version": VERSION, "effect": effect, "contract": row["contract"],
                     "permit": row["permit"], "worker": row["worker"], "broker": broker,
                     "capability": CAPABILITY, "manifest": MANIFEST,
                     "target": c["target"], "action": c["action"], "attempt": 1,
                     "cost_usd": 0}, None

    def dispatch_fixture(self, envelope):
        """Validate a broker request; atomic local fixture commit, never external send."""
        with self.ledger.transaction() as db:
            row, request, denial = self._prepare_fixture_send(db, envelope)
            if denial is None:
                if request is None:
                    return row["state"]
                receipt = {"request": request, "observed": "fixture.counter.inserted"}
                self.ledger.commit_fixture(db, row["id"], canonical(request), canonical(receipt))
                return "OBSERVED"
        # A witnessed negative transition has been committed, not rolled back.
        raise denial

    def finalize(self, envelope):
        oracle, decision = self._signed(envelope, "oracle", "decision")
        exact(decision, "effect receipt evidence result")
        for key in ("effect", "receipt", "evidence"):
            hex_digest(decision[key])
        if decision["result"] not in ("PASS", "FAIL"):
            raise Denied("nonterminal decision")
        with self.ledger.transaction() as db:
            row = db.execute("SELECT * FROM effects WHERE id=?", (decision["effect"],)).fetchone()
            if row is None or row["state"] not in ("OBSERVED", "TERMINAL"):
                raise Denied("missing observed effect")
            receipt = json.loads(row["receipt"])
            if decision["receipt"] != digest(receipt):
                raise Denied("receipt mismatch")
            actual = db.execute("SELECT request FROM fixture_sends WHERE effect=?",
                                (decision["effect"],)).fetchone()
            if actual is None or decision["evidence"] != digest(json.loads(actual["request"])):
                raise Denied("missing or mismatched fixture evidence")
            value = canonical({"oracle": oracle, **decision})
            if row["state"] == "TERMINAL":
                if value != row["decision"]:
                    raise Denied("conflicting terminal decision")
                return decision["result"]
            db.execute("UPDATE effects SET state='TERMINAL',decision=? WHERE id=?",
                       (value, decision["effect"]))
            self._event(db, "TERMINAL", decision["effect"], json.loads(value))
            return decision["result"]
