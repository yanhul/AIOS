"""L6: DR-RESET B2 reference authorization, synthetic local/cooperative effects only.

This is an in-process trusted-service reference API, NOT an OS security boundary.
No legacy adapter, raw shell, network provider or arbitrary callable is accepted.
"""
from dataclasses import dataclass
from contextlib import contextmanager, ExitStack
import hashlib
import json
import re
import secrets
import time
from types import MappingProxyType
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from core.vnext_ledger import Ledger
from core.vnext_anchor import AnchorDenied
from core.vnext_oracle_contract import check_decision, artifact_tree, hash_json
from core import vnext_horde_contract as horde
from core import vnext_cf_admission as cf

VERSION = "aios.dr-reset.v2"
CAPABILITY = "fixture.counter"
MANIFEST = hashlib.sha256(b"aios.dr-reset.v2:fixture.counter:transactional:zero-cost").hexdigest()
COOPERATIVE_CAPABILITY = "fixture.cooperative-counter"
COOPERATIVE_MANIFEST = hashlib.sha256(b"aios.dr-reset.v2:fixture.cooperative-counter:receiver-fenced:zero-cost").hexdigest()
TIMON_CAPABILITY = "fixture.timon-proposal"
TIMON_MANIFEST = hashlib.sha256(b"aios.dr-reset.v2:timon:0a18594:opencode/deepseek-v4.1-flash-free:proposal-only").hexdigest()
POLICY = hashlib.sha256(b"B3:synthetic counters and staged Timon proposal only; one attempt; zero USD; no retries").hexdigest()
REPO_DOC_CAPABILITY = "pilot.timon-aios-doc"
REPO_DOC_MANIFEST = hashlib.sha256(b"B9:public AIOS single doc exact append; Timon pinned strict anonymous free; proposal only").hexdigest()
REPO_DOC_POLICY = hashlib.sha256(b"B9:one signed review plan one bounded public doc proposal; zero USD; no retries or publish").hexdigest()
REPO_DOC_PATH = "docs/dr-reset/B8-REPO-VERIFICATION.md"
REPO_DOC_TARGET = "B8-REPO-VERIFICATION.md"
REPO_DOC_NODE = "public-doc-edit"
REPO_CODE_CAPABILITY = "pilot.timon-aios-ipc"
REPO_CODE_MANIFEST = hashlib.sha256(b"B11:public AIOS IPC numeric overflow fix; strict anonymous free; proposal only").hexdigest()
REPO_CODE_POLICY = hashlib.sha256(b"B11:one signed code review plan; source is suite digest, not desired bytes; zero USD; no retry or publish").hexdigest()
REPO_CODE_PATH = "core/vnext_ipc.py"
REPO_CODE_TARGET = "vnext_ipc.py"
REPO_CODE_INPUT = "45dd3782297653598aad3c25b7c4f38447da1584d15184cc6b2e7186ef905bdd"
REPO_CODE_SUITE = "8393aafb48693fa2d5551255daade3c958ecae932a42c1290ad9342272a17592"
REPO_CODE_NODE = "public-ipc-fix"
REPO_PUBLIC_WRITER_CAPABILITY = "pilot.timon-public-code"
# L5 proof kind binding a public-writer operation to exactly one launch
# boundary. Committed and anchored BEFORE any grant (FD transfer or in-process
# fence) for EVERY mode; a different or repeated mode is refused.
LAUNCH_MODE = "public-launch-mode"
LAUNCH_MODES = ("native-exec", "local-cli", "in-process")
REPO_PUBLIC_WRITER_MANIFEST = hashlib.sha256(b"B13:signed public one-file code writer and scoped reproducible cache; proposal only").hexdigest()
REPO_PUBLIC_WRITER_POLICY = hashlib.sha256(b"B13:one plan one prompt one scoped source artifact and independent suite; zero USD; no retry or publish").hexdigest()
REPO_PUBLIC_WRITER_NODE = "public-code-edit"
REPO_WRITER_CAPABILITIES = (REPO_DOC_CAPABILITY, REPO_CODE_CAPABILITY, REPO_PUBLIC_WRITER_CAPABILITY)
# B30: explicitly versioned route manifest of the SAME public writer
# capability. The manifest is part of every submission/operation digest, so a
# legacy (anonymous OpenCode) operation can never become a Cloudflare one, and
# a Cloudflare one never matches the legacy route constants.
REPO_PUBLIC_WRITER_CF_MANIFEST = hashlib.sha256(b"B30:signed public one-file code writer; B29 Timon db09a2c Cloudflare Workers AI broker route; owner admission per operation; proposal only").hexdigest()
CF_SEND_EVENTS = ("CF_SEND_OPENED", "CF_SEND_ADMITTED", "CF_SEND_OUTCOME", "CF_SEND_DELIVERY")
# B32: the ONE anchored bridge session of a v2 (Timon B31 bridge) CF operation; never reissued.
CF_BRIDGE_SESSION = "CF_BRIDGE_SESSION"
CF_MISSION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")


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
                 fixture_freshness=5, anchor=None, cf_qualifications=cf.CF_QUALIFIED_ROUTES, cf_clock_ms=None,
                 cf_journal_observers=cf.CF_JOURNAL_OBSERVERS):
        self.ledger = ledger
        # B30: registered independently qualified CF route identities. Trusted
        # wiring only (like principals); EMPTY in this release => CF HOLD.
        try:
            self.cf_registry = cf.freeze_registry(cf_qualifications)
        except cf.CfDenied as exc:
            raise Denied(str(exc)) from exc
        self.cf_clock_ms = cf_clock_ms or (lambda: time.time_ns() // 1_000_000)
        # B32 R2: trusted Timon-journal observers (trusted wiring only; EMPTY in this release =>
        # every v2 mission receipt HOLDs).
        try:
            self.cf_observers = cf.freeze_observers(cf_journal_observers)
        except cf.CfDenied as exc:
            raise Denied(str(exc)) from exc
        self.anchor = anchor
        self.principals = MappingProxyType(dict(principals))
        roles = {"owner", "issuer", "worker", "broker", "oracle", "witness"}
        actual_roles={p.role for p in self.principals.values()}
        if not roles <= actual_roles <= roles|{"receiver"}:
            raise Denied("required principal roles missing or unsupported")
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
        roster={name:{"role":p.role,"key":p.key.hex()} for name,p in self.principals.items()}
        # B34 F1: the Kernel verifies signatures from exactly three trust domains: principals, CF evidence
        # sources and Timon-journal observers. Each signer identity (name AND key) must belong to exactly
        # one domain; otherwise a principal (receiver, worker, broker, ...) could sign "independent" evidence
        # or attestations for itself. Checked at EVERY boot, before any ledger access (first boot included).
        principal_keys={v["key"] for v in roster.values()}
        evidence={(e["evidence_source"],e["evidence_key"]) for e in self.cf_registry.values()}
        for name,key in evidence:
            if name in self.principals or key in principal_keys:
                raise Denied("CF evidence source name or key collides with a principal")
        # B32 R3: a trusted Timon-journal observer is a trust root for v2 mission receipts. Its key and
        # name must be disjoint from every principal and every registered evidence source.
        for name,key in self.cf_observers.items():
            if name in self.principals or key in principal_keys:
                raise Denied("journal observer name or key collides with a principal")
            if name in {n for n,_ in evidence} or key in {k for _,k in evidence}:
                raise Denied("journal observer name or key collides with an evidence source")
        # Anchored trust registry, fixed at the ledger's first boot; a reopen with any substituted, added,
        # removed, emptied or newly non-empty registry is refused (no implicit rotation or migration).
        # EMPTY CF registries keep the pre-B32/pre-B34 digests (non-CF and B30-unqualified ledgers unaffected).
        # B34 F2: a NON-EMPTY qualification registry is part of the trust root (it decides which evidence
        # source may vouch a CF provider send), so it is committed under its own domain-separated version.
        legacy_digest = digest(roster) if not self.cf_observers else digest(
            {"version":"aios.trust.cf-journal-observers.v1","principals":roster,"cf_journal_observers":dict(self.cf_observers)})
        if not self.cf_registry:
            self.trust_digest = legacy_digest
        else:
            self.trust_digest = digest({"version":"aios.trust.cf-registry.v1","principals":roster,
                                        "cf_journal_observers":dict(self.cf_observers),
                                        "cf_qualifications":cf.registry_trust_root(self.cf_registry)})

        def mismatch(stored):
            if self.cf_registry and stored==legacy_digest:
                # A ledger first booted by a Kernel that did not anchor its CF qualification registry
                # (pre-B34) or with an empty one: HOLD. No implicit adoption, migration, reset or history loss.
                return Denied("trust registry mismatch: ledger trust root does not anchor this CF qualification registry (HOLD)")
            return Denied("trust registry mismatch")
        # Existing authorities are bound to exact pinned role keys. Reopening
        # with a replacement key under the same identifier is not key rotation.
        with self.ledger.transaction() as db:
            row=db.execute("SELECT value FROM metadata WHERE name='trust_registry'").fetchone()
            if row is not None and row[0]!=self.trust_digest:
                raise mismatch(row[0])
        if row is None:
            with self._transaction() as db:
                current=db.execute("SELECT value FROM metadata WHERE name='trust_registry'").fetchone()
                if current is not None:
                    if current[0]!=self.trust_digest:
                        raise mismatch(current[0])
                else:
                    if db.execute("SELECT 1 FROM contracts").fetchone():
                        raise Denied("refuse to adopt existing authority")
                    db.execute("INSERT INTO metadata VALUES('trust_registry',?)",(self.trust_digest,))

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
        return signer, json.loads(encoded)["body"], {"signer": signer, "kind": kind, "body": json.loads(encoded)["body"], "signature": signature}

    @contextmanager
    def _transaction(self, *, negative=False, admissions=None, transferable=False):
        """L6 reserves an independent head and fences the actual L5 commit.

        Lock order: local ledger -> independent anchor. Direct trusted negatives
        release the independent journal lock before acquiring the local ledger.
        Never mistake reserve for send; hold the independent fence through the
        local commit. Pending + old state blocks; pending + exact new state
        can recover without executing the effect again.
        """
        committed = False
        anchored = self.anchor is not None
        admissions = [] if admissions is None else admissions
        try:
            with ExitStack() as fences:
                cm=self.ledger.transaction(transferable=True) if transferable else self.ledger.transaction()
                with cm as resource:
                    db,local_fd=resource if transferable else (resource,None)
                    if anchored:
                        pre = self.ledger.state_digest(db)
                        try:
                            self.anchor.verify(self.ledger.store_id, pre)
                        except (AnchorDenied, OSError) as exc:
                            if not negative:
                                raise Denied("independent anchor unavailable or divergent") from exc
                            anchored = False
                        seq = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
                    yield (db,local_fd) if transferable else db
                    if anchored:
                        candidate = self.ledger.state_digest(db)
                        if candidate != pre:
                            try:
                                self.anchor.reserve(self.ledger.store_id,pre,candidate)
                                fences.enter_context(self.anchor.fence(
                                    self.ledger.store_id,pre,candidate,
                                    [(issuer,permit,graph) for issuer,permit,_,graph in admissions]))
                            except (AnchorDenied, OSError) as exc:
                                kinds = {r[0] for r in db.execute("SELECT kind FROM events WHERE seq>?",(seq,))}
                                if admissions or not (kinds and kinds <= {"REVOKED","CANCELLED_BEFORE_SEND"}):
                                    raise Denied("anchor reservation or commit fence failed") from exc
                                # Negative-only local write may proceed even if
                                # anchor unavailable. Divergence blocks ACTIVE.
                    if any(self._now() >= deadline for _,_,deadline,_ in admissions):
                        raise Denied("authority expired at commit gate")
                # L5 has committed while any independent fence is still held.
                committed = True
        except (AnchorDenied,OSError) as exc:
            if committed:
                raise Denied("anchor finalization uncertain; reconcile") from exc
            raise Denied("anchor transaction failed") from exc

    def _proof(self,db,subject,kind,envelope):
        return self.ledger.record_proof(db,subject,kind,envelope)

    def _remember_negative(self,domain,subject,envelope):
        if self.anchor is not None:
            try:
                self.anchor.record_negative(self.ledger.store_id,domain,subject,envelope)
            except (AnchorDenied,OSError):
                # Local REVOKE remains immediately effective. An unavailable
                # independent store cannot authorize a fresh ACTIVE transition.
                pass

    def _now(self):
        value = self.clock()
        integer(value)
        return value

    def _event(self, db, kind, subject, payload):
        self.ledger.append(db, kind, subject, canonical(payload))

    def register(self, envelope):
        owner, contract, signed_contract = self._signed(envelope, "owner", "contract")
        exact(contract, "version store owner tenant project mission node worker issuer capability manifest policy receiver receiver_instance target action source proposal_input oracle_suite oracle_runner cost_usd max_attempts expires"+(" graph graph_node" if "graph" in contract or "graph_node" in contract else ""))
        if "graph" in contract:hex_digest(contract["graph"]);identifier(contract["graph_node"])
        if contract["owner"] != owner or contract["version"] != VERSION or contract["store"] != self.ledger.store_id:
            raise Denied("contract identity")
        for key in ("tenant", "project", "mission", "node", "worker", "issuer", "receiver", "target"):
            identifier(contract[key])
        for key in ("store","source", "manifest", "policy"):
            hex_digest(contract[key])
        if (contract["oracle_suite"] is None)!=(contract["oracle_runner"] is None):
            raise Denied("incomplete oracle binding")
        if contract["oracle_suite"] is not None:
            hex_digest(contract["oracle_suite"]);hex_digest(contract["oracle_runner"])
            if contract["capability"] not in (COOPERATIVE_CAPABILITY,TIMON_CAPABILITY,horde.CAPABILITY,*REPO_WRITER_CAPABILITIES):
                raise Denied("artifact oracle requires cooperative fixture")
        for key in ("cost_usd", "max_attempts", "expires"):
            integer(contract[key])
        if type(contract["capability"]) is not str:raise Denied("invalid capability")
        policy={REPO_DOC_CAPABILITY:REPO_DOC_POLICY, REPO_CODE_CAPABILITY:REPO_CODE_POLICY, REPO_PUBLIC_WRITER_CAPABILITY:REPO_PUBLIC_WRITER_POLICY,horde.CAPABILITY:horde.POLICY}.get(contract["capability"],POLICY)
        if (contract["policy"],contract["cost_usd"],contract["max_attempts"]) != (policy,0,1):
            raise Denied("unsupported policy / budget")
        if contract["capability"]==TIMON_CAPABILITY:
            if contract["action"]!="propose" or contract["target"]!="candidate.py" or contract["oracle_suite"] is None:
                raise Denied("Timon is a bounded synthetic proposal only")
            hex_digest(contract["proposal_input"])
        elif contract["capability"]==horde.CAPABILITY:
            if ("graph" not in contract or contract["graph_node"]!="writer" or
                (contract["tenant"],contract["project"],contract["node"],contract["target"],contract["action"],
                 contract["proposal_input"],contract["source"],contract["oracle_suite"])!=(
                    "public","horde-free-fixture","horde-fixture","candidate.py","propose",
                    artifact_tree(horde.BEFORE),artifact_tree(horde.AFTER),hash_json(horde.SUITE))):
                raise Denied("only graph-bound exact public Horde fixture")
        elif contract["capability"]==REPO_DOC_CAPABILITY:
            if (contract["action"],contract["target"],contract["node"])!=("propose",REPO_DOC_TARGET,REPO_DOC_NODE) or contract["oracle_suite"] is None:
                raise Denied("only bounded public AIOS doc pilot")
            hex_digest(contract["mission"]);hex_digest(contract["proposal_input"])
            if contract["proposal_input"]==contract["source"]:raise Denied("no changed doc proposal")
        elif contract["capability"]==REPO_CODE_CAPABILITY:
            if (contract["action"],contract["target"],contract["node"])!=("propose",REPO_CODE_TARGET,REPO_CODE_NODE) or contract["oracle_suite"] is None:
                raise Denied("only bounded public AIOS IPC pilot")
            hex_digest(contract["mission"]);hex_digest(contract["proposal_input"])
            if contract["source"]!=contract["oracle_suite"] or contract["source"]!=REPO_CODE_SUITE:raise Denied("code proposal must bind pinned acceptance suite")
            if contract["proposal_input"]!=REPO_CODE_INPUT:raise Denied("code pilot must bind the original public defect input")
        elif contract["capability"]==REPO_PUBLIC_WRITER_CAPABILITY:
            if (contract["action"],contract["target"],contract["node"])!=("propose","candidate.py",REPO_PUBLIC_WRITER_NODE) or contract["oracle_suite"] is None:
                raise Denied("only signed public code writer proposal")
            hex_digest(contract["mission"]);hex_digest(contract["proposal_input"])
            if contract["source"]!=contract["oracle_suite"]:raise Denied("writer source must bind owner suite")
        elif contract["action"]!="increment" or contract["proposal_input"] is not None:
            raise Denied("unsupported action")
        if contract["capability"] == CAPABILITY:
            if contract["manifest"]!=MANIFEST or contract["receiver"]!="local" or contract["receiver_instance"] is not None:
                raise Denied("unsupported local fixture manifest/receiver")
        elif contract["capability"] in (COOPERATIVE_CAPABILITY,TIMON_CAPABILITY,horde.CAPABILITY,*REPO_WRITER_CAPABILITIES):
            manifest={COOPERATIVE_CAPABILITY:COOPERATIVE_MANIFEST,TIMON_CAPABILITY:TIMON_MANIFEST,horde.CAPABILITY:horde.MANIFEST,
                      REPO_DOC_CAPABILITY:REPO_DOC_MANIFEST,REPO_CODE_CAPABILITY:REPO_CODE_MANIFEST,REPO_PUBLIC_WRITER_CAPABILITY:REPO_PUBLIC_WRITER_MANIFEST}[contract["capability"]]
            if contract["capability"]==REPO_PUBLIC_WRITER_CAPABILITY and contract["manifest"]==REPO_PUBLIC_WRITER_CF_MANIFEST:
                manifest=REPO_PUBLIC_WRITER_CF_MANIFEST  # route admitted separately per operation (B30)
            if self.anchor is None or contract["manifest"]!=manifest or self.principals.get(
                    contract["receiver"],Principal("",b"")).role!="receiver":
                raise Denied("cooperative fixture requires anchored registered receiver")
            hex_digest(contract["receiver_instance"])
            if self.anchor.receiver_identity(self.ledger.store_id,contract["receiver"])!=contract["receiver_instance"]:
                raise Denied("cooperative receiver instance is not provisioned")
        else:
            raise Denied("unsupported capability")
        if self.principals.get(contract["worker"], Principal("", b"")).role != "worker":
            raise Denied("unknown worker")
        if self.principals.get(contract["issuer"], Principal("", b"")).role != "issuer":
            raise Denied("unknown issuer")
        cd = digest(contract)
        with self._transaction() as db:
            if contract["expires"] <= self._now():
                raise Denied("expired contract")
            if contract["capability"] in REPO_WRITER_CAPABILITIES:
                from core import vnext_repo_review
                rec=vnext_repo_review._plan(self,db,contract["mission"]);plan=rec["plan"]
                if contract["capability"]==REPO_PUBLIC_WRITER_CAPABILITY:
                    if "writer" not in plan or plan["writer"]["input_sha256"]!=contract["proposal_input"]:raise Denied("missing or mismatched signed writer plan")
                    path=plan["scope"][0]["path"]
                else:
                    if "writer" in plan:raise Denied("wrong writer policy for legacy pilot")
                    path=REPO_DOC_PATH if contract["capability"]==REPO_DOC_CAPABILITY else REPO_CODE_PATH
                if (rec["owner"],plan["tenant"],plan["project"],plan["repo"],plan["scope"],plan["suite"],plan["runner"])!=(
                        owner,contract["tenant"],contract["project"],"yanhul/AIOS",
                        [{"path":path,"op":"modify"}],contract["oracle_suite"],contract["oracle_runner"]
                ) or plan["expires"]<contract["expires"]:
                    raise Denied("repo writer contract differs from exact owner review plan")
                # A plan cannot be rerouted to a new receiver, worker or
                # contract to gain an extra attempt. One anchored contract.
                prior=vnext_repo_review._event(db,"REPO_WRITER_CONTRACT",contract["mission"])
                if prior is not None and prior!={"contract":cd}:
                    raise Denied("review plan already bound to one writer contract")
                if prior is None:
                    if vnext_repo_review._observed(self,db,rec) is not None:
                        raise Denied("review plan already observed; no writer launch")
                    self._event(db,"REPO_WRITER_CONTRACT",contract["mission"],{"contract":cd})
            if "graph" in contract:
                from core import vnext_mission
                vnext_mission.validate_contract(self,db,contract,cd,bind=True)
            if not db.execute("SELECT 1 FROM contracts WHERE digest=?", (cd,)).fetchone():
                db.execute("INSERT INTO contracts VALUES(?,?)", (cd, canonical(contract)))
                self._proof(db,cd,"contract",signed_contract)
                self._event(db, "CONTRACT", cd, contract)
        return cd

    @staticmethod
    def effect_id(contract):
        return digest({key: contract[key] for key in
                       ("store","tenant", "project", "mission", "node", "capability", "receiver", "receiver_instance", "target", "action", *(("graph","graph_node") if "graph" in contract else ()))})

    def _load(self, db, cd):
        row = db.execute("SELECT body FROM contracts WHERE digest=?", (cd,)).fetchone()
        if row is None:
            raise Denied("unknown contract")
        return json.loads(row["body"])

    def _permit(self, envelope, contract, cd):
        issuer, p, signed_permit = self._signed(envelope, "issuer", "permit")
        exact(p, "id contract worker issuer_epoch permit_epoch expires")
        identifier(p["id"])
        for key in ("issuer_epoch", "permit_epoch", "expires"):
            integer(p[key], 1)
        if p["issuer_epoch"] != 1 or p["permit_epoch"] != 1:
            raise Denied("fixture supports only epoch 1")
        if (issuer != contract["issuer"] or p["contract"] != cd
            or p["worker"] != contract["worker"] or p["expires"] > contract["expires"]):
            raise Denied("permit binding")
        return p,signed_permit

    def _active(self, db, contract, permit, deadlines=None, *, persist=True):
        if "graph" in contract:
            from core import vnext_mission
            vnext_mission.require_ready(self,db,contract)
        now = self._now()
        if min(contract["expires"], permit["expires"]) <= now:
            raise Denied("expired authority")
        issuer = contract["issuer"]
        if self.anchor is not None:
            try:
                negative = self.anchor.is_negative(self.ledger.store_id,issuer,permit["id"])
            except (AnchorDenied,OSError) as exc:
                raise Denied("independent revocation journal unavailable") from exc
            if negative:
                raise Denied("independent revocation")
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
        witness_signer, w, signed_witness = self._signed(result, "witness", "checkpoint")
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
            self._remember_negative(domain,subject,signed_witness)
            self._proof(db,subject,"checkpoint",signed_witness)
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
        if persist:
            self._proof(db,permit["id"],"checkpoint",signed_witness)
        if deadlines is not None:
            deadlines.append(min(contract["expires"],permit["expires"],w["observed_at"]+self.freshness+1))

    def claim(self, envelope, permit_envelope):
        worker, request, signed_claim = self._signed(envelope, "worker", "claim")
        exact(request, "contract effect")
        hex_digest(request["contract"])
        hex_digest(request["effect"])
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            c = self._load(db, request["contract"])
            p,signed_permit = self._permit(permit_envelope, c, request["contract"])
            if worker != c["worker"] or request["effect"] != self.effect_id(c):
                raise Denied("worker/effect mismatch")
            deadlines=[]
            denial = self._active(db, c, p, deadlines)
            if denial is None:
                admissions.append((c["issuer"],p["id"],deadlines[0],c.get("graph")))
                if "graph" in c:
                    from core import vnext_mission
                    vnext_mission.reserve_domain(self,db,c)
                self._proof(db,p["id"],"permit",signed_permit)
                self._proof(db,request["effect"],"claim",signed_claim)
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
        db.execute("INSERT INTO effects(id,contract,permit,worker,state,receipt,decision) VALUES(?,?,?,?,'CLAIMED',NULL,NULL)",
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
        actor, request, signed_revoke = self._signed(envelope, role, "revoke")
        exact(request, "domain subject")
        domain, subject = request["domain"], request["subject"]
        identifier(subject)
        if domain not in ("permit", "issuer"):
            raise Denied("unknown revocation domain")
        self._remember_negative(domain,subject,signed_revoke)
        with self._transaction(negative=True) as db:
            self._proof(db,subject,"revoke",signed_revoke)
            self._record_revoke(db, domain, subject, actor)

    def effect_status(self, envelope):
        """Owner-only anchored snapshot; never an admission or cancellation grant."""
        owner, request, _ = self._signed(envelope, "owner", "effect-status")
        exact(request, "store contract effect")
        for key in ("store", "contract", "effect"):
            hex_digest(request[key])
        if request["store"] != self.ledger.store_id or self.anchor is None:
            raise Denied("status requires exact anchored store")
        with self._transaction() as db:
            contract = self._load(db, request["contract"])
            if contract["owner"] != owner or self.effect_id(contract) != request["effect"]:
                raise Denied("status scope mismatch")
            row = db.execute("SELECT * FROM effects WHERE id=?", (request["effect"],)).fetchone()
            result = {
                **request, "tenant": contract["tenant"], "project": contract["project"],
                "mission": contract["mission"], "node": contract["node"],
                "capability": contract["capability"], "state": "REGISTERED",
                "operation": None, "receipt": None, "decision": None, "result": None,
                "revocation": "NOT_EVALUATED", "cancellation": "NOT_CONFIRMED",
                "authority": "NONE",
            }
            if row is None:
                return result
            if row["contract"] != request["contract"]:
                raise Denied("status contract collision")
            # A negative may have reached W while the kernel was offline.
            # Do not turn a read into a local state transition or report an
            # unconfirmed provider-side cancellation.
            local_negative = db.execute(
                "SELECT 1 FROM revoked WHERE (domain='issuer' AND subject=?) OR "
                "(domain='permit' AND subject=?)", (contract["issuer"], row["permit"])
            ).fetchone() is not None
            try:
                independent_negative = self.anchor.is_negative(
                    self.ledger.store_id, contract["issuer"], row["permit"])
            except (AnchorDenied, OSError) as exc:
                raise Denied("independent revocation journal unavailable") from exc
            if type(independent_negative) is not bool:
                raise Denied("invalid independent revocation observation")
            result.update(
                state=row["state"],
                revocation="OBSERVED" if local_negative or independent_negative else "NOT_OBSERVED",
                cancellation="CONFIRMED_BEFORE_SEND" if row["state"] == "CANCELLED_BEFORE_SEND"
                             else "NOT_CONFIRMED",
            )
            if row["submission"] is not None:
                result["operation"] = json.loads(row["submission"])["operation"]
            if row["receipt"] is not None:
                result["receipt"] = digest(json.loads(row["receipt"]))
            if row["state"] == "TERMINAL":
                decision = json.loads(row["decision"])
                if decision["result"] not in ("PASS", "FAIL"):
                    raise Denied("invalid stored terminal decision")
                result.update(decision=digest(decision), result=decision["result"])
                if decision.get("reason")=="EXACT_OUTPUT_MISMATCH":
                    result["rejection"]="EXACT_OUTPUT_MISMATCH"
                    result["actual_sha256"]=decision["actual_sha256"]
                    result["expected_sha256"]=decision["expected_sha256"]
                elif decision.get("reason")=="EXTRA_WORKSPACE_ARTIFACT":
                    result.update(rejection=decision["reason"],actual_sha256=decision["actual_sha256"],
                                  suite_sha256=decision["suite_sha256"],cache_sha256=decision["cache_sha256"])
            return result

    def _prepare_fixture_send(self, db, envelope, admissions):
        """Trusted broker transaction entry; no external provider dispatch."""
        broker, request, signed_send = self._signed(envelope, "broker", "send")
        exact(request, "effect")
        effect = request["effect"]
        hex_digest(effect)
        row = db.execute("SELECT * FROM effects WHERE id=?", (effect,)).fetchone()
        if row is None:
            raise Denied("unknown effect")
        if row["state"] != "CLAIMED":
            return row, None, None
        c = self._load(db, row["contract"])
        if c["capability"]!=CAPABILITY:
            raise Denied("wrong broker capability")
        p = json.loads(db.execute("SELECT body FROM permits WHERE id=?", (row["permit"],)).fetchone()["body"])
        deadlines = []
        denial = self._active(db, c, p, deadlines)
        if denial is not None:
            return row, None, denial
        admissions.append((c["issuer"],p["id"],deadlines[0],c.get("graph")))
        self._proof(db,effect,"send",signed_send)
        return row, {"version": VERSION, "store":self.ledger.store_id,"effect": effect, "contract": row["contract"],
                     "permit": row["permit"], "worker": row["worker"], "broker": broker,
                     "capability": CAPABILITY, "manifest": MANIFEST,
                     "target": c["target"], "action": c["action"], "attempt": 1,
                     "cost_usd": 0}, None

    def dispatch_fixture(self, envelope):
        """Validate a broker request; atomic local fixture commit, never external send."""
        admissions = []
        with self._transaction(admissions=admissions) as db:
            row, request, denial = self._prepare_fixture_send(db, envelope, admissions)
            if denial is None:
                if request is None:
                    return row["state"]
                receipt = {"request": request, "observed": "fixture.counter.inserted"}
                self.ledger.commit_fixture(db, row["id"], canonical(request), canonical(receipt))
                return "OBSERVED"
        # A witnessed negative transition has been committed, not rolled back.
        raise denial

    def begin_cooperative(self,envelope):
        """Durably freeze the one operation; this is NOT provider execution."""
        broker,request,proof=self._signed(envelope,"broker","submit")
        exact(request,"effect")
        effect=request["effect"]; hex_digest(effect)
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(effect,)).fetchone()
            if row is None:
                raise Denied("unknown effect")
            c=self._load(db,row["contract"])
            if c["capability"] not in (COOPERATIVE_CAPABILITY,TIMON_CAPABILITY,horde.CAPABILITY,*REPO_WRITER_CAPABILITIES) or self.anchor is None:
                raise Denied("wrong cooperative capability")
            if row["state"]!="CLAIMED":
                # No new submission grant on resume/duplicate/lost response.
                return {"state":row["state"],"submission":None}
            p=json.loads(db.execute("SELECT body FROM permits WHERE id=?",(row["permit"],)).fetchone()["body"])
            deadlines=[]
            denial=self._active(db,c,p,deadlines)
            if denial is None:
                admissions.append((c["issuer"],p["id"],deadlines[0],c.get("graph")))
                submission={"version":VERSION,"store":self.ledger.store_id,"effect":effect,
                            "contract":row["contract"],"permit":p["id"],"permit_digest":digest(p),
                            "issuer":c["issuer"],"receiver":c["receiver"],"receiver_instance":c["receiver_instance"],"broker":broker,
                            "target":c["target"],"capability":c["capability"],
                            "manifest":c["manifest"],"attempt":1,"cost_usd":0}
                if c["capability"] in (TIMON_CAPABILITY,horde.CAPABILITY,*REPO_WRITER_CAPABILITIES):
                    submission.update(proposal_input=c["proposal_input"],source=c["source"])
                if c["capability"] in REPO_WRITER_CAPABILITIES:
                    submission["review_id"]=c["mission"]
                submission["operation"]=digest(submission)
                self._proof(db,effect,"submit",proof)
                db.execute("UPDATE effects SET state='SUBMITTING',submission=? WHERE id=?",
                           (canonical(submission),effect))
                self._event(db,"SUBMITTING",effect,submission)
                return {"state":"SUBMITTING","submission":submission}
        raise denial

    def _handoff_context(self,db,effect,operation,*,reserved_expected=False):
        row=db.execute("SELECT * FROM effects WHERE id=?",(effect,)).fetchone()
        if row is None or row["state"]!="SUBMITTING" or row["submission"] is None:
            raise Denied("no active frozen submission; reconcile only")
        sub=json.loads(row["submission"]);c=self._load(db,row["contract"])
        if (sub["effect"],sub["operation"],sub["store"],sub["contract"],sub["receiver"],sub["receiver_instance"])!=(
                effect,operation,self.ledger.store_id,row["contract"],c["receiver"],c["receiver_instance"]):
            raise Denied("handoff submission binding")
        if digest({k:v for k,v in sub.items() if k!="operation"})!=operation:
            raise Denied("handoff operation digest mismatch")
        if self.anchor is None or self.anchor.receiver_identity(self.ledger.store_id,sub["receiver"])!=sub["receiver_instance"]:
            raise Denied("handoff receiver not enrolled")
        reserved=self.anchor.receiver_reservation(self.ledger.store_id,operation,sub["receiver"],sub["receiver_instance"],digest(sub))
        if type(reserved) is not bool or (reserved_expected is not None and reserved is not reserved_expected):
            raise Denied("receiver reservation unavailable or reserved; reconcile only")
        if c["capability"] in REPO_WRITER_CAPABILITIES:
            from core import vnext_repo_review
            rec=vnext_repo_review._plan(self,db,c["mission"])
            if vnext_repo_review._observed(self,db,rec) is not None:
                raise Denied("review already observed; reconcile only")
        p=json.loads(db.execute("SELECT body FROM permits WHERE id=?",(row["permit"],)).fetchone()["body"])
        return sub,c,p

    def _retained_handoff(self,db,sub):
        row=db.execute("SELECT envelope FROM proofs WHERE subject=? AND kind='receiver-handoff'",
                       (sub["operation"],)).fetchall()
        if not row:return None
        if len(row)!=1:raise Denied("conflicting handoff proofs")
        env=json.loads(row[0]["envelope"])
        broker,b,signed=self._signed(env,"broker","receiver-handoff")
        if broker!=sub["broker"] or b!={"effect":sub["effect"],"operation":sub["operation"],"submission":digest(sub)}:
            raise Denied("stored handoff binding")
        return signed

    def prepare_receiver_handoff(self,envelope):
        """Broker records exact immutable proposal; never reserves or launches."""
        broker,b,signed=self._signed(envelope,"broker","receiver-handoff")
        exact(b,"effect operation submission")
        for v in b.values():hex_digest(v)
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            sub,c,p=self._handoff_context(db,b["effect"],b["operation"])
            if broker!=sub["broker"] or b["submission"]!=digest(sub):raise Denied("broker handoff binding")
            deadlines=[];denial=self._active(db,c,p,deadlines,persist=False)
            if denial is not None:raise denial
            prior=self._retained_handoff(db,sub)
            if prior is not None and prior!=signed:raise Denied("conflicting broker handoff")
            if prior is None:
                admissions.append((c["issuer"],p["id"],deadlines[0],c.get("graph")))
                proof=self._proof(db,sub["operation"],"receiver-handoff",signed)
                self._event(db,"RECEIVER_HANDOFF_PREPARED",sub["effect"],
                    {"operation":sub["operation"],"submission":digest(sub),"proof":proof})
            return {"operation":sub["operation"],"submission":digest(sub),"handoff_proof":digest(signed),
                    "status":"HANDOFF_PREPARED","authority":"NONE","provider_launch":"NOT_AUTHORIZED"}

    def read_receiver_handoff(self,envelope):
        receiver,b,_=self._signed(envelope,"receiver","receiver-handoff-read")
        exact(b,"store effect operation receiver_instance")
        for v in b.values():hex_digest(v)
        if b["store"]!=self.ledger.store_id:raise Denied("wrong handoff store")
        with self._transaction() as db:
            sub,c,p=self._handoff_context(db,b["effect"],b["operation"])
            if (receiver,b["receiver_instance"])!=(sub["receiver"],sub["receiver_instance"]):
                raise Denied("handoff receiver binding")
            deadlines=[];denial=self._active(db,c,p,deadlines,persist=False)
            if denial is not None:raise denial
            prior=self._retained_handoff(db,sub)
            if prior is None:raise Denied("broker handoff not prepared")
            return {"status":"HANDOFF_PREPARED","submission":sub,"broker_request":prior,
                    "handoff_proof":digest(prior),"authority":"NONE","provider_launch":"NOT_AUTHORIZED"}

    def cooperative_receiver_gate(self,envelope,receiver,instance):
        return self._receiver_gate(envelope,receiver,instance,COOPERATIVE_CAPABILITY)

    def stage_proposal_gate(self,envelope,receiver,instance):
        # Local authorization at CLI launch only. Timon does not provide a
        # cooperative AIOS epoch fence at actual remote model acceptance.
        # The capability is explicitly restricted to a synthetic proposal.
        return self._receiver_gate(envelope,receiver,instance,TIMON_CAPABILITY)

    def horde_proposal_gate(self,envelope,receiver,instance):
        # Local process-launch fence only, not remote API acceptance.
        return self._receiver_gate(envelope,receiver,instance,horde.CAPABILITY)

    def repo_doc_proposal_gate(self,envelope,receiver,instance):
        # Local launch fence, not a remote model acceptance guarantee.
        return self._receiver_gate(envelope,receiver,instance,REPO_DOC_CAPABILITY)

    def repo_code_proposal_gate(self,envelope,receiver,instance):
        return self._receiver_gate(envelope,receiver,instance,REPO_CODE_CAPABILITY)

    def repo_public_writer_gate(self,envelope,receiver,instance):
        return self._receiver_gate(envelope,receiver,instance,REPO_PUBLIC_WRITER_CAPABILITY)

    @contextmanager
    def _receiver_gate(self,envelope,receiver,instance,capability):
        """Synthetic same-host cooperative receiver admission, not an Internet API.

        Freeze the exact authoritative submission, freshly recheck W, and hold
        both local and independent negative-writer fences through receiver DB
        commit. No state transition or provider call is made by this method.
        """
        broker,request,signed=self._signed(envelope,"broker","receiver-send")
        exact(request,"effect operation")
        hex_digest(request["effect"]);hex_digest(request["operation"])
        if self.anchor is None:
            raise Denied("receiver needs independent anchor")
        try:
            mode=None
            if capability==REPO_PUBLIC_WRITER_CAPABILITY:
                mode=self._record_inprocess_mode(broker,request,signed,receiver,instance)
            with self._transaction() as db:
                head=self.ledger.state_digest(db)
                row=db.execute("SELECT * FROM effects WHERE id=?",(request["effect"],)).fetchone()
                if row is None or row["state"]!="SUBMITTING":
                    raise Denied("no active one-shot submission; reconcile only")
                c=self._load(db,row["contract"])
                submission=json.loads(row["submission"])
                if (c["capability"],c["receiver"],c["receiver_instance"],submission["operation"],submission["broker"])!=(
                        capability,receiver,instance,request["operation"],broker):
                    raise Denied("receiver submission binding")
                if capability in REPO_WRITER_CAPABILITIES:
                    from core import vnext_repo_review
                    rec=vnext_repo_review._plan(self,db,c["mission"])
                    if vnext_repo_review._observed(self,db,rec) is not None:
                        raise Denied("review already observed; no provider launch")
                if capability==REPO_PUBLIC_WRITER_CAPABILITY:
                    self._require_launch_mode(db,submission,"in-process",mode)
                p=json.loads(db.execute("SELECT body FROM permits WHERE id=?",(row["permit"],)).fetchone()["body"])
                deadlines=[]
                denial=self._active(db,c,p,deadlines,persist=False)
                if denial is None:
                    self.anchor.reserve_receiver(self.ledger.store_id,submission["operation"],
                                                 receiver,instance,digest(submission))
                    with self.anchor.receiver_fence(self.ledger.store_id,head,c["issuer"],p["id"],
                                                    submission["operation"],receiver,instance,digest(submission),c.get("graph")):
                        self.check_receiver_deadline(deadlines[0])
                        yield submission,deadlines[0]
            if denial is not None:
                raise denial
        except (AnchorDenied,OSError) as exc:
            raise Denied("receiver fence unavailable or revoked") from exc

    @contextmanager
    def cooperative_transfer_gate(self,envelope):
        """Local counter only: separate receiver owns both exclusion FDs."""
        with self._transfer_gate(envelope,"receiver-execute-local",COOPERATIVE_CAPABILITY) as grant:
            yield grant

    @contextmanager
    def timon_transfer_gate(self,envelope,review,*,native=False):
        """Explicit operator-pinned public proposal. Strictly local start.

        Both boundaries first run a separate anchored admission transaction
        that rechecks handoff/review/graph/permit/W and records the exact
        launch mode (native-exec or local-cli). Only then does the transferable
        transaction reserve W and hand over the lock FDs; that transaction
        writes nothing to L5 because it commits only after the recipient
        releases the descriptors. After a crash anywhere past the mode record
        the operation keeps that mode, is never downgraded and never retried.
        """
        hex_digest(review)
        if type(native) is not bool:raise Denied("invalid launch boundary")
        kind="receiver-exec-public-timon" if native else "receiver-start-public-timon"
        mode="native-exec" if native else "local-cli"
        intent=self._record_public_launch_mode(envelope,kind,review,mode)
        with self._transfer_gate(envelope,kind,REPO_PUBLIC_WRITER_CAPABILITY,review,launch_mode=(mode,intent)) as grant:
            yield grant

    def _launch_mode(self,db,operation):
        rows=db.execute("SELECT digest,envelope FROM proofs WHERE subject=? AND kind=?",
                        (operation,LAUNCH_MODE)).fetchall()
        if not rows:return None
        if len(rows)!=1:raise Denied("conflicting launch modes")
        intent=json.loads(rows[0]["envelope"])
        if type(intent) is not dict or intent.get("mode") not in LAUNCH_MODES:raise Denied("unknown launch mode")
        return rows[0]["digest"],intent

    def _legacy_effect(self,db,effect):
        """Pre-binding era (before the v3 cutoff) operations are quarantined."""
        first=db.execute("SELECT min(seq) FROM events WHERE subject=?",(effect,)).fetchone()[0]
        return first is None or first<=self.ledger.launch_mode_cutoff(db)

    def _require_launch_mode(self,db,sub,mode,expected):
        current=self._launch_mode(db,sub["operation"])
        if (expected is None or current is None or current[0]!=expected or current[1]["mode"]!=mode
                or current[1]["submission"]!=digest(sub)):
            raise Denied("launch mode missing, different or not this admission")

    def _record_launch_mode(self,db,sub,mode,receiver,request_digest,review):
        if mode not in LAUNCH_MODES:raise Denied("unknown launch mode")
        if self._legacy_effect(db,sub["effect"]):
            raise Denied("pre-binding operation quarantined; reconcile history only")
        if self._launch_mode(db,sub["operation"]) is not None:
            raise Denied("launch mode already recorded; reconcile only, no retry or downgrade")
        if self.anchor.receiver_reservation(self.ledger.store_id,sub["operation"],sub["receiver"],
                                            sub["receiver_instance"],digest(sub)) is not False:
            raise Denied("reservation exists without launch mode; quarantined")
        intent={"mode":mode,"store":sub["store"],"effect":sub["effect"],"operation":sub["operation"],
                "submission":digest(sub),"receiver":receiver,"receiver_instance":sub["receiver_instance"],
                "review":review,"request":request_digest}
        proof=self._proof(db,sub["operation"],LAUNCH_MODE,intent)
        self._event(db,"LAUNCH_MODE_BOUND",sub["effect"],{"operation":sub["operation"],"mode":mode,"intent":proof})
        return proof

    def _public_launch_context(self,db,receiver,b,capability,review):
        sub,c,p=self._handoff_context(db,b["effect"],b["operation"])
        if (c["capability"],sub["receiver"],sub["receiver_instance"])!=(capability,receiver,b["receiver_instance"]):
            raise Denied("only the exact qualified receiver capability is allowed")
        if review is not None and (sub.get("review_id")!=review or "graph" not in c):
            raise Denied("public Timon requires pinned review and graph")
        signed=self._retained_handoff(db,sub)
        if signed is None or digest(signed)!=b["handoff_proof"]:raise Denied("receiver execution handoff binding")
        deadlines=[];denial=self._active(db,c,p,deadlines,persist=False)
        if denial is not None:raise denial
        return sub,c,p,deadlines[0]

    def _record_public_launch_mode(self,envelope,kind,review,mode):
        """Durable, anchored launch-mode admission. Never a launch grant."""
        receiver,b,signed=self._signed(envelope,"receiver",kind)
        exact(b,"store effect operation receiver_instance handoff_proof")
        for v in b.values():hex_digest(v)
        if b["store"]!=self.ledger.store_id or self.anchor is None:raise Denied("receiver execution store")
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            sub,c,p,deadline=self._public_launch_context(db,receiver,b,REPO_PUBLIC_WRITER_CAPABILITY,review)
            if self._is_cf(sub):
                if mode!="native-exec":raise Denied("CF route admits only the native-exec boundary")
                self._cf_valid(db,sub,c)
            proof=self._record_launch_mode(db,sub,mode,receiver,digest(signed),review)
            admissions.append((c["issuer"],p["id"],deadline,c.get("graph")))
        return proof

    def _record_inprocess_mode(self,broker,request,signed,receiver,instance):
        """Same discipline for the in-process public writer fence."""
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(request["effect"],)).fetchone()
            if row is None or row["state"]!="SUBMITTING":
                raise Denied("no active one-shot submission; reconcile only")
            c=self._load(db,row["contract"]);submission=json.loads(row["submission"])
            if (c["capability"],c["receiver"],c["receiver_instance"],submission["operation"],submission["broker"])!=(
                    REPO_PUBLIC_WRITER_CAPABILITY,receiver,instance,request["operation"],broker):
                raise Denied("receiver submission binding")
            if self._is_cf(submission):
                raise Denied("CF route admits only the native-exec boundary")
            from core import vnext_repo_review
            rec=vnext_repo_review._plan(self,db,c["mission"])
            if vnext_repo_review._observed(self,db,rec) is not None:
                raise Denied("review already observed; no provider launch")
            p=json.loads(db.execute("SELECT body FROM permits WHERE id=?",(row["permit"],)).fetchone()["body"])
            deadlines=[];denial=self._active(db,c,p,deadlines,persist=False)
            if denial is not None:raise denial
            proof=self._record_launch_mode(db,submission,"in-process",receiver,digest(signed),submission.get("review_id"))
            admissions.append((c["issuer"],p["id"],deadlines[0],c.get("graph")))
        return proof

    @contextmanager
    def _transfer_gate(self,envelope,kind,capability,review=None,*,launch_mode=None):
        receiver,b,_=self._signed(envelope,"receiver",kind)
        exact(b,"store effect operation receiver_instance handoff_proof")
        for v in b.values():hex_digest(v)
        if b["store"]!=self.ledger.store_id or self.anchor is None:raise Denied("receiver execution store")
        with self._transaction(transferable=True) as (db,local_fd):
            sub,c,p,deadline=self._public_launch_context(db,receiver,b,capability,review)
            deadlines=[deadline]
            if capability==REPO_PUBLIC_WRITER_CAPABILITY:
                if launch_mode is None:raise Denied("public writer grant requires a recorded launch mode")
                self._require_launch_mode(db,sub,*launch_mode)
                if self._is_cf(sub):
                    if launch_mode[0]!="native-exec":raise Denied("CF route admits only the native-exec boundary")
                    self._cf_valid(db,sub,c)
            elif launch_mode is not None:
                raise Denied("launch mode for unsupported capability")
            head=self.ledger.state_digest(db)
            self.anchor.reserve_receiver(self.ledger.store_id,sub["operation"],receiver,sub["receiver_instance"],digest(sub))
            with self.anchor.receiver_fence(self.ledger.store_id,head,c["issuer"],p["id"],sub["operation"],
                    receiver,sub["receiver_instance"],digest(sub),c.get("graph"),transferable=True) as witness_fd:
                self.check_receiver_deadline(deadlines[0])
                yield sub,deadlines[0],(local_fd,witness_fd)

    def timon_observation_status(self,envelope,review,*,native=False):
        """Read-only permission to continue observing; never a launch grant."""
        hex_digest(review)
        receiver,b,_=self._signed(envelope,"receiver","receiver-watch-public-timon")
        exact(b,"store effect operation receiver_instance handoff_proof")
        for v in b.values():hex_digest(v)
        if b["store"]!=self.ledger.store_id or self.anchor is None:raise Denied("wrong observation store")
        with self._transaction() as db:
            sub,c,p=self._handoff_context(db,b["effect"],b["operation"],reserved_expected=None if native else True)
            if (sub["receiver"],sub["receiver_instance"],sub["capability"],sub.get("review_id"))!=(
                    receiver,b["receiver_instance"],REPO_PUBLIC_WRITER_CAPABILITY,review) or "graph" not in c:
                raise Denied("public Timon observation binding")
            signed=self._retained_handoff(db,sub)
            if signed is None or digest(signed)!=b["handoff_proof"]:raise Denied("observation handoff binding")
            denial=self._active(db,c,p,persist=False)
            if denial is not None:raise denial
            reserved=self.anchor.receiver_reservation(self.ledger.store_id,sub["operation"],receiver,sub["receiver_instance"],digest(sub))
            if type(reserved) is not bool or (not native and not reserved):raise Denied("observation reservation unavailable")
            if self._legacy_effect(db,sub["effect"]):raise Denied("pre-binding operation quarantined")
            mode=self._launch_mode(db,sub["operation"])
            if native:
                if (mode is None and reserved) or (mode is not None and mode[1]["mode"]!="native-exec"):
                    raise Denied("observation launch mode mismatch")
            elif mode is None or mode[1]["mode"]!="local-cli":
                raise Denied("observation launch mode mismatch")
            return {**b,"status":"OBSERVATION_ACTIVE" if reserved else "AWAITING_LOCAL_ADMISSION","authority":"NONE","remote_acceptance":"UNKNOWN"}

    def check_receiver_deadline(self,deadline):
        integer(deadline)
        if self._now()>=deadline:
            raise Denied("authority expired at receiver")

    def mark_unknown(self,envelope):
        broker,request,proof=self._signed(envelope,"broker","unknown")
        exact(request,"effect operation")
        hex_digest(request["effect"]);hex_digest(request["operation"])
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(request["effect"],)).fetchone()
            if row is None or row["submission"] is None:
                raise Denied("no submission")
            sub=json.loads(row["submission"])
            if (sub["broker"],sub["operation"])!=(broker,request["operation"]):
                raise Denied("unknown binding")
            if row["state"]=="SUBMITTING":
                self._proof(db,row["id"],"unknown",proof)
                db.execute("UPDATE effects SET state='UNKNOWN_AFTER_SEND' WHERE id=?",(row["id"],))
                self._event(db,"UNKNOWN_AFTER_SEND",row["id"],request)
                return "UNKNOWN_AFTER_SEND"
            return row["state"]

    def receiver_reconciliation_status(self,envelope):
        """Exact historical submission/reservation view; never grants launch."""
        receiver,request,_=self._signed(envelope,"receiver","receiver-reconciliation-status")
        exact(request,"store effect operation receiver_instance")
        for name in request:hex_digest(request[name])
        if self.anchor is None or request["store"]!=self.ledger.store_id:
            raise Denied("reconciliation requires exact anchored store")
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(request["effect"],)).fetchone()
            if row is None or row["submission"] is None:
                raise Denied("no exact prior submission")
            sub=json.loads(row["submission"])
            if (sub["store"],sub["effect"],sub["operation"],sub["receiver"],sub["receiver_instance"])!=(
                    request["store"],request["effect"],request["operation"],receiver,request["receiver_instance"]):
                raise Denied("receiver reconciliation binding")
            if self.anchor.receiver_identity(self.ledger.store_id,receiver)!=request["receiver_instance"]:
                raise Denied("receiver instance not registered")
            reserved=self.anchor.receiver_reservation(self.ledger.store_id,sub["operation"],
                receiver,sub["receiver_instance"],digest(sub))
            if type(reserved) is not bool:raise Denied("unknown receiver reservation")
            state=row["state"]
            if state not in ("SUBMITTING","UNKNOWN_AFTER_SEND","OBSERVED","TERMINAL"):
                raise Denied("not a historical receiver submission")
            receipt=None if row["receipt"] is None else digest(json.loads(row["receipt"]))
            if ((state in ("OBSERVED","TERMINAL"))!=(receipt is not None)) or (receipt is not None and not reserved):
                raise Denied("inconsistent receipt and reservation")
            return {**request,"state":state,"submission":digest(sub),"receipt":receipt,
                    "reserved":reserved,"authority":"NONE"}

    # ------------------------------------------------------------------
    # B30: Cloudflare Workers AI route admission (B29 Timon broker route)
    # ------------------------------------------------------------------
    @staticmethod
    def _is_cf(sub_or_contract):
        return sub_or_contract.get("manifest")==REPO_PUBLIC_WRITER_CF_MANIFEST

    def _cf_admission(self,db,effect):
        rows=db.execute("SELECT digest,envelope FROM proofs WHERE subject=? AND kind='cf-route-admission'",(effect,)).fetchall()
        if not rows:return None
        if len(rows)!=1:raise Denied("conflicting CF admissions")
        return rows[0]["digest"],json.loads(rows[0]["envelope"])

    def _cf_withdrawn(self,db,qualification):
        return db.execute("SELECT 1 FROM events WHERE kind='CF_QUALIFICATION_WITHDRAWN' AND subject=?",(qualification,)).fetchone() is not None

    def _cf_valid(self,db,sub,c):
        """Current, exact admission for this operation, or HOLD. Never a grant."""
        if c.get("manifest")!=REPO_PUBLIC_WRITER_CF_MANIFEST or sub.get("manifest")!=REPO_PUBLIC_WRITER_CF_MANIFEST:
            raise Denied("not a CF route operation")
        found=self._cf_admission(db,sub["effect"])
        if found is None:raise Denied("CF route HOLD: no owner admission for this operation")
        adm_digest,signed=found
        _,body,_=self._signed(signed,"owner","cf-route-admission")
        problem=cf.admission_problem(body,registry=self.cf_registry,contract=c,contract_digest=sub["contract"],
                                     effect=sub["effect"],roster=self.trust_digest,now=self._now())
        if problem:raise Denied("CF route HOLD: "+problem)
        if self._cf_withdrawn(db,body["qualification"]):raise Denied("CF route HOLD: qualification withdrawn")
        return adm_digest,body,self.cf_registry[body["qualification"]]

    def _now_ms(self):
        value=self.cf_clock_ms()
        integer(value)
        return value

    def register_cf_admission(self,envelope):
        """Owner opt-in for exactly one CF operation. Records; grants nothing."""
        owner,body,signed=self._signed(envelope,"owner","cf-route-admission")
        if type(body) is not dict:raise Denied("invalid CF admission")
        hex_digest(body.get("effect"))
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(body["effect"],)).fetchone()
            if row is None:raise Denied("unknown effect")
            c=self._load(db,row["contract"])
            if c["capability"]!=REPO_PUBLIC_WRITER_CAPABILITY or c["manifest"]!=REPO_PUBLIC_WRITER_CF_MANIFEST or c["owner"]!=owner:
                raise Denied("CF admission only for a CF-manifest public writer contract of this owner")
            problem=cf.admission_problem(body,registry=self.cf_registry,contract=c,contract_digest=row["contract"],
                                         effect=row["id"],roster=self.trust_digest,now=self._now())
            if problem:raise Denied("CF route HOLD: "+problem)
            if self._cf_withdrawn(db,body["qualification"]):raise Denied("CF route HOLD: qualification withdrawn")
            prior=self._cf_admission(db,row["id"])
            if prior is not None:
                if prior[1]!=signed:raise Denied("one CF admission per operation; no rebinding")
                return prior[0]
            if row["submission"] is not None:
                sub=json.loads(row["submission"])
                if self._launch_mode(db,sub["operation"]) is not None:
                    raise Denied("CF admission after launch mode; reconcile only")
            proof=self._proof(db,row["id"],"cf-route-admission",signed)
            self._event(db,"CF_ADMISSION",row["id"],{"admission":proof,"qualification":body["qualification"]})
            return proof

    def withdraw_cf_qualification(self,envelope):
        """Owner negative: later admissions, grants and sends HOLD. Never undone."""
        owner,body,signed=self._signed(envelope,"owner","cf-qualification-withdraw")
        exact(body,"store qualification");hex_digest(body["store"]);hex_digest(body["qualification"])
        if body["store"]!=self.ledger.store_id:raise Denied("wrong store")
        with self._transaction() as db:
            if not self._cf_withdrawn(db,body["qualification"]):
                self._proof(db,body["qualification"],"cf-qualification-withdraw",signed)
                self._event(db,"CF_QUALIFICATION_WITHDRAWN",body["qualification"],{"owner":owner})
        return "WITHDRAWN"

    def _cf_sends(self,db,effect):
        sends={}
        for r in db.execute("SELECT kind,payload FROM events WHERE subject=? AND kind IN (?,?,?,?) ORDER BY seq",(effect,*CF_SEND_EVENTS)):
            v=json.loads(r["payload"]);s=sends.setdefault(v["seq"],{})
            key={"CF_SEND_OPENED":"opened","CF_SEND_ADMITTED":"admitted","CF_SEND_OUTCOME":"outcome","CF_SEND_DELIVERY":"delivery"}[r["kind"]]
            if key in s:raise Denied("duplicate CF send record")
            s[key]=v
        return sends

    def _cf_send_context(self,db,receiver,b,*,history=False):
        row=db.execute("SELECT * FROM effects WHERE id=?",(b["effect"],)).fetchone()
        if row is None or row["submission"] is None:raise Denied("no CF submission")
        sub=json.loads(row["submission"]);c=self._load(db,row["contract"])
        if (sub["operation"],sub["store"],sub["receiver"])!=(b["operation"],self.ledger.store_id,receiver) or not self._is_cf(sub):
            raise Denied("CF send binding")
        if history:
            found=self._cf_admission(db,row["id"])
            if found is None:raise Denied("no CF admission")
            _,adm,_=self._signed(found[1],"owner","cf-route-admission")
            return row,sub,c,None,found[0],adm,None
        if row["state"]!="SUBMITTING":raise Denied("CF send needs the active one-shot submission; reconcile only")
        if self._legacy_effect(db,row["id"]):raise Denied("pre-binding operation quarantined")
        mode=self._launch_mode(db,sub["operation"])
        if mode is None or mode[1]["mode"]!="native-exec" or mode[1]["submission"]!=digest(sub):
            raise Denied("CF send before the exact native start fence")
        if self.anchor.receiver_reservation(self.ledger.store_id,sub["operation"],receiver,sub["receiver_instance"],digest(sub)) is not True:
            raise Denied("CF send without the one-shot W reservation")
        p=json.loads(db.execute("SELECT body FROM permits WHERE id=?",(row["permit"],)).fetchone()["body"])
        deadlines=[];denial=self._active(db,c,p,deadlines,persist=False)
        if denial is not None:raise denial
        adm_digest,adm,entry=self._cf_valid(db,sub,c)
        return row,sub,c,(c["issuer"],p["id"],deadlines[0],c.get("graph")),adm_digest,adm,entry

    def cf_send_open(self,envelope):
        """Gate phase 1 before ONE provider send. Records the gate window."""
        receiver,b,signed=self._signed(envelope,"receiver","cf-send-open")
        if type(b) is dict and "api" in b:return self._cf_open_v2(receiver,b,signed)
        exact(b,"store effect operation admission seq mission observed")
        for k in ("store","effect","operation","admission"):hex_digest(b[k])
        integer(b["seq"],1)
        if type(b["mission"]) is not str or not re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",b["mission"]):
            raise Denied("CF send mission identity")
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            row,sub,c,adm_t,adm_digest,adm,entry=self._cf_send_context(db,receiver,b)
            self._cf_v1_only(adm)
            if b["admission"]!=adm_digest:raise Denied("CF send names another admission")
            if b["observed"]!=adm["route"]:raise Denied("CF route binding drift; HOLD")
            sends=self._cf_sends(db,row["id"])
            for seq,s in sends.items():
                if "admitted" not in s:raise Denied("CF route STOP: an earlier gate did not admit")
                if "outcome" not in s:raise Denied("CF earlier send UNKNOWN; reconcile only, no retry")
                if s["outcome"]["receipt"]["outcome"]!="completed":raise Denied("CF route STOP latched: "+s["outcome"]["receipt"]["outcome"])
                if s["opened"]["mission"]!=b["mission"]:raise Denied("CF send for another mission")
            if b["seq"]!=len(sends)+1:raise Denied("CF send sequence")
            if b["seq"]>adm["max_provider_sends"]:raise Denied("CF owner send budget exhausted; no further provider send")
            opened={"seq":b["seq"],"opened":digest(signed),"mission":b["mission"],"started_ms":self._now_ms()}
            self._event(db,"CF_SEND_OPENED",row["id"],opened)
            admissions.append(adm_t)
        return {"status":"CF_SEND_GATE_OPEN","seq":b["seq"],"opened":opened["opened"],"started_ms":opened["started_ms"],"authority":"NONE"}

    def cf_send_admit(self,envelope):
        """Gate phase 2: fresh signed FREE hard-cap evidence; admits ONE send."""
        receiver,b,signed=self._signed(envelope,"receiver","cf-send-admit")
        if type(b) is dict and "api" in b:return self._cf_admit_v2(receiver,b,signed)
        exact(b,"store effect operation seq opened observed evidence")
        for k in ("store","effect","operation","opened"):hex_digest(b[k])
        integer(b["seq"],1)
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            row,sub,c,adm_t,adm_digest,adm,entry=self._cf_send_context(db,receiver,b)
            self._cf_v1_only(adm)
            if b["observed"]!=adm["route"]:raise Denied("CF route binding drift; HOLD")
            s=self._cf_sends(db,row["id"]).get(b["seq"])
            if s is None or "admitted" in s or "outcome" in s or s["opened"]["opened"]!=b["opened"]:
                raise Denied("CF admit without its exact open gate")
            if max(self._cf_sends(db,row["id"]))!=b["seq"]:raise Denied("CF admit for a stale gate")
            started=s["opened"]["started_ms"];ended=self._now_ms()
            if ended-started>entry["request_timeout_ms"]:raise Denied("CF gate exceeded the owner deadline; HOLD")
            try:cf.verify_evidence(b["evidence"],entry,VERSION,started,ended)
            except cf.CfDenied as exc:raise Denied(str(exc)) from exc
            # B29 B3: a FRESH read before EVERY send; one evidence object never
            # admits two sends (deterministic signatures make reuse visible).
            if db.execute("SELECT 1 FROM proofs WHERE digest=? AND kind='cf-free-evidence'",(digest(b["evidence"]),)).fetchone():
                raise Denied("CF evidence replay; HOLD")
            ev=self._proof(db,row["id"],"cf-free-evidence",b["evidence"])
            self._event(db,"CF_SEND_ADMITTED",row["id"],{"seq":b["seq"],"opened":b["opened"],"evidence":ev,"admission":adm_digest})
            admissions.append(adm_t)
        return {"status":"CF_SEND_ADMITTED","seq":b["seq"],"evidence":ev,"authority":"ONE_PROVIDER_SEND","remote_acceptance":"UNKNOWN"}

    def cf_send_outcome(self,envelope):
        """History: the broker receipt of an admitted send. Never a new send."""
        receiver,b,signed=self._signed(envelope,"receiver","cf-send-outcome")
        if type(b) is dict and "api" in b:return self._cf_outcome_v2(receiver,b,signed)
        exact(b,"store effect operation seq receipt")
        for k in ("store","effect","operation"):hex_digest(b[k])
        integer(b["seq"],1)
        try:cf.validate_broker_receipt(b["receipt"])
        except cf.CfDenied as exc:raise Denied(str(exc)) from exc
        with self._transaction() as db:
            row,sub,_,_,_,adm,_=self._cf_send_context(db,receiver,b,history=True)
            self._cf_v1_only(adm)
            sends=self._cf_sends(db,row["id"])
            s=sends.get(b["seq"])
            if s is None or "admitted" not in s:raise Denied("outcome for a send that was never admitted")
            if "outcome" in s:
                if s["outcome"]["receipt"]!=b["receipt"]:raise Denied("conflicting CF send outcome")
                return s["outcome"]["state"]
            r=b["receipt"]
            if r["outcome"]=="completed" and any(x.get("outcome",{}).get("receipt",{}).get("requestSha256")==r["requestSha256"] for x in sends.values()):
                raise Denied("one wire request cannot complete two sends")
            # B29 B6: only 3036/5035/3040 are explicit provider refusals; every
            # other upstream outcome may have run at the provider => UNKNOWN.
            if r["outcome"]=="completed":state="COMPLETED"
            elif not r["upstream"]:state="STOPPED_NO_SEND"
            elif r["outcome"] in ("quota-terminal","paid-only-terminal","capacity-terminal"):state="TERMINAL_REFUSED"
            else:state="UNKNOWN"
            self._proof(db,row["id"],"cf-send-outcome",signed)
            self._event(db,"CF_SEND_OUTCOME",row["id"],{"seq":b["seq"],"receipt":r,"state":state})
            return state

    def cf_send_status(self,effect):
        """Read-only reconciliation view; never a retry permission."""
        hex_digest(effect)
        with self.ledger.transaction() as db:
            sends=self._cf_sends(db,effect)
        return {"effect":effect,"sends":[{"seq":seq,"state":self._cf_state(sends[seq])} for seq in sorted(sends)],
                "retry":False,"authority":"NONE"}

    def _cf_receipt_route(self,db,sub,proof):
        """The receipt's CF proof must equal the Kernel's own send ledger."""
        found=self._cf_admission(db,sub["effect"])
        if found is None:raise Denied("CF receipt without admission")
        adm_digest,signed=found
        _,adm,_=self._signed(signed,"owner","cf-route-admission")
        sends=self._cf_sends(db,sub["effect"])
        if adm["version"]==cf.ADMISSION_VERSION_V2:return self._cf_receipt_route_v2(db,sub,proof,adm_digest,adm,sends)
        self._cf_v1_only(adm)
        expected=[]
        for seq in sorted(sends):
            s=sends[seq]
            if "admitted" not in s or "outcome" not in s or s["outcome"]["state"]!="COMPLETED":
                raise Denied("CF receipt with a non-completed, unknown or unadmitted send")
            if s["opened"]["mission"]!=proof.get("mission"):raise Denied("CF receipt for another mission")
            expected.append({"seq":seq,"request_sha256":s["outcome"]["receipt"]["requestSha256"],"evidence":s["admitted"]["evidence"]})
        if not 1<=len(expected)<=adm["max_provider_sends"]:raise Denied("CF receipt send count outside the owner budget")
        if proof.get("cf")!={"admission":adm_digest,"qualification":adm["qualification"],"sends":expected}:
            raise Denied("CF receipt proof differs from the Kernel send ledger")
        return adm["route"]["opencode_model"]

    # ------------------------------------------------------------------ B32: bridge API v2
    # Timon B31 `timon.cf-bridge.v1` through the AIOS receiver. One anchored session per operation;
    # every send bound (session, ordinal = seq, exact request digest/bytes) BEFORE evidence and wire;
    # VALIDATED is not COMPLETED; only an anchored delivery completes. History never authorizes a send.

    @staticmethod
    def _cf_state(s):
        if "delivery" in s:return s["delivery"]["state"]
        if "outcome" in s:return s["outcome"]["state"]
        return "UNKNOWN" if "admitted" in s else "NOT_ADMITTED"

    @staticmethod
    def _cf_v1_only(adm):
        if adm.get("version")!=cf.ADMISSION_VERSION:
            raise Denied("v1 CF send API on a v2 (bridge) admission; no v1/v2 mixing per effect")

    def _cf_session(self,db,effect):
        rows=db.execute("SELECT payload FROM events WHERE subject=? AND kind=?",(effect,CF_BRIDGE_SESSION)).fetchall()
        if len(rows)>1:raise Denied("more than one CF bridge session record; HOLD")
        return json.loads(rows[0]["payload"]) if rows else None

    def _cf_v2(self,db,receiver,b,*,history=False):
        if b.get("api")!=cf.API_V2:raise Denied("unknown CF send API version")
        ctx=self._cf_send_context(db,receiver,b,history=history)
        adm=ctx[5]
        if adm.get("version")!=cf.ADMISSION_VERSION_V2:raise Denied("v2 CF bridge API needs a v2 admission; no v1/v2 mixing")
        sends=self._cf_sends(db,ctx[0]["id"])
        if any(s.get("opened",{}).get("api")!=cf.API_V2 for s in sends.values()):
            raise Denied("v1 CF send records on this effect; quarantined, no v2 continuation")
        return ctx,sends

    def _cf_bound_session(self,db,effect,b):
        sess=self._cf_session(db,effect)
        hex_digest(b["session"])
        if sess is None or sess["session"]!=b["session"]:raise Denied("CF send outside the one anchored bridge session")
        return sess

    @staticmethod
    def _cf_ms_deadline(adm,adm_t):
        """Owner admission deadline and the tighter existing authority deadline (seconds) in ms."""
        return min(adm["deadline"],adm_t[2])*1000

    def cf_bridge_hello(self,envelope):
        """One bridge session per operation, ever (lost ACK, wiped Timon journal or a new broker
        instance included). Anchored before the receiver may sign the hello ACK."""
        receiver,b,signed=self._signed(envelope,"receiver","cf-bridge-session")
        exact(b,"api store effect operation admission mission agent submission broker_instance hello_nonce model "
                "binding_sha256 fence_profile_sha256 bridge_profile_sha256")
        for k in ("store","effect","operation","admission","submission","broker_instance","hello_nonce","binding_sha256",
                  "fence_profile_sha256","bridge_profile_sha256"):hex_digest(b[k])
        if type(b["mission"]) is not str or not CF_MISSION.fullmatch(b["mission"]):raise Denied("CF bridge mission identity")
        identifier(b["agent"])
        if type(b["model"]) is not str:raise Denied("CF bridge model")
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            (row,sub,c,adm_t,adm_digest,adm,entry),sends=self._cf_v2(db,receiver,b)
            if b["admission"]!=adm_digest:raise Denied("CF bridge hello names another admission")
            if b["submission"]!=digest(sub):raise Denied("CF bridge hello names another submission")
            if b["fence_profile_sha256"]!=adm["profile_sha256"]:raise Denied("CF bridge fence profile differs from the admitted profile")
            if (b["model"],b["binding_sha256"])!=(adm["route"]["model"],adm["route"]["binding_sha256"]):
                raise Denied("CF bridge route model/binding differs from the admission; HOLD")
            if self._cf_session(db,row["id"]) is not None:
                raise Denied("one CF bridge session per operation, ever; never reissued")
            if sends:raise Denied("CF send records before the bridge session; quarantined")
            # Session lifetime = the owner admission deadline only (contract §7). Every send is then
            # bounded again by the tighter live authority deadline at its own open.
            not_after=adm["deadline"]*1000
            if self._now_ms()>=min(not_after,self._cf_ms_deadline(adm,adm_t)):raise Denied("CF admission deadline passed; HOLD")
            proof=self._proof(db,row["id"],"cf-bridge-session",signed)
            session=digest({"cf-bridge-session":proof,"effect":row["id"]})
            payload={"api":cf.API_V2,"session":session,"hello":proof,"mission":b["mission"],"agent":b["agent"],
                     "broker_instance":b["broker_instance"],"hello_nonce":b["hello_nonce"],
                     "bridge_profile_sha256":b["bridge_profile_sha256"],"fence_profile_sha256":b["fence_profile_sha256"],
                     "max_sends":adm["max_provider_sends"],"not_after_ms":not_after,"trust":self.trust_digest}
            self._event(db,CF_BRIDGE_SESSION,row["id"],payload)
            admissions.append(adm_t)
        return {"status":"CF_BRIDGE_SESSION_OPEN","session":session,"max_sends":payload["max_sends"],
                "not_after_ms":not_after,"authority":"NONE"}

    def _cf_open_v2(self,receiver,b,signed):
        exact(b,"api store effect operation admission session seq mission observed request_sha256 request_bytes")
        for k in ("store","effect","operation","admission","session","request_sha256"):hex_digest(b[k])
        integer(b["seq"],1);integer(b["request_bytes"],1)
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            (row,sub,c,adm_t,adm_digest,adm,entry),sends=self._cf_v2(db,receiver,b)
            if b["admission"]!=adm_digest:raise Denied("CF send names another admission")
            if b["observed"]!=adm["route"]:raise Denied("CF route binding drift; HOLD")
            sess=self._cf_bound_session(db,row["id"],b)
            if b["mission"]!=sess["mission"]:raise Denied("CF send for another mission")
            for seq,s in sends.items():
                if self._cf_state(s)!="COMPLETED":
                    raise Denied("CF earlier send not COMPLETED (delivered): "+self._cf_state(s)+"; no further send")
                if s["opened"]["request_sha256"]==b["request_sha256"]:raise Denied("the same wire bytes cannot be two sends")
            if b["seq"]!=len(sends)+1:raise Denied("CF send ordinal is not the next Kernel seq")
            if b["seq"]>adm["max_provider_sends"] or b["seq"]>sess["max_sends"]:
                raise Denied("CF owner send budget exhausted; no further provider send")
            now=self._now_ms();not_after=min(sess["not_after_ms"],self._cf_ms_deadline(adm,adm_t))
            if now>=not_after:raise Denied("CF admission deadline passed; HOLD")
            expires=min(now+entry["request_timeout_ms"],not_after)
            opened={"api":cf.API_V2,"seq":b["seq"],"opened":digest(signed),"mission":b["mission"],"started_ms":now,
                    "session":b["session"],"request_sha256":b["request_sha256"],"request_bytes":b["request_bytes"],
                    "expires_at_ms":expires}
            self._event(db,"CF_SEND_OPENED",row["id"],opened)
            admissions.append(adm_t)
        return {"status":"CF_SEND_GATE_OPEN","seq":b["seq"],"opened":opened["opened"],"started_ms":now,
                "expires_at_ms":expires,"authority":"NONE"}

    def _cf_admit_v2(self,receiver,b,signed):
        exact(b,"api store effect operation session seq opened observed evidence request_sha256")
        for k in ("store","effect","operation","session","opened","request_sha256"):hex_digest(b[k])
        integer(b["seq"],1)
        admissions=[]
        with self._transaction(admissions=admissions) as db:
            (row,sub,c,adm_t,adm_digest,adm,entry),sends=self._cf_v2(db,receiver,b)
            self._cf_bound_session(db,row["id"],b)
            if b["observed"]!=adm["route"]:raise Denied("CF route binding drift; HOLD")
            s=sends.get(b["seq"])
            if s is None or "admitted" in s or "outcome" in s or s["opened"]["opened"]!=b["opened"]:
                raise Denied("CF admit without its exact open gate")
            if max(sends)!=b["seq"]:raise Denied("CF admit for a stale gate")
            if b["request_sha256"]!=s["opened"]["request_sha256"]:raise Denied("CF admit for other bytes than opened")
            started=s["opened"]["started_ms"];ended=self._now_ms()
            if ended-started>entry["request_timeout_ms"] or ended>=s["opened"]["expires_at_ms"]:
                raise Denied("CF gate exceeded the owner deadline; HOLD")
            try:cf.verify_evidence(b["evidence"],entry,VERSION,started,ended)
            except cf.CfDenied as exc:raise Denied(str(exc)) from exc
            if db.execute("SELECT 1 FROM proofs WHERE digest=? AND kind='cf-free-evidence'",(digest(b["evidence"]),)).fetchone():
                raise Denied("CF evidence replay; HOLD")
            ev=self._proof(db,row["id"],"cf-free-evidence",b["evidence"])
            self._event(db,"CF_SEND_ADMITTED",row["id"],{"api":cf.API_V2,"seq":b["seq"],"opened":b["opened"],"evidence":ev,
                        "admission":adm_digest,"session":b["session"],"expires_at_ms":s["opened"]["expires_at_ms"]})
            admissions.append(adm_t)
        return {"status":"CF_SEND_ADMITTED","seq":b["seq"],"evidence":ev,"expires_at_ms":s["opened"]["expires_at_ms"],
                "authority":"ONE_PROVIDER_SEND","remote_acceptance":"UNKNOWN"}

    def _cf_outcome_v2(self,receiver,b,signed):
        exact(b,"api store effect operation session seq request_sha256 "+" ".join(cf.OUTCOME_FIELDS))
        for k in ("store","effect","operation","session","request_sha256"):hex_digest(b[k])
        integer(b["seq"],1)
        fields={k:b[k] for k in cf.OUTCOME_FIELDS}
        try:state=cf.outcome_state_v2(fields)
        except cf.CfDenied as exc:raise Denied(str(exc)) from exc
        with self._transaction() as db:
            (row,*_),sends=self._cf_v2(db,receiver,b,history=True)
            self._cf_bound_session(db,row["id"],b)
            s=sends.get(b["seq"])
            if s is None or "admitted" not in s:raise Denied("outcome for a send that was never admitted")
            if "outcome" in s:raise Denied("CF send outcome already recorded; no late or contradictory outcome")
            if b["request_sha256"]!=s["opened"]["request_sha256"]:raise Denied("CF outcome for other bytes than opened")
            self._proof(db,row["id"],"cf-send-outcome",signed)
            self._event(db,"CF_SEND_OUTCOME",row["id"],{"api":cf.API_V2,"seq":b["seq"],"fields":fields,"state":state})
        return state

    def cf_send_delivery(self,envelope):
        """VALIDATED -> COMPLETED iff the validated answer reached the client; else UNKNOWN. Once."""
        receiver,b,signed=self._signed(envelope,"receiver","cf-send-delivery")
        exact(b,"api store effect operation session seq request_sha256 response_sha256 delivered")
        for k in ("store","effect","operation","session","request_sha256","response_sha256"):hex_digest(b[k])
        integer(b["seq"],1)
        if type(b["delivered"]) is not bool:raise Denied("CF delivery flag")
        with self._transaction() as db:
            (row,*_),sends=self._cf_v2(db,receiver,b,history=True)
            self._cf_bound_session(db,row["id"],b)
            s=sends.get(b["seq"])
            if s is None or "outcome" not in s:raise Denied("delivery for a send without a recorded outcome")
            if "delivery" in s:raise Denied("CF delivery already recorded; no second transition")
            if s["outcome"]["state"]!="VALIDATED":raise Denied("delivery of a send that is not VALIDATED")
            if b["request_sha256"]!=s["opened"]["request_sha256"] or b["response_sha256"]!=s["outcome"]["fields"]["response_sha256"]:
                raise Denied("CF delivery binds other bytes than validated")
            state="COMPLETED" if b["delivered"] else "UNKNOWN"
            self._proof(db,row["id"],"cf-send-delivery",signed)
            self._event(db,"CF_SEND_DELIVERY",row["id"],{"api":cf.API_V2,"seq":b["seq"],"delivered":b["delivered"],
                        "response_sha256":b["response_sha256"],"state":state})
        return state

    def cf_send_receipt_check(self,effect,receipt):
        """Read-only: does a B31 broker receipt agree with the anchored record? Never a transition,
        never evidence (receipts are the broker's diagnostics), never a retry permission."""
        hex_digest(effect)
        try:cf.validate_broker_receipt_v2(receipt)
        except cf.CfDenied as exc:raise Denied(str(exc)) from exc
        claimed=cf.receipt_state_v2(receipt)
        with self.ledger.transaction() as db:
            sends=self._cf_sends(db,effect)
        seq=receipt["sendSeq"];s=sends.get(seq) if seq is not None else None
        anchored=None if s is None else self._cf_state(s)
        if seq is None:consistent=claimed=="NOT_ADMITTED"
        elif s is None or s["opened"].get("api")!=cf.API_V2 or s["opened"]["request_sha256"]!=receipt["requestSha256"]:consistent=False
        else:consistent=claimed==anchored  # R2: an UNKNOWN claim never agrees with an anchored success
        return {"seq":seq,"receipt_state":claimed,"anchored_state":anchored,"consistent":consistent,"retry":False,"authority":"NONE"}

    def _cf_receipt_route_v2(self,db,sub,proof,adm_digest,adm,sends):
        sess=self._cf_session(db,sub["effect"])
        if sess is None:raise Denied("CF v2 receipt without its bridge session")
        if sess.get("trust")!=self.trust_digest:raise Denied("CF v2 receipt under another trust registry than its session")
        expected=[]
        for seq in sorted(sends):
            s=sends[seq]
            if s["opened"].get("api")!=cf.API_V2 or "delivery" not in s or s["delivery"]["state"]!="COMPLETED":
                raise Denied("CF receipt with a send that is not delivered COMPLETED")
            if s["opened"]["mission"]!=proof.get("mission"):raise Denied("CF receipt for another mission")
            expected.append({"seq":seq,"request_sha256":s["opened"]["request_sha256"],
                             "response_sha256":s["delivery"]["response_sha256"],"evidence":s["admitted"]["evidence"]})
        if not 1<=len(expected)<=adm["max_provider_sends"]:raise Denied("CF receipt send count outside the owner budget")
        # R2: a Kernel delivery record is history (the receiver signed an ACK), not proof that Timon
        # received it. The receipt needs the trusted observer's attestation of Timon's own journal.
        p=proof.get("cf")
        if type(p) is not dict or set(p)!={"admission","qualification","session","sends","journal_attestation"}:
            raise Denied("CF v2 receipt without a Timon journal attestation; HOLD")
        try:att=cf.verify_journal_attestation(p["journal_attestation"],self.cf_observers,VERSION)
        except cf.CfDenied as exc:raise Denied(str(exc)) from exc
        entry=self.cf_registry.get(adm["qualification"])
        if entry is None:raise Denied("CF receipt for an unregistered qualification")
        want={"store":self.ledger.store_id,"effect":sub["effect"],"operation":sub["operation"],"admission":adm_digest,
              "session":sess["session"],"mission":sess["mission"],"agent":sess["agent"],
              "bridge_profile_sha256":sess["bridge_profile_sha256"],"fence_profile_sha256":sess["fence_profile_sha256"],
              "timon_commit":entry["timon_commit"],"timon_tree":entry["timon_tree"]}
        if any(att[k]!=v for k,v in want.items()):
            raise Denied("Timon journal attestation binds another store, effect, session, mission, profile or Timon pin")
        hex_digest(att["journal_sha256"])
        attested=[{"ordinal":x["seq"],"state":"COMPLETED","request_sha256":x["request_sha256"],"response_sha256":x["response_sha256"]}
                  for x in expected]
        if att["sends"]!=attested:
            raise Denied("Timon journal attestation differs from the Kernel send ledger (stale, partial or other sends)")
        if {k:p[k] for k in ("admission","qualification","session","sends")}!={"admission":adm_digest,"qualification":adm["qualification"],
                                                                                "session":sess["session"],"sends":expected}:
            raise Denied("CF receipt proof differs from the Kernel send ledger")
        return adm["route"]["opencode_model"]

    def timon_cf_route(self,effect):
        """Read-only admitted route for the trusted shim's final env check.

        None when the effect has no CF admission (legacy). Read BEFORE the
        transferable grant transaction; an admission is immutable once bound."""
        hex_digest(effect)
        with self.ledger.transaction() as db:
            found=self._cf_admission(db,effect)
        if found is None:return None
        _,adm,_=self._signed(found[1],"owner","cf-route-admission")
        return {"route":adm["route"],"profile_sha256":adm["profile_sha256"]}

    def receive_cooperative(self,envelope):
        receiver,receipt,signed=self._signed(envelope,"receiver","receipt")
        exact(receipt,"store effect operation submission evidence outcome receiver_instance proposal"
              if "proposal" in receipt else "store effect operation submission evidence outcome receiver_instance")
        for key in ("store","effect","operation","submission","evidence","receiver_instance"):
            hex_digest(receipt[key])
        if receipt["outcome"]!="OBSERVED_SUCCESS":
            raise Denied("unsupported fixture observation")
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(receipt["effect"],)).fetchone()
            if row is None or row["submission"] is None:
                raise Denied("no prior submission")
            sub=json.loads(row["submission"])
            facts={"operation":sub["operation"],"submission":sub}
            if sub["capability"]==TIMON_CAPABILITY:
                proof=receipt.get("proposal")
                exact(proof,"mission input_tree candidate_tree route route_digest result_digest base_commit total_cost_usd free_only turn_complete turn_proof git_verification")
                identifier(proof["mission"])
                for key in ("input_tree","candidate_tree","route_digest","result_digest"):
                    hex_digest(proof[key])
                if (proof["input_tree"],proof["candidate_tree"],proof["route"],proof["total_cost_usd"],
                    proof["free_only"],proof["turn_complete"])!=(sub["proposal_input"],sub["source"],
                        "opencode/deepseek-v4.1-flash-free",0,True,True):
                    raise Denied("Timon proposal evidence mismatch")
                if type(proof["total_cost_usd"]) is not int or proof["free_only"] is not True or proof["turn_complete"] is not True:
                    raise Denied("unverified free route")
                if type(proof["base_commit"]) is not str or not re.fullmatch("[0-9a-f]{40}",proof["base_commit"]):
                    raise Denied("invalid fixture baseline")
                if proof["turn_proof"] not in ("live-turn-complete","result-before-scoped-stop") or proof["git_verification"] not in ("exact-inventory+opencode-marker","semantic-recovery-opencode-marker"):
                    raise Denied("unsupported proposal evidence mode")
                facts["proposal"]=proof
            elif sub["capability"]==horde.CAPABILITY:
                proof=receipt.get("proposal")
                exact(proof,"input_tree candidate_tree route model request_sha256 response_sha256 response_id total_cost_usd free_only turn_proof")
                for key in ("input_tree","candidate_tree","request_sha256","response_sha256"):
                    hex_digest(proof[key])
                identifier(proof["response_id"])
                if ((proof["input_tree"],proof["candidate_tree"],proof["route"],proof["model"],
                     proof["request_sha256"],proof["total_cost_usd"],proof["free_only"],proof["turn_proof"])!=(
                      sub["proposal_input"],sub["source"],horde.ROUTE,horde.MODEL,horde.REQUEST_SHA,
                      0,True,"http-200-terminal-stop") or type(proof["total_cost_usd"]) is not int
                      or proof["free_only"] is not True):
                    raise Denied("Horde response evidence mismatch")
                facts["proposal"]=proof
            elif sub["capability"] in REPO_WRITER_CAPABILITIES:
                from core import vnext_repo_review
                rec=vnext_repo_review._plan(self,db,sub["review_id"])
                proof=receipt.get("proposal")
                general=sub["capability"]==REPO_PUBLIC_WRITER_CAPABILITY
                cf_route=self._is_cf(sub)
                extra=(" writer_digest prompt_sha256 byproducts" if general else "")+(" cf" if cf_route else "")
                if general and isinstance(proof,dict) and "local_stop" in proof:extra+=" local_stop"
                exact(proof,"mission review_id source_base_commit workspace_base_commit input_sha256 artifact_sha256 route route_digest result_digest total_cost_usd free_only turn_complete turn_proof git_verification"+extra)
                if "local_stop" in proof:
                    local=proof["local_stop"];exact(local,"status mission scope_digest method")
                    hex_digest(local["scope_digest"])
                    if (local["status"],local["mission"])!=("LOCAL_SCOPE_EMPTY",proof["mission"]) or local["method"]!="populated_zero":
                        raise Denied("invalid local scope termination proof")
                if general:
                    w=rec["plan"]["writer"]
                    if (proof["writer_digest"],proof["prompt_sha256"])!=(digest(w),w["prompt_sha256"]):raise Denied("writer prompt/policy evidence mismatch")
                    products=proof["byproducts"]
                    if type(products) is not list or len(products)>1 or (products and w["cache_policy"]=="none"):raise Denied("unapproved byproduct inventory")
                    if products:
                        product=products[0];exact(product,"path sha256 bytes")
                        if type(product["path"]) is not str or not re.fullmatch(r"__pycache__/candidate\.cpython-[0-9]+\.pyc",product["path"]):raise Denied("unknown byproduct path")
                        hex_digest(product["sha256"]);integer(product["bytes"],1)
                        if product["bytes"]>65536:raise Denied("oversized byproduct")
                identifier(proof["mission"])
                if not re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",proof["mission"]):
                    raise Denied("invalid Timon mission identity")
                for key in ("review_id","input_sha256","artifact_sha256","route_digest","result_digest"):hex_digest(proof[key])
                if (proof["review_id"],proof["source_base_commit"],proof["input_sha256"],proof["artifact_sha256"],proof["route"],proof["total_cost_usd"],proof["free_only"],proof["turn_complete"],proof["turn_proof"],proof["git_verification"])!=(
                        sub["review_id"],rec["plan"]["base_commit"],sub["proposal_input"],(sub["source"] if sub["capability"]==REPO_DOC_CAPABILITY else proof["artifact_sha256"]),
                        (self._cf_receipt_route(db,sub,proof) if cf_route else "opencode/deepseek-v4.1-flash-free"),
                        0,True,True,"live-turn-complete",("source-projection-v1" if general else "exact-inventory+opencode-marker")):
                    raise Denied("repo proposal evidence mismatch")
                if sub["capability"] in (REPO_CODE_CAPABILITY,REPO_PUBLIC_WRITER_CAPABILITY) and proof["artifact_sha256"]==sub["proposal_input"]:
                    raise Denied("no changed code proposal")
                if type(proof["total_cost_usd"]) is not int or proof["free_only"] is not True or proof["turn_complete"] is not True:
                    raise Denied("unverified zero-cost route")
                vnext_repo_review.oid(proof["workspace_base_commit"])
                facts["proposal"]=proof
            elif "proposal" in receipt:
                raise Denied("unexpected proposal receipt")
            if (receipt["store"],receipt["operation"],receipt["submission"],receiver,receipt["receiver_instance"],receipt["evidence"])!=(
                    self.ledger.store_id,sub["operation"],digest(sub),sub["receiver"],sub["receiver_instance"],
                    digest(facts)):
                raise Denied("receiver receipt binding")
            if self.anchor is None or not self.anchor.receiver_reservation(self.ledger.store_id,sub["operation"],
                    receiver,sub["receiver_instance"],digest(sub)):
                raise Denied("receiver receipt lacks one-shot reservation")
            raw=canonical(signed)
            if row["state"] in ("OBSERVED","TERMINAL"):
                if row["receipt"]!=raw:
                    raise Denied("conflicting receipt")
                return row["state"]
            if row["state"] not in ("SUBMITTING","UNKNOWN_AFTER_SEND"):
                raise Denied("not receivable")
            if sub["capability"]==REPO_PUBLIC_WRITER_CAPABILITY:
                # New acceptance only. An identical stored receipt is returned
                # above unchanged (history reconcile under the old policy).
                if self._legacy_effect(db,row["id"]):
                    raise Denied("pre-binding operation quarantined; no new receipt")
                mode=self._launch_mode(db,sub["operation"])
                if mode is None or mode[1]["submission"]!=digest(sub):
                    raise Denied("receipt without durable launch mode")
                if mode[1]["mode"]=="native-exec" and "local_stop" not in receipt["proposal"]:
                    raise Denied("native launch mode requires confirmed local scope exit")
            self._proof(db,row["id"],"receipt",signed)
            db.execute("UPDATE effects SET state='OBSERVED',receipt=? WHERE id=?",(raw,row["id"]))
            self._event(db,"OBSERVED",row["id"],signed)
            return "OBSERVED"

    def finalize(self, envelope):
        return self._finalize(envelope,artifact=False)

    def finalize_artifact(self,envelope):
        return self._finalize(envelope,artifact=True)

    def _finalize(self,envelope,artifact):
        kind="artifact-decision" if artifact else "decision"
        oracle,decision,signed_decision=self._signed(envelope,"oracle",kind)
        exact(decision,"effect receipt evidence result tree suite runner results" if artifact
              else "effect receipt evidence result")
        for key in ("effect","receipt","evidence"):
            hex_digest(decision[key])
        if decision["result"] not in ("PASS","FAIL"):
            raise Denied("nonterminal decision")
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(decision["effect"],)).fetchone()
            if row is None or row["state"] not in ("OBSERVED","TERMINAL"):
                raise Denied("missing observed effect")
            contract=self._load(db,row["contract"])
            if contract["capability"] in REPO_WRITER_CAPABILITIES:
                raise Denied("repo writer requires its linked independent review decision")
            if artifact!=(contract["oracle_suite"] is not None):
                raise Denied("wrong acceptance contract: artifact evidence required or unsupported")
            receipt=json.loads(row["receipt"])
            if decision["receipt"]!=digest(receipt):
                raise Denied("receipt mismatch")
            if row["submission"] is None:
                actual=db.execute("SELECT request FROM fixture_sends WHERE effect=?",
                                  (decision["effect"],)).fetchone()
                if actual is None or decision["evidence"]!=digest(json.loads(actual["request"])):
                    raise Denied("missing or mismatched fixture evidence")
            else:
                receiver_receipt=receipt["body"]
                if decision["evidence"]!=receiver_receipt["evidence"]:
                    raise Denied("cooperative evidence mismatch")
            if artifact:
                try:
                    check_decision(decision,contract["source"],contract["oracle_suite"],contract["oracle_runner"])
                except (ValueError,TypeError,KeyError) as exc:
                    raise Denied("invalid exact artifact oracle evidence") from exc
            value=canonical({"oracle":oracle,**decision})
            if row["state"]=="TERMINAL":
                if value!=row["decision"]:
                    raise Denied("conflicting terminal decision")
                return decision["result"]
            self._proof(db,decision["effect"],kind,signed_decision)
            db.execute("UPDATE effects SET state='TERMINAL',decision=? WHERE id=?",
                       (value,decision["effect"]))
            self._event(db,"TERMINAL",decision["effect"],json.loads(value))
            return decision["result"]


    def finalize_repo_writer(self,envelope):
        from core import vnext_repo_review
        oracle,b,signed=self._signed(envelope,"oracle","repo-writer-finalize")
        exact(b,"effect receipt review_proof result")
        for k in ("effect","receipt","review_proof"):hex_digest(b[k])
        if b["result"] not in ("PASS","FAIL"):raise Denied("invalid review result")
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(b["effect"],)).fetchone()
            if row is None or row["state"] not in ("OBSERVED","TERMINAL"):
                raise Denied("missing observed repo writer effect")
            c=self._load(db,row["contract"])
            if c["capability"] not in REPO_WRITER_CAPABILITIES:raise Denied("wrong writer capability")
            receipt=json.loads(row["receipt"])
            if b["receipt"]!=digest(receipt):raise Denied("writer receipt identity mismatch")
            receiver,received,_=self._signed(receipt,"receiver","receipt")
            stored=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='receipt'",
                              (b["receipt"],row["id"])).fetchone()
            submission=json.loads(row["submission"])
            proposal=received["proposal"]
            artifact=c["source"] if c["capability"]==REPO_DOC_CAPABILITY else proposal["artifact_sha256"]
            rec=vnext_repo_review._plan(self,db,c["mission"])
            path=rec["plan"]["scope"][0]["path"] if c["capability"]==REPO_PUBLIC_WRITER_CAPABILITY else (REPO_DOC_PATH if c["capability"]==REPO_DOC_CAPABILITY else REPO_CODE_PATH)
            if (stored is None or json.loads(stored["envelope"])!=receipt or receiver!=c["receiver"]
                or (received["store"],received["effect"],received["operation"],received["submission"],received["receiver_instance"])!=(
                    self.ledger.store_id,row["id"],submission["operation"],digest(submission),c["receiver_instance"])
                or (proposal["review_id"],proposal["input_sha256"],proposal["artifact_sha256"])!=(c["mission"],c["proposal_input"],artifact)):
                raise Denied("writer receipt proof lineage mismatch")
            if rec["plan"]["oracle"]!=oracle:raise Denied("wrong review oracle")
            observed=vnext_repo_review._observed(self,db,rec)
            if observed is None:raise Denied("missing exact repo observation")
            decision=vnext_repo_review._decision(self,db,rec,observed)
            if decision is None or decision["proof"]!=b["review_proof"] or decision["verification"]!=b["result"]:
                raise Denied("missing matching independent repo review")
            changes=observed["observation"]["changes"]
            if len(changes)!=1 or (changes[0]["path"],changes[0]["op"],changes[0]["before"]["sha256"],changes[0]["after"]["sha256"])!=(
                    path,"modify",c["proposal_input"],artifact):
                raise Denied("actual candidate not the received writer artifact")
            value=canonical({"oracle":oracle,**b,"evidence":decision["proof"]})
            if row["state"]=="TERMINAL":
                if value!=row["decision"]:raise Denied("conflicting writer finalization")
                return b["result"]
            self._proof(db,row["id"],"repo-writer-finalize",signed)
            db.execute("UPDATE effects SET state='TERMINAL',decision=? WHERE id=?",(value,row["id"]))
            self._event(db,"TERMINAL",row["id"],json.loads(value))
            return b["result"]

    def reject_repo_writer(self,envelope):
        """Reconcile a proven rejected existing B9 or B11 result; never launch."""
        from core import vnext_repo_review
        oracle,b,decision_signed=self._signed(envelope,"oracle","repo-writer-rejection")
        exact(b,"effect rejection actual_sha256 result")
        hex_digest(b["effect"]);hex_digest(b["actual_sha256"])
        if b["result"]!="FAIL":raise Denied("negative review cannot pass")
        if type(b["rejection"]) is not dict:raise Denied("invalid rejected receipt")
        kind=b["rejection"].get("kind")
        if kind not in ("repo-doc-rejected-receipt","repo-code-rejected-receipt"):raise Denied("invalid rejected receipt kind")
        code=kind=="repo-code-rejected-receipt"
        reason="EXTRA_WORKSPACE_ARTIFACT" if code else "EXACT_OUTPUT_MISMATCH"
        receiver,r,receipt_signed=self._signed(b["rejection"],"receiver",kind)
        exact(r,"store effect operation submission receiver_instance evidence outcome proposal")
        for k in ("store","effect","operation","submission","receiver_instance","evidence"):hex_digest(r[k])
        if r["outcome"]!="OBSERVED_REJECTED":raise Denied("wrong rejected receipt outcome")
        proof=r["proposal"]
        exact(proof,"mission review_id source_base_commit workspace_base_commit input_sha256 actual_sha256 route route_digest result_digest live_result_digest total_cost_usd free_only turn_complete turn_proof git_verification reason "+
              ("suite_sha256 cache_sha256" if code else "expected_sha256"))
        identifier(proof["mission"])
        if not re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",proof["mission"]):
            raise Denied("invalid stopped mission identity")
        for k in ("review_id","input_sha256","actual_sha256","route_digest","result_digest","live_result_digest",*( ("suite_sha256","cache_sha256") if code else ("expected_sha256",) )):hex_digest(proof[k])
        vnext_repo_review.oid(proof["workspace_base_commit"]);vnext_repo_review.oid(proof["source_base_commit"])
        if (proof["route"],proof["total_cost_usd"],proof["free_only"],proof["turn_complete"],proof["turn_proof"],proof["git_verification"],proof["reason"])!=(
                "opencode/deepseek-v4.1-flash-free",0,True,True,"result-before-scoped-stop",("source-plus-quarantined-cache" if code else "exact-inventory+opencode-marker"),reason):
            raise Denied("unproven completed rejected free result")
        if type(proof["total_cost_usd"]) is not int or proof["free_only"] is not True or proof["turn_complete"] is not True:
            raise Denied("invalid rejected free-route evidence")
        with self._transaction() as db:
            row=db.execute("SELECT * FROM effects WHERE id=?",(b["effect"],)).fetchone()
            if row is None or row["state"] not in ("UNKNOWN_AFTER_SEND","TERMINAL") or row["submission"] is None:
                raise Denied("negative reconciliation requires existing unknown submission")
            c=self._load(db,row["contract"]);sub=json.loads(row["submission"])
            if c["capability"]!=(REPO_CODE_CAPABILITY if code else REPO_DOC_CAPABILITY) or self.anchor is None:
                raise Denied("wrong repo writer rejection capability")
            if (sub["store"],sub["effect"],sub["contract"],sub["permit"],sub["capability"],sub["receiver"],sub["receiver_instance"],
                sub["review_id"],sub["proposal_input"],sub["source"])!=(
                    self.ledger.store_id,row["id"],row["contract"],row["permit"],c["capability"],c["receiver"],c["receiver_instance"],
                    c["mission"],c["proposal_input"],c["source"]) or digest({k:v for k,v in sub.items() if k!="operation"})!=sub["operation"]:
                raise Denied("original writer submission lineage mismatch")
            rec=vnext_repo_review._plan(self,db,c["mission"]);plan=rec["plan"]
            if oracle!=plan["oracle"]:raise Denied("wrong independent rejection oracle")
            if (r["store"],r["effect"],r["operation"],r["submission"],receiver,r["receiver_instance"],r["evidence"])!=(
                    self.ledger.store_id,row["id"],sub["operation"],digest(sub),sub["receiver"],sub["receiver_instance"],
                    digest({"operation":sub["operation"],"submission":sub,"proposal":proof,"outcome":"OBSERVED_REJECTED"})):
                raise Denied("rejected receipt submission binding")
            if (proof["review_id"],proof["source_base_commit"],proof["input_sha256"],proof["suite_sha256" if code else "expected_sha256"],proof["actual_sha256"])!=(
                    c["mission"],plan["base_commit"],c["proposal_input"],c["source"],b["actual_sha256"]) or proof["actual_sha256"]==c["proposal_input" if code else "source"]:
                raise Denied("rejected artifact identity mismatch")
            if not self.anchor.receiver_reservation(self.ledger.store_id,sub["operation"],receiver,sub["receiver_instance"],digest(sub)):
                raise Denied("rejected receipt lacks one-shot reservation")
            receipt_raw=canonical(receipt_signed)
            decision={"oracle":oracle,"effect":row["id"],"receipt":digest(receipt_signed),
                      "evidence":digest(decision_signed),"result":"FAIL","reason":reason,
                      "actual_sha256":b["actual_sha256"]}
            if code:decision.update(suite_sha256=c["source"],cache_sha256=proof["cache_sha256"])
            else:decision["expected_sha256"]=c["source"]
            value=canonical(decision)
            if row["state"]=="TERMINAL":
                if row["receipt"]!=receipt_raw or row["decision"]!=value:
                    raise Denied("conflicting negative reconciliation")
                return "FAIL"
            # Facts about a past submission may be recorded after expiry or
            # revoke. No new admission and no grant, only one FAIL terminal.
            self._proof(db,row["id"],kind,receipt_signed)
            self._proof(db,row["id"],"repo-writer-rejection",decision_signed)
            db.execute("UPDATE effects SET state='TERMINAL',receipt=?,decision=? WHERE id=?",
                       (receipt_raw,value,row["id"]))
            self._event(db,"REPO_WRITER_REJECTED",row["id"],{"receipt":digest(receipt_signed),"reason":reason})
            self._event(db,"TERMINAL",row["id"],decision)
            return "FAIL"
