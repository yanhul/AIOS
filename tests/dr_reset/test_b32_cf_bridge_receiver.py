"""B32: the actual AIOS receiver for Timon B31 `timon.cf-bridge.v1` (offline, fixture-only).

Real Kernel + SQLite ledger + FixtureAnchor (W) behind the real KernelService socket; the ACTUAL AIOS
bridge receiver (core.vnext_cf_bridge) in its own process; the ACTUAL pinned Timon B31 code
(6df0fe0: openProtectedLane, unixSocketTransport, startCloudflareBroker) under Node 22. Only the
provider fetch is fake, counted at the wire boundary in an independent file. Synthetic signed FREE
evidence, fixture clock, fixture keys. No network, no model, no credential, no cost.
Production stays HOLD: qualification tables, vouched keys and evidence sources are EMPTY.
"""
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.vnext_authority import VERSION, Denied, Kernel, canonical, digest
from core.vnext_ledger import Ledger
from core.vnext_ipc import LocalServer
from core.vnext_service import KernelService
from tests.dr_reset import test_b30_cf_admission as b30
from tests.dr_reset import test_reference_kernel as refk
from tests.dr_reset.test_repo_review import call

ROOT = Path(__file__).resolve().parents[2]
TIMON = Path(os.environ.get("B32_TIMON_CHECKOUT", "/home/claude/simple8x/timon"))
B31_COMMIT = "6df0fe0dcb6abc1497c617242b3acecca6513772"
B31_TREE = "879ceca5c20396599e0be81a2b1765f2aab5b477"
PINNED = ("orchestrator/src/cloudflare-bridge.ts", "orchestrator/src/cloudflare-workers-ai-broker.ts",
          "orchestrator/src/strict-json.ts", "orchestrator/src/private-file.ts")
HARNESS = Path(__file__).parent / "fixtures/b32/bridge_harness.mjs"
CHILD = Path(__file__).parent / "fixtures/b32/receiver_child.py"
MODEL, MISSION, ENDPOINT, TOKEN, TOKEN_ID, ACCOUNT = b30.MODEL, b30.MISSION, b30.ENDPOINT, b30.TOKEN, b30.TOKEN_ID, b30.ACCOUNT
AGENT = "aios-fenced-x"
API = "aios.cf-send.v2"
# FIXTURE values only, never defaults (owner supplies real ones): gate timeout, receiver I/O deadline.
FIX_TIMEOUT_MS = 20_000
FIX_IO_DEADLINE_MS = 5_000
chat, answer, TOOL, TOOLS, turn2 = b30.chat, b30.answer, b30.TOOL, b30.TOOLS, b30.turn2


def cfb():
    from core import vnext_cf_bridge
    return vnext_cf_bridge


def cf():
    from core import vnext_cf_admission
    return vnext_cf_admission


def now_ms():
    return time.time_ns() // 1_000_000


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pinned_timon():
    """Refuse unless the Timon checkout is exactly 6df0fe0/879ceca and the four sources are its blobs."""
    head = subprocess.run(["git", "-C", str(TIMON), "rev-parse", "HEAD", "HEAD^{tree}"], capture_output=True, text=True)
    dirty = subprocess.run(["git", "-C", str(TIMON), "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True)
    if head.returncode or head.stdout.split() != [B31_COMMIT, B31_TREE] or dirty.stdout:
        pytest.fail("pinned Timon B31 checkout unavailable or not exact (NOT RUN would be dishonest)")
    for rel in PINNED:
        blob = subprocess.run(["git", "-C", str(TIMON), "rev-parse", "HEAD:" + rel], capture_output=True, text=True).stdout.strip()
        data = (TIMON / rel).read_bytes()
        if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != blob:
            pytest.fail("pinned Timon bytes differ from the commit: " + rel)


def as_ids(ids):
    """Popen kwargs that run a child as (uid, gid, extra groups); none when that is us."""
    if ids is None or (ids[0] == os.getuid() and ids[1] == os.getgid() and not ids[2]):
        return {}
    return {"user": ids[0], "group": ids[1], "extra_groups": list(ids[2])}


class Ids:
    """Single-uid fixture layout (R = T = this uid) unless multi is given (root only)."""
    def __init__(self, multi=None):
        if multi is None:
            u, g = os.getuid(), os.getgid()
            self.R = self.T = (u, g, ())
            self.G = g
            self.KG = g
            self.multi = False
        else:
            self.R, self.T, self.G, self.KG = multi["R"], multi["T"], multi["G"], multi["KG"]
            self.multi = True


def _observer_param():
    import inspect
    return "cf_journal_observers" in inspect.signature(Kernel.__init__).parameters


class _boot_with:
    """Fixture trust wiring: the observer registry is given to EVERY Kernel from the ledger's first boot
    (the R3 Kernel anchors it in the trust registry), without touching the B30 test module's code."""
    def __init__(self, observers):
        self.observers = observers

    def __enter__(self):
        self.saved = refk.Kernel, b30.Kernel
        if self.observers and _observer_param():
            obs = self.observers
            make = lambda *a, **k: Kernel(*a, **{**k, "cf_journal_observers": obs})  # noqa: E731
            refk.Kernel = b30.Kernel = make

    def __exit__(self, *exc):
        refk.Kernel, b30.Kernel = self.saved


class World32(b30.World):
    """One B32 pilot: a v2 qualification (Timon B31 pin) and a v2 owner admission."""

    def __init__(self, tmp_path, *, budget=1, timeout_ms=FIX_TIMEOUT_MS, qualify=True, ids=None, base=None, observers=True):
        self._clock_base, self._clock_epoch = 100_000, now_ms()
        # R2/R3: the trusted Timon-journal observer (fixture key; the release registry is EMPTY).
        self.observer_key = Ed25519PrivateKey.generate()
        pub = self.observer_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.observers = (("fixture-journal-observer", pub),) if observers is True else (observers or ())
        with _boot_with(self.observers):
            super().__init__(tmp_path, budget=budget, qualify=qualify,
                             entry_patch={"version": "aios.cf-qualification.v2", "timon_commit": B31_COMMIT,
                                          "timon_tree": B31_TREE, "request_timeout_ms": timeout_ms})
        # One fixture clock for the Kernel (seconds), the witness checkpoint, the CF gate (ms), the
        # receiver's evidence source and Timon's lane: same host, same formula, all moving together.
        world = self
        self.h.__class__ = type("Harness32", (self.h.__class__,), {"time": property(lambda h: world.ms // 1000, lambda h, v: None)})
        self.h.kernel = self.new_kernel()
        self.ids = ids or Ids()
        self.b = Path(base) if base else tmp_path / "b32"
        self.b.mkdir(parents=True, exist_ok=True)
        self.wire = self.b / "wire.jsonl"
        self.service = None
        self.receiver_proc = None
        self.lines = queue.Queue()
        self.on_evidence = None
        self.runs = 0

    # fixture clock, shared by Kernel, receiver child and Node lane (same host, same formula)
    @property
    def ms(self):
        return self._clock_base + (now_ms() - self._clock_epoch)

    @ms.setter
    def ms(self, value):
        self._clock_base = value - (now_ms() - self._clock_epoch)

    def clock(self):
        return {"base": self._clock_base, "epoch": self._clock_epoch}

    def admit2(self, **patch):
        return self.admit(version="aios.cf-route-admission.v2", **patch)

    # ------------------------------------------------------------ direct Kernel (v2 API)
    def sign(self, kind, body, signer="receiver"):
        return self.h.sign(signer, kind, body)

    def hello_body(self, **patch):
        b = {"api": API, "store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
             "admission": self.admission, "mission": MISSION, "agent": AGENT, "submission": digest(self.sub),
             "broker_instance": os.urandom(32).hex(), "hello_nonce": os.urandom(32).hex(), "model": MODEL,
             "binding_sha256": self.entry["binding_sha256"], "fence_profile_sha256": sha(self.profile_raw),
             "bridge_profile_sha256": "c" * 64}
        b.update(patch)
        return b

    def hello(self, **patch):
        return self.h.kernel.cf_bridge_hello(self.sign("cf-bridge-session", self.hello_body(**patch)))

    def open2(self, seq, session, req="1" * 64, nbytes=100, **patch):
        b = {"api": API, "store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
             "admission": self.admission, "session": session, "seq": seq, "mission": MISSION, "observed": self.route(),
             "request_sha256": req, "request_bytes": nbytes}
        b.update(patch)
        return self.h.kernel.cf_send_open(self.sign("cf-send-open", b))

    def admit2_send(self, seq, session, opened, req="1" * 64, evidence=None, **patch):
        b = {"api": API, "store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
             "session": session, "seq": seq, "opened": opened, "observed": self.route(),
             "evidence": evidence or self.evidence(), "request_sha256": req}
        b.update(patch)
        return self.h.kernel.cf_send_admit(self.sign("cf-send-admit", b))

    def outcome2(self, seq, session, req="1" * 64, **fields):
        f = {"outcome": "validated", "upstream": True, "status": 200, "code": None, "response_sha256": "2" * 64, "phase": "validated"}
        f.update(fields)
        b = {"api": API, "store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
             "session": session, "seq": seq, "request_sha256": req, **f}
        return self.h.kernel.cf_send_outcome(self.sign("cf-send-outcome", b))

    def delivery2(self, seq, session, req="1" * 64, resp="2" * 64, delivered=True, **patch):
        b = {"api": API, "store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
             "session": session, "seq": seq, "request_sha256": req, "response_sha256": resp, "delivered": delivered}
        b.update(patch)
        return self.h.kernel.cf_send_delivery(self.sign("cf-send-delivery", b))

    def ready_direct(self):
        self.admit2(); assert self.native_exec()["ok"] is True
        return self.hello()["session"]

    def one_validated(self, session, req="1" * 64, resp="2" * 64, seq=1):
        o = self.open2(seq, session, req=req)
        self.admit2_send(seq, session, o["opened"], req=req)
        return self.outcome2(seq, session, req=req, response_sha256=resp)

    def status(self):
        return self.h.kernel.cf_send_status(self.effect)["sends"]

    def sessions(self):
        return len(self.h.sql("SELECT 1 FROM events WHERE subject=? AND kind='CF_BRIDGE_SESSION'", (self.effect,)))

    def events(self):
        return self.h.sql("SELECT count(*) FROM events")[0][0]

    def ledger_sends2(self):
        rows = self.h.sql("SELECT kind,payload FROM events WHERE subject=? AND kind LIKE 'CF_SEND_%' ORDER BY seq", (self.effect,))
        out = {}
        for kind, payload in rows:
            v = json.loads(payload); out.setdefault(v["seq"], {})[kind] = v
        return [{"seq": s, "request_sha256": v["CF_SEND_OPENED"]["request_sha256"],
                 "response_sha256": v["CF_SEND_DELIVERY"]["response_sha256"], "evidence": v["CF_SEND_ADMITTED"]["evidence"]}
                for s, v in sorted(out.items()) if v.get("CF_SEND_DELIVERY", {}).get("state") == "COMPLETED"]

    def session_id(self):
        rows = self.h.sql("SELECT payload FROM events WHERE subject=? AND kind='CF_BRIDGE_SESSION'", (self.effect,))
        return json.loads(rows[0][0])["session"] if rows else None

    def proof2(self, sends, session=None, attestation=None, **patch):
        p = self.proof(None)
        p["cf"] = {"admission": self.admission, "qualification": digest(self.entry),
                   "session": session or self.session_id(), "sends": sends}
        if attestation is not None:
            p["cf"]["journal_attestation"] = attestation
        p.update(patch)
        return p

    def exact_ledger_sends(self):
        """EXACT Kernel ledger digests of every send, whatever its state (no fake zeros)."""
        rows = self.h.sql("SELECT kind,payload FROM events WHERE subject=? AND kind LIKE 'CF_SEND_%' ORDER BY seq", (self.effect,))
        out = {}
        for kind, payload in rows:
            v = json.loads(payload); out.setdefault(v["seq"], {})[kind] = v
        res = []
        for seq, v in sorted(out.items()):
            resp = v.get("CF_SEND_DELIVERY", {}).get("response_sha256") or v.get("CF_SEND_OUTCOME", {}).get("fields", {}).get("response_sha256")
            res.append({"seq": seq, "request_sha256": v["CF_SEND_OPENED"]["request_sha256"], "response_sha256": resp,
                        "evidence": v["CF_SEND_ADMITTED"]["evidence"]})
        return res

    # ------------------------------------------------ R2: trusted fixture journal observer
    def sign_attestation(self, body, key=None, signer="fixture-journal-observer"):
        payload = {"version": VERSION, "kind": "cf-journal-attestation", "signer": signer, "body": body}
        return {"signer": signer, "kind": "cf-journal-attestation", "body": body,
                "signature": (key or self.observer_key).sign(canonical(payload).encode()).hex()}

    def observe_journal(self, path=None):
        """Explicit trusted fixture observation: T's ACTUAL journal (custody checked, never a copy),
        recovered by the PINNED B31 recoverLaneFromProfile under Node, unchanged across the read.
        Returns an observer-signed attestation, or raises AssertionError (the observer refuses)."""
        jpath = Path(path) if path else self.journal()
        if jpath != self.jdir / f"{self.sub['operation']}.jsonl":
            raise AssertionError("observer refuses: not the trusted journal path")
        d, f = os.lstat(self.jdir), os.lstat(jpath)
        import stat as st
        if (d.st_uid, st.S_IMODE(d.st_mode)) != (self.ids.T[0], 0o700) or not st.S_ISREG(f.st_mode) \
                or (f.st_uid, st.S_IMODE(f.st_mode), f.st_nlink) != (self.ids.T[0], 0o600, 1):
            raise AssertionError("observer refuses: journal custody")
        before = jpath.read_bytes()
        rec = self.run([], [], mode="recover")["recovery"]
        if jpath.read_bytes() != before:
            raise AssertionError("observer refuses: journal changed during observation")
        if rec.get("journal") != "OK" or rec.get("authority") != "VERIFIED" or rec.get("operation") != self.sub["operation"]:
            raise AssertionError("observer refuses: pinned recovery is not OK/VERIFIED: " + json.dumps(rec))
        if not rec["sends"] or any(x["state"] != "COMPLETED" for x in rec["sends"]):
            raise AssertionError("observer refuses: not every send COMPLETED in Timon's journal: " + json.dumps(rec["sends"]))
        rows = [json.loads(x) for x in before.decode().splitlines()]
        created = rows[0]["data"]
        session = [r["data"]["session"] for r in rows if r["kind"] == "OPEN"][0]
        req = {r["data"]["ordinal"]: r["data"]["request_sha256"] for r in rows if r["kind"] == "ADMIT_REQUESTED"}
        resp = {r["data"]["ordinal"]: r["data"]["response_sha256"] for r in rows if r["kind"] == "DELIVERY"}
        body = {"version": "aios.cf-journal-attestation.v1", "store": self.h.ledger.store_id, "effect": self.effect,
                "operation": created["operation"], "admission": created["admission"], "session": session,
                "mission": created["mission"], "agent": created["agent"], "bridge_profile_sha256": created["bridge_profile_sha256"],
                "fence_profile_sha256": created["fence_profile_sha256"], "timon_commit": B31_COMMIT, "timon_tree": B31_TREE,
                "journal_sha256": sha(before), "closed": rows[-1]["kind"] == "CLOSE", "recovery": rec["authority"],
                "sends": [{"ordinal": x["ordinal"], "state": x["state"], "request_sha256": req[x["ordinal"]],
                           "response_sha256": resp[x["ordinal"]]} for x in rec["sends"]]}
        if body["closed"] is not True:
            raise AssertionError("observer refuses: lane not closed")
        return self.sign_attestation(body)

    # ------------------------------------------------------------ real processes
    def layout(self):
        i = self.ids
        os.chmod(self.b, 0o755)
        self.rdir = self.b / "receiver"; self.rdir.mkdir(mode=0o750)
        os.chown(self.rdir, i.R[0], i.G); os.chmod(self.rdir, 0o750)
        self.sock = self.rdir / "bridge.sock"
        self.jdir = self.b / "journal"; self.jdir.mkdir(mode=0o700)
        os.chown(self.jdir, i.T[0], i.T[1])
        self.pdir = self.b / "profile"; self.pdir.mkdir(mode=0o755)
        self.fence = self.pdir / "fence.json"; self.fence.write_bytes(self.profile_raw); os.chmod(self.fence, 0o644)
        os.chown(self.fence, i.R[0], i.R[1])
        self.key_path = self.rdir / "receiver.key"
        self.key_path.write_text(self.h.keys["receiver"].private_bytes_raw().hex())
        os.chown(self.key_path, i.R[0], i.R[1]); os.chmod(self.key_path, 0o600)
        self.ev_key = self.rdir / "evidence-source.key"
        self.ev_key.write_text(self.source_key.private_bytes_raw().hex())
        os.chown(self.ev_key, i.R[0], i.R[1]); os.chmod(self.ev_key, 0o600)
        self.kdir = self.b / "kernel-sock"; self.kdir.mkdir(mode=0o711); os.chmod(self.kdir, 0o711)
        self.ksock = self.kdir / "kernel.sock"
        self.wire.write_text(""); os.chown(self.wire, i.T[0], i.T[1]); os.chmod(self.wire, 0o600)
        self.profile = self.pdir / "bridge-profile.json"
        self.pub = self.h.keys["receiver"].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.profile_fields = {"version": "timon.cf-bridge-profile.v1", "operation": self.sub["operation"], "mission": MISSION,
                               "agent": AGENT, "admission": self.admission, "fence_profile_sha256": sha(self.profile_raw),
                               "authority_signer": "receiver", "authority_key": self.pub, "authority_socket": str(self.sock),
                               "authority_uid": i.R[0], "authority_gid": i.G}
        cfb().write_bridge_profile(self.profile, self.profile_fields)
        os.chown(self.profile, i.R[0], i.G); os.chmod(self.profile, 0o640 if i.multi else 0o644)

    def start_kernel_service(self):
        service = KernelService(self.h.kernel, {"receiver": self.ids.R[0]}, public_timon_review=digest(self.plan),
                                public_timon_mode="native-backend")
        if self.ksock.exists():
            self.ksock.unlink()
        self.service = LocalServer(self.ksock, service.handler())
        if self.ids.multi:
            os.chown(self.ksock, 0, self.ids.KG)
        threading.Thread(target=self.service.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def stop_kernel_service(self):
        if self.service is not None:
            self.service.shutdown(); self.service.server_close(); self.service = None

    def new_kernel(self, observers=None):
        # The observer registry exists from R2 on; an older candidate (192ea9c) is still built so that its
        # regressions fail for their own reason (unattested receipt accepted), not on a constructor error.
        kw = {"cf_journal_observers": self.observers if observers is None else observers} if _observer_param() else {}
        return Kernel(Ledger(self.h.path), self.h.principals, self.h.witness, clock=lambda: self.h.time, anchor=self.h.anchor,
                      cf_qualifications=(self.entry,) if self.entry else (), cf_clock_ms=lambda: self.ms, **kw)

    def restart_kernel(self):
        self.stop_kernel_service()
        self.h.kernel = self.new_kernel()
        self.start_kernel_service()

    def binding(self):
        return {"store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
                "submission": digest(self.sub), "admission": self.admission, "mission": MISSION, "agent": AGENT,
                "route": self.route()}

    def start_receiver(self, *, faults=None, evidence="good", ask=False, same_uid=None, io_deadline_ms=FIX_IO_DEADLINE_MS):
        i = self.ids
        cfg = {"socket": str(self.sock), "gid": i.G, "timon_uid": i.T[0], "signer": "receiver", "key": str(self.key_path),
               "profile": str(self.profile), "profile_owners": [i.R[0]], "kernel_socket": str(self.ksock), "kernel_uid": os.getuid(),
               "binding": self.binding(), "io_deadline_ms": io_deadline_ms, "clock": self.clock(), "faults": faults or {},
               "evidence": {"key": str(self.ev_key), "source": "fixture-free-evidence-source", "account": ACCOUNT,
                            "token_id": TOKEN_ID, "model": MODEL, "mode": evidence, "ask": ask}}
        if (i.R[0] == i.T[0]) if same_uid is None else same_uid:
            cfg["same_uid_fixture"] = "TEST-ONLY-fixture"
        path = self.b / "receiver-config.json"
        path.write_text(json.dumps(cfg)); os.chmod(path, 0o644)
        if self.sock.exists():
            self.sock.unlink()
        self.lines = queue.Queue()
        p = subprocess.Popen([sys.executable, "-I", str(CHILD), str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, cwd="/", **as_ids((i.R[0], i.R[1], (i.KG,) if i.multi else ())))
        self.receiver_proc = p

        def pump():
            for line in p.stdout:
                line = line.rstrip("\n")
                if line.startswith("EVIDENCE "):
                    n = int(line.split()[1])
                    mode = self.on_evidence(self, n) if self.on_evidence else "good"
                    p.stdin.write(json.dumps({"mode": mode}) + "\n"); p.stdin.flush()
                self.lines.put(line)
        threading.Thread(target=pump, daemon=True).start()
        deadline = time.monotonic() + 30
        while True:
            try:
                line = self.lines.get(timeout=0.5)
            except queue.Empty:
                if p.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError("receiver did not start: " + (p.stderr.read() if p.poll() is not None else "timeout"))
                continue
            if line.startswith("READY "):
                assert line.split()[1] == self.pub
                return p

    def stop_receiver(self):
        p = self.receiver_proc
        if p is not None:
            if p.poll() is None:
                p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill(); p.wait()
            self.receiver_proc = None

    def receiver_log(self):
        out = []
        while True:
            try:
                out.append(self.lines.get_nowait())
            except queue.Empty:
                return out

    def setup(self, *, faults=None, evidence="good", ask=False, admit=True):
        if admit:
            self.admit2()
        assert self.native_exec()["ok"] is True
        self.layout(); self.start_kernel_service()
        self.start_receiver(faults=faults, evidence=evidence, ask=ask)
        return self

    def close(self):
        self.stop_receiver(); self.stop_kernel_service()

    def run(self, requests, upstream, *, timeout_ms=FIX_TIMEOUT_MS, mode="run", journal=None, profile=None, vouched=None):
        pinned_timon()
        i = self.ids
        self.runs += 1
        cfg = {"timon": str(TIMON), "profile": str(profile or self.profile), "journalDir": str(journal or self.jdir),
               "wire": str(self.wire), "trustedOwners": [i.R[0]], "vouched": vouched or [self.pub], "agent": AGENT,
               "mission": MISSION, "fenceSha": sha(self.profile_raw), "fenceProfile": str(self.fence), "model": MODEL,
               "bindingSha": self.entry["binding_sha256"], "endpoint": ENDPOINT, "credential": TOKEN,
               "requestTimeoutMs": timeout_ms, "clock": self.clock(), "sameUid": i.R[0] == i.T[0],
               "requests": requests, "upstream": upstream, "mode": mode}
        path = self.b / f"harness-{self.runs}.json"
        path.write_text(json.dumps(cfg)); os.chmod(path, 0o644)
        p = subprocess.run(["node", "--experimental-transform-types", "--no-warnings", str(HARNESS), str(path)],
                           capture_output=True, text=True, timeout=120, cwd="/", **as_ids(i.T))
        msgs = [json.loads(x) for x in p.stdout.splitlines() if x.startswith("{")]
        done = [m for m in msgs if m.get("done") or "recovery" in m]
        assert p.returncode == 0 and done, p.stdout + p.stderr
        r = done[-1]
        r["receipt_lines"] = [m["receipt"] for m in msgs if "receipt" in m]
        r["clients"] = [m["status"] for m in msgs if "client" in m]
        r["wire_file"] = self.wire_count()
        return r

    def journal(self):
        return self.jdir / f"{self.sub['operation']}.jsonl"


@pytest.fixture
def tmp_path():
    """Module-local temp storage for AF_UNIX fixture paths, independent of pytest basetemp.

    Linux socket addresses must fit a short fixed-length pathname. Descriptive
    test directories under nested CI workspace roots may exceed it before
    the receiver starts. Keep the fixture private and short rather than
    changing receiver deadlines or assertions.
    """
    parent = "/tmp" if sys.platform.startswith("linux") else None
    with tempfile.TemporaryDirectory(prefix="b32-", dir=parent) as directory:
        yield Path(directory)


def test_socket_fixture_is_short_and_private(tmp_path):
    assert len(os.fsencode(tmp_path / "w0" / "b32" / "kernel-sock" / "kernel.sock")) < 100
    assert tmp_path.stat().st_mode & 0o077 == 0


@pytest.fixture
def world(tmp_path):
    made = []

    def make(**kw):
        w = World32(tmp_path / f"w{len(made)}", **kw)
        made.append(w)
        return w
    yield make
    for w in made:
        w.close()


def timon_states(r):
    return [(s["ordinal"], s["state"]) for s in r.get("states", [])]


def recovered(r):
    rec = r["recovery"]
    return rec.get("authority"), [(s["ordinal"], s["state"]) for s in rec.get("sends", [])]


# ----------------------------------------------------------------- raw bridge client (acts as Timon T)
def raw(sock_path, data, *, read=True):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(str(sock_path))
        s.sendall(data)
        if not read:
            return None
        head = b""
        while len(head) < 4:
            part = s.recv(4 - len(head))
            if not part:
                return None
            head += part
        n = struct.unpack("!I", head)[0]
        body = b""
        while len(body) < n:
            part = s.recv(n - len(body))
            if not part:
                return None
            body += part
        return json.loads(body)
    except (ConnectionError, socket.timeout, OSError):
        return None
    finally:
        s.close()


def frame(obj=None, *, raw_bytes=None):
    b = raw_bytes if raw_bytes is not None else canonical(obj).encode()
    return struct.pack("!I", len(b)) + b


def hello_request(w, **patch):
    body = {"version": "timon.cf-bridge.v1", "operation": w.sub["operation"], "mission": MISSION, "agent": AGENT,
            "admission": w.admission, "fence_profile_sha256": sha(w.profile_raw), "bridge_profile_sha256": sha(w.profile.read_bytes()),
            "binding_sha256": w.entry["binding_sha256"], "model": MODEL, "broker_instance": os.urandom(32).hex(),
            "nonce": os.urandom(32).hex()}
    body.update(patch)
    return {"kind": "cf-bridge-hello", "body": {k: v for k, v in body.items() if v is not ...}}


def admit_request(w, session, ordinal=1, req="1" * 64, nbytes=100, **patch):
    body = {"version": "timon.cf-bridge.v1", "session": session, "operation": w.sub["operation"], "mission": MISSION,
            "admission": w.admission, "ordinal": ordinal, "request_sha256": req, "request_bytes": nbytes, "nonce": os.urandom(32).hex()}
    body.update(patch)
    return {"kind": "cf-bridge-admit", "body": {k: v for k, v in body.items() if v is not ...}}


def outcome_request(w, session, ordinal=1, req="1" * 64, **patch):
    body = {"version": "timon.cf-bridge.v1", "session": session, "operation": w.sub["operation"], "mission": MISSION,
            "ordinal": ordinal, "request_sha256": req, "outcome": "validated", "upstream": True, "status": 200, "code": None,
            "response_sha256": "2" * 64, "phase": "validated", "nonce": os.urandom(32).hex()}
    body.update(patch)
    return {"kind": "cf-bridge-outcome", "body": body}


def delivery_request(w, session, ordinal=1, req="1" * 64, resp="2" * 64, delivered=True, **patch):
    body = {"version": "timon.cf-bridge.v1", "session": session, "operation": w.sub["operation"], "mission": MISSION,
            "ordinal": ordinal, "request_sha256": req, "response_sha256": resp, "delivered": delivered, "nonce": os.urandom(32).hex()}
    body.update(patch)
    return {"kind": "cf-bridge-delivery", "body": body}


def verify_ack(w, answer_, kind):
    """The answer is an envelope signed by the receiver key over the B31 domain, or None."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(answer_, dict) or set(answer_) != {"signer", "kind", "body", "signature"}:
        return None
    payload = {"version": "timon.cf-bridge.v1", "signer": answer_["signer"], "kind": answer_["kind"], "body": answer_["body"]}
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(w.pub)).verify(bytes.fromhex(answer_["signature"]), canonical(payload).encode())
    assert answer_["kind"] == kind and answer_["signer"] == "receiver"
    return answer_["body"]


# ======================================================================= G01
def test_G01_e2e_one_request_one_durable_delivery_one_receipt(world):
    w = world().setup()
    r = w.run([chat()], [answer()])
    assert "lane_error" not in r, r
    assert r["wire"] == 1 and r["wire_file"] == 1 and r["upstreamCalls"] == 1
    assert w.status() == [{"seq": 1, "state": "COMPLETED"}] and w.sessions() == 1
    assert timon_states(r) == [(1, "COMPLETED")]
    assert recovered(r) == ("VERIFIED", [(1, "COMPLETED")])
    wire = [json.loads(x) for x in w.wire.read_text().splitlines()]
    sends = w.ledger_sends2()
    assert len(sends) == 1 and sends[0]["request_sha256"] == wire[0]["sha256"]
    rec = [x for x in r["receipt_lines"] if x["requestSha256"] is not None]
    assert len(rec) == 1 and rec[0]["outcome"] == "completed" and rec[0]["sendSeq"] == 1
    assert w.h.kernel.cf_send_receipt_check(w.effect, rec[0])["consistent"] is True
    with pytest.raises(Denied, match="attestation"):  # R2: the Kernel's own delivery record is not enough
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends)))
    att = w.observe_journal()  # real Timon journal, pinned B31 recovery: VERIFIED, COMPLETED
    assert w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends, attestation=att))) == "OBSERVED"
    assert len(w.h.sql("SELECT 1 FROM proofs WHERE subject=? AND kind='receipt'", (w.effect,))) == 1
    with pytest.raises(Denied):  # a second receipt, or the same one again under another proof, never doubles
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends + sends)))


# ======================================================================= G02
def test_G02_two_turn_tool_flow_exactly_two(world):
    w = world(budget=2).setup()
    r = w.run([chat(tools=TOOLS), turn2()], [answer(content=None, finish="tool_calls", tool_calls=TOOL), answer(cid="cmpl-2")])
    assert r["wire"] == 2 and w.wire_count() == 2
    assert w.status() == [{"seq": 1, "state": "COMPLETED"}, {"seq": 2, "state": "COMPLETED"}]
    assert timon_states(r) == [(1, "COMPLETED"), (2, "COMPLETED")]
    sends = w.ledger_sends2()
    assert len(sends) == 2 and sends[0]["request_sha256"] != sends[1]["request_sha256"]
    att = w.observe_journal()
    assert [x["ordinal"] for x in att["body"]["sends"]] == [1, 2]
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends[:1], attestation=att)))
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends)))
    assert w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends, attestation=att))) == "OBSERVED"


def test_G02_budget_one_exactly_one_second_turn_held(world):
    w = world(budget=1).setup()
    r = w.run([chat(tools=TOOLS), turn2()], [answer(content=None, finish="tool_calls", tool_calls=TOOL), answer(cid="cmpl-2")])
    assert r["wire"] == 1 and w.wire_count() == 1
    assert w.status() == [{"seq": 1, "state": "COMPLETED"}]
    assert r["receipt_lines"][-1]["outcome"] == "held"


def test_G02_no_advance_after_validated_without_delivery(world):
    w = world(budget=2)
    s = w.ready_direct()
    assert w.one_validated(s) == "VALIDATED"
    assert w.status() == [{"seq": 1, "state": "VALIDATED"}]
    with pytest.raises(Denied):
        w.open2(2, s, req="3" * 64)
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2([{"seq": 1, "request_sha256": "1" * 64, "response_sha256": "2" * 64, "evidence": "0" * 64}])))


# ======================================================================= G03
def test_G03_duplicate_hello_same_or_new_nonce_and_other_broker_refused(world):
    w = world().setup()
    r = w.run([], [])
    assert "lane_error" not in r and w.sessions() == 1
    created = json.loads(w.journal().read_text().splitlines()[0])["data"]
    same = hello_request(w, nonce=created["hello_nonce"], broker_instance=created["broker_instance"])
    for req in (same, hello_request(w), hello_request(w, broker_instance=created["broker_instance"])):
        a = raw(w.sock, frame(req))
        assert a is None or a.get("ok") is False
    assert w.sessions() == 1 and w.wire_count() == 0


def test_G03_erased_journal_or_new_broker_instance_never_a_second_session(world):
    w = world().setup()
    assert "lane_error" not in w.run([], [])
    w.journal().unlink()
    r = w.run([chat()], [answer()])
    assert "lane_error" in r and r["wire"] == 0
    assert w.sessions() == 1 and w.wire_count() == 0 and w.status() == []


def test_G03_two_concurrent_hellos_one_session(world):
    w = world().setup()
    out = []
    reqs = [hello_request(w), hello_request(w)]
    ts = [threading.Thread(target=lambda q=q: out.append(raw(w.sock, frame(q)))) for q in reqs]
    [t.start() for t in ts]; [t.join(20) for t in ts]
    acks = [a for a in out if isinstance(a, dict) and "signature" in a]
    assert len(acks) == 1 and verify_ack(w, acks[0], "cf-bridge-hello-ack")["max_sends"] == 1
    assert w.sessions() == 1
    r = w.run([chat()], [answer()])  # the operation is spent: Timon itself gets no second session
    assert "lane_error" in r and w.wire_count() == 0 and w.sessions() == 1


def test_G03_receiver_crash_after_commit_before_ack_then_restart(world):
    w = world().setup(faults={"after:cf-bridge-session": "crash"})
    r = w.run([chat()], [answer()])
    assert "lane_error" in r and r["wire"] == 0
    assert w.sessions() == 1  # committed before the crash
    w.stop_receiver(); w.start_receiver()
    w.journal().unlink()  # even a wiped Timon journal gets no session again
    r2 = w.run([chat()], [answer()])
    assert "lane_error" in r2 and w.wire_count() == 0 and w.sessions() == 1 and w.status() == []


# ======================================================================= G04 (real UIDs)
MULTI = {"R": (47201, 47210, ()), "T": (47202, 47210, ()), "G": 47210, "KG": 47211}
A_IDS, X_IDS = (47203, 47203, ()), (47204, 47210, ())

PROBE = r"""
import json,os,socket,struct,sys
sock,key,journal,profile=sys.argv[1:5]
def code(f):
    try:f();return "OPEN"
    except OSError as e:return __import__("errno").errorcode.get(e.errno,str(e))
out={"readKey":code(lambda:open(key,"rb").read()),"readJournal":code(lambda:open(journal,"rb").read()),
     "readProfile":code(lambda:open(profile,"rb").read())}
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(10)
try:
    s.connect(sock);out["connect"]="CONNECTED"
    b=json.dumps({"kind":"cf-bridge-hello","body":{}},separators=(",",":"),sort_keys=True).encode()
    s.sendall(struct.pack("!I",len(b))+b);h=s.recv(4)
    out["answer"]=s.recv(struct.unpack("!I",h)[0]).decode() if len(h)==4 else ""
except OSError as e:out.setdefault("connect",__import__("errno").errorcode.get(e.errno,str(e)))
print(json.dumps(out))
"""


def probe(w, ids):
    p = subprocess.run([sys.executable, "-I", "-c", PROBE, str(w.sock), str(w.key_path), str(w.journal()), str(w.profile)],
                       capture_output=True, text=True, timeout=30, cwd="/", **as_ids(ids))
    return json.loads(p.stdout)


@pytest.mark.b32_multiuid
def test_G04_real_uids_receiver_timon_agent_group_member(tmp_path):
    if os.geteuid() != 0:
        if os.environ.get("B32_REQUIRE_MULTIUID") == "1":
            pytest.fail("multi-UID gate required but not root")
        pytest.skip("NOT RUN: real multi-UID test needs root (CI gate scripts/b32_ci_gate.py requires it)")
    base = Path("/tmp") / f"b32-uid-{os.getpid()}-{time.time_ns()}"
    base.mkdir(mode=0o755)
    try:
        w = World32(tmp_path / "w", ids=Ids(MULTI), base=base)
        try:
            w.setup()
            r = w.run([chat()], [answer()])
            assert "lane_error" not in r, r
            assert r["wire"] == 1 and w.wire_count() == 1 and w.status() == [{"seq": 1, "state": "COMPLETED"}]
            assert recovered(r) == ("VERIFIED", [(1, "COMPLETED")])
            st = {"key": os.stat(w.key_path), "dir": os.stat(w.rdir), "sock": os.stat(w.sock)}
            assert (st["key"].st_uid, st["key"].st_mode & 0o777) == (47201, 0o600)
            assert (st["dir"].st_uid, st["dir"].st_gid, st["dir"].st_mode & 0o777) == (47201, 47210, 0o750)
            assert (st["sock"].st_uid, st["sock"].st_gid, st["sock"].st_mode & 0o777) == (47201, 47210, 0o660)
            agent, member, timon = probe(w, A_IDS), probe(w, X_IDS), probe(w, MULTI["T"])
            same = probe(w, MULTI["R"])
            # Agent A: no socket, no journal, no key, no profile.
            assert [agent["connect"], agent["readKey"], agent["readJournal"], agent["readProfile"]] == ["EACCES"] * 4
            # Group member X (G, not T): may connect, SO_PEERCRED refuses it; still no key, no journal.
            assert member["connect"] == "CONNECTED" and '"ok":false' in member["answer"] and "peer" in member["answer"]
            assert [member["readKey"], member["readJournal"]] == ["EACCES", "EACCES"]
            # Timon T: never the receiver key.
            assert timon["readKey"] == "EACCES" and timon["connect"] == "CONNECTED"
            # Receiver's own uid R as a client: same uid refused.
            assert same["connect"] == "CONNECTED" and '"ok":false' in same["answer"]
            log = "\n".join(w.receiver_log())
            assert '"uid": 47204' in log and '"uid": 47201' in log
            assert w.sessions() == 1 and w.wire_count() == 1
            # A receiver configured with T == R refuses to start (no TEST-ONLY flag).
            w.stop_receiver()
            w.ids.T = MULTI["R"]
            with pytest.raises(AssertionError, match="did not start"):
                w.start_receiver(same_uid=False)
            counts = {"probes": 4, "wire": w.wire_count(), "sessions": w.sessions()}
            assert counts == {"probes": 4, "wire": 1, "sessions": 1}
        finally:
            w.close()
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_G04_group_holding_others_than_R_and_T_refused():
    import grp
    import pwd
    me = pwd.getpwuid(os.getuid())
    try:
        grp.getgrgid(me.pw_gid)
    except KeyError:
        pytest.fail("this uid's primary group is not in the local database")
    assert cfb().group_members_problem(me.pw_gid, {me.pw_uid}) is None
    assert cfb().group_members_problem(me.pw_gid, set()) is not None


# ======================================================================= G05
HELLO_TAMPER = {"operation": "0" * 64, "mission": "00000000-0000-4000-8000-000000000009", "agent": "other-agent",
                "admission": "0" * 64, "fence_profile_sha256": "0" * 64, "bridge_profile_sha256": "0" * 64,
                "binding_sha256": "0" * 64, "model": "@cf/other/model", "nonce": ..., "version": "timon.cf-bridge.v0"}


def test_G05_tampered_hello_refused_without_side_effect_then_genuine_opens(world):
    w = world().setup()
    for field, value in HELLO_TAMPER.items():
        a = raw(w.sock, frame(hello_request(w, **{field: value})))
        assert a is None or a.get("ok") is False, field
    assert w.sessions() == 0
    r = w.run([chat()], [answer()])
    assert "lane_error" not in r and r["wire"] == 1 and w.status() == [{"seq": 1, "state": "COMPLETED"}]


ADMIT_TAMPER = {"session": "0" * 64, "operation": "0" * 64, "mission": "00000000-0000-4000-8000-000000000009",
                "admission": "0" * 64, "ordinal": 2, "request_sha256": "x" * 64, "request_bytes": 0, "nonce": ...}


def test_G05_tampered_admit_outcome_delivery_refused_no_false_proof(world):
    w = world(budget=2).setup()
    assert "lane_error" not in w.run([], [])
    s = w.session_id()
    for field, value in ADMIT_TAMPER.items():
        req = admit_request(w, s)
        req["body"][field] = value
        req["body"] = {k: v for k, v in req["body"].items() if v is not ...}
        a = raw(w.sock, frame(req))
        assert a is None or a.get("ok") is False, field
    assert w.status() == []
    ack = verify_ack(w, raw(w.sock, frame(admit_request(w, s))), "cf-bridge-admit-ack")  # genuine control
    assert ack["ordinal"] == 1 and type(ack["expires_at_ms"]) is int and w.status() == [{"seq": 1, "state": "UNKNOWN"}]
    for patch in ({"request_sha256": "3" * 64}, {"phase": "terminal"}, {"status": 500}, {"outcome": "completed"},
                  {"response_sha256": None}, {"upstream": False}, {"session": "0" * 64}, {"ordinal": 2}):
        req = outcome_request(w, s)
        req["body"].update(patch)
        a = raw(w.sock, frame(req))
        assert a is None or a.get("ok") is False, patch
    assert verify_ack(w, raw(w.sock, frame(outcome_request(w, s))), "cf-bridge-outcome-ack")["state"] == "VALIDATED"
    for patch in ({"resp": "4" * 64}, {"req": "3" * 64}, {"ordinal": 2}):
        a = raw(w.sock, frame(delivery_request(w, s, **patch)))
        assert a is None or a.get("ok") is False, patch
    assert w.status() == [{"seq": 1, "state": "VALIDATED"}]
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2([{"seq": 1, "request_sha256": "1" * 64, "response_sha256": "4" * 64, "evidence": "0" * 64}])))
    assert w.wire_count() == 0


def test_G05_ack_by_other_key_refused_by_pinned_timon_zero_wire(world):
    w = world().setup()
    other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    prof = w.pdir / "other-profile.json"
    cfb().write_bridge_profile(prof, {**w.profile_fields, "authority_key": other})
    r = w.run([chat()], [answer()], profile=prof, vouched=[other])
    assert "lane_error" in r and r["wire"] == 0 and w.wire_count() == 0


@pytest.mark.parametrize("kind", ["cf-bridge-session", "cf-send-open", "cf-send-delivery"])
def test_G05_kernel_refuses_v2_ops_signed_by_another_role(world, kind):
    w = world()
    w.admit2(); assert w.native_exec()["ok"] is True
    body = w.hello_body() if kind == "cf-bridge-session" else {"api": API}
    with pytest.raises(Denied):
        getattr(w.h.kernel, {"cf-bridge-session": "cf_bridge_hello", "cf-send-open": "cf_send_open",
                             "cf-send-delivery": "cf_send_delivery"}[kind])(w.sign(kind, body, signer="worker"))
    assert w.sessions() == 0


# ======================================================================= G06
@pytest.mark.parametrize("mode", ["none", "bad-signature", "stale", "paid", "unknown-source", "not-authoritative"])
def test_G06_bad_evidence_zero_wire(world, mode):
    w = world().setup(evidence=mode)
    r = w.run([chat(), chat()], [answer(), answer()])
    assert r["wire"] == 0 and w.wire_count() == 0
    assert w.status() == [{"seq": 1, "state": "NOT_ADMITTED"}]
    assert r["receipt_lines"][0]["outcome"] == "held"


def test_G06_reused_evidence_refused_second_send(world):
    w = world(budget=2).setup(ask=True)
    w.on_evidence = lambda world_, n: "good" if n == 1 else "reuse"
    r = w.run([chat(tools=TOOLS), turn2()], [answer(content=None, finish="tool_calls", tool_calls=TOOL), answer(cid="cmpl-2")])
    assert r["wire"] == 1 and w.wire_count() == 1
    assert w.status() == [{"seq": 1, "state": "COMPLETED"}, {"seq": 2, "state": "NOT_ADMITTED"}]


@pytest.mark.parametrize("inject", ["revoke", "graph-stop", "withdraw", "deadline"])
def test_G06_stop_between_open_and_admit_zero_wire(world, inject):
    w = world(timeout_ms=1500).setup(ask=True)

    def hook(world_, n):
        h = world_.h
        if inject == "revoke":
            h.kernel.revoke(h.sign("owner", "revoke", {"domain": "permit", "subject": "repo-p"}))
        elif inject == "graph-stop":
            stop = h.sign("owner", "mission-graph-stop", {"store": h.ledger.store_id, "graph": world_.c["graph"]})
            h.anchor.record_graph_stop(h.ledger.store_id, world_.c["graph"], stop)
        elif inject == "withdraw":
            call(h, "owner", "cf-qualification-withdraw", {"store": h.ledger.store_id, "qualification": digest(world_.entry)})
        elif inject == "deadline":
            time.sleep(1.7)
        return "good"
    w.on_evidence = hook
    r = w.run([chat()], [answer()], timeout_ms=FIX_TIMEOUT_MS)
    assert r["wire"] == 0 and w.wire_count() == 0
    assert w.status() == [{"seq": 1, "state": "NOT_ADMITTED"}]


# ======================================================================= G07
@pytest.mark.parametrize("fault,kernel_state", [
    ({"after:cf-send-outcome": "refuse"}, "VALIDATED"),
    ({"before:cf-send-outcome": "crash"}, "UNKNOWN"),
    ({"before:cf-send-delivery": "crash"}, "VALIDATED"),
    ({"after:cf-send-delivery": "refuse"}, "COMPLETED"),
], ids=["validated-ack-lost", "crash-before-validation", "crash-before-delivery", "delivery-ack-lost"])
def test_G07_after_send_ack_loss_or_crash_one_wire_no_replay(world, fault, kernel_state):
    w = world(budget=2).setup(faults=fault)
    r = w.run([chat(), chat()], [answer(), answer()])
    assert r["wire"] == 1 and w.wire_count() == 1
    assert w.status() == [{"seq": 1, "state": kernel_state}]
    assert all(s != "COMPLETED" for _, s in timon_states(r)) and recovered(r)[1] in ([(1, "UNKNOWN")],)
    assert any(x["outcome"] in ("unknown-unpersisted", "unknown-undelivered") for x in r["receipt_lines"])
    exact = w.exact_ledger_sends()  # R2: EXACT Kernel ledger proof, never fake digests
    assert exact[0]["request_sha256"] == json.loads(w.wire.read_text())["sha256"]
    assert (exact[0]["response_sha256"] is None) == (kernel_state == "UNKNOWN")
    with pytest.raises(AssertionError, match="observer refuses"):  # Timon's journal does not recover COMPLETED
        w.observe_journal()
    untrusted = w.sign_attestation({"forged": True}, key=Ed25519PrivateKey.generate(), signer="other-observer")

    def refused():
        for att in (None, untrusted):
            with pytest.raises(Denied):
                w.h.kernel.receive_cooperative(w.receipt(w.proof2(exact, attestation=att)))
    refused()
    w.stop_receiver(); w.start_receiver()
    r2 = w.run([chat()], [answer()])
    assert "lane_error" in r2 and w.wire_count() == 1
    w.restart_kernel()
    refused()
    assert w.status() == [{"seq": 1, "state": kernel_state}] and w.effect_state() == "SUBMITTING" and w.wire_count() == 1


# ======================================================================= G08
def test_G08_delivery_false_conflicting_duplicate_out_of_order(world):
    w = world(budget=3)
    s = w.ready_direct()
    o = w.open2(1, s)
    with pytest.raises(Denied):  # outcome before admission
        w.outcome2(1, s)
    w.admit2_send(1, s, o["opened"])
    with pytest.raises(Denied):  # delivery before outcome
        w.delivery2(1, s)
    assert w.outcome2(1, s) == "VALIDATED"
    with pytest.raises(Denied):  # identical outcome again: no second record
        w.outcome2(1, s)
    with pytest.raises(Denied):  # conflicting late outcome
        w.outcome2(1, s, outcome="unknown-timeout", phase="terminal", status=None, response_sha256=None)
    with pytest.raises(Denied):  # conflicting delivery digest
        w.delivery2(1, s, resp="9" * 64)
    assert w.delivery2(1, s, delivered=False) == "UNKNOWN"
    with pytest.raises(Denied):  # no completion after a non-delivery
        w.delivery2(1, s, delivered=True)
    assert w.status() == [{"seq": 1, "state": "UNKNOWN"}]
    assert len(w.h.sql("SELECT 1 FROM events WHERE subject=? AND kind='CF_SEND_DELIVERY'", (w.effect,))) == 1
    with pytest.raises(Denied):
        w.open2(2, s, req="3" * 64)


def test_G08_duplicate_delivery_true_one_completion(world):
    w = world(budget=2)
    s = w.ready_direct()
    w.one_validated(s)
    assert w.delivery2(1, s) == "COMPLETED"
    with pytest.raises(Denied):
        w.delivery2(1, s)
    assert len(w.h.sql("SELECT 1 FROM events WHERE subject=? AND kind='CF_SEND_DELIVERY'", (w.effect,))) == 1


def test_G08_forged_completed_receipt_and_sendseq_mismatch(world):
    w = world(budget=2)
    s = w.ready_direct()
    w.one_validated(s)
    forged = {"seq": 1, "at": "2026-12-30T00:00:00.000Z", "outcome": "completed", "status": 200, "code": None,
              "requestSha256": "1" * 64, "upstream": True, "reason": "valid answer delivered", "sendSeq": 1}
    assert cf().validate_broker_receipt_v2(forged) == forged
    chk = w.h.kernel.cf_send_receipt_check(w.effect, forged)
    assert chk["consistent"] is False and chk["anchored_state"] == "VALIDATED" and chk["retry"] is False
    assert w.status() == [{"seq": 1, "state": "VALIDATED"}]  # a receipt never transitions anything
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2([{"seq": 1, "request_sha256": "1" * 64, "response_sha256": "2" * 64, "evidence": "0" * 64}])))
    w.delivery2(1, s)
    assert w.h.kernel.cf_send_receipt_check(w.effect, forged)["consistent"] is True
    assert w.h.kernel.cf_send_receipt_check(w.effect, {**forged, "sendSeq": 2})["consistent"] is False
    assert w.h.kernel.cf_send_receipt_check(w.effect, {**forged, "requestSha256": "5" * 64})["consistent"] is False
    unk = {**forged, "outcome": "unknown-unpersisted", "reason": "x"}
    assert cf().receipt_state_v2(cf().validate_broker_receipt_v2(unk)) == "UNKNOWN"
    with pytest.raises(cf().CfDenied):  # the B30 8-key v1 shape is not a v2 receipt, and v1 rejects v2
        cf().validate_broker_receipt_v2({k: v for k, v in forged.items() if k != "sendSeq"})
    with pytest.raises(cf().CfDenied):
        cf().validate_broker_receipt(forged)


def test_G08_v1_v2_never_mix_per_effect(world, tmp_path):
    w = world(budget=2)
    s = w.ready_direct()
    with pytest.raises(Denied):  # v1 open on a v2 effect
        w.open(1)
    with pytest.raises(Denied):  # v1 outcome history on a v2 effect
        w.outcome(1, {"seq": 1, "at": "x", "outcome": "completed", "status": 200, "code": None, "requestSha256": "1" * 64,
                      "upstream": True, "reason": "x"})
    w.one_validated(s)
    with pytest.raises(Denied):
        w.open(2)
    # A v1 (B30) admission: no v2 hello, no v2 open.
    v1 = b30.World(tmp_path / "v1")
    v1.admit(); assert v1.native_exec()["ok"] is True
    b = {"api": API, "store": v1.h.ledger.store_id, "effect": v1.effect, "operation": v1.sub["operation"], "admission": v1.admission,
         "mission": MISSION, "agent": AGENT, "submission": digest(v1.sub), "broker_instance": "1" * 64, "hello_nonce": "2" * 64,
         "model": b30.MODEL, "binding_sha256": "b" * 64, "fence_profile_sha256": sha(v1.profile_raw), "bridge_profile_sha256": "c" * 64}
    with pytest.raises(Denied):
        v1.h.kernel.cf_bridge_hello(v1.h.sign("receiver", "cf-bridge-session", b))
    with pytest.raises(Denied):  # a v2 qualification can never admit a v1 operation, nor v1 a v2 one
        World32(tmp_path / "mix").admit()


# ======================================================================= G09
def _ok_hello(w):
    return canonical(hello_request(w)).encode()


MALFORMED = {
    "zero-length": lambda w: struct.pack("!I", 0),
    "over-length": lambda w: struct.pack("!I", 131073) + b"{" * 16,
    "short-body": lambda w: struct.pack("!I", 64) + b'{"kind":',
    "duplicate-key": lambda w: frame(raw_bytes=b'{"body":{},"body":{},"kind":"cf-bridge-hello"}'),
    "invalid-utf8": lambda w: frame(raw_bytes=_ok_hello(w)[:-3] + b'\xff"}}'),
    "non-ascii": lambda w: frame(raw_bytes=_ok_hello(w).replace(AGENT.encode(), "agént".encode())),
    "trailing-bytes": lambda w: frame(hello_request(w)) + b"x",
    "two-frames": lambda w: frame(hello_request(w)) + frame(hello_request(w)),
    "no-nonce": lambda w: frame(hello_request(w, nonce=...)),
    "unknown-field": lambda w: frame({**hello_request(w), "extra": 1}),
    "unknown-body-field": lambda w: frame({"kind": "cf-bridge-hello", "body": {**hello_request(w)["body"], "x": 1}}),
    "float": lambda w: frame(raw_bytes=_ok_hello(w).replace(b'"agent":', b'"x":1.5,"agent":')),
    "non-canonical": lambda w: frame(raw_bytes=json.dumps(hello_request(w), indent=1).encode()),
    "unknown-kind": lambda w: frame({"kind": "cf-bridge-reset", "body": hello_request(w)["body"]}),
    "not-object": lambda w: frame(raw_bytes=b"[1]"),
    "nan": lambda w: frame(raw_bytes=_ok_hello(w).replace(b'"agent":', b'"x":NaN,"agent":')),
}


def test_G09_malformed_frames_fail_closed_kernel_untouched(world):
    w = world().setup()
    before = w.events()
    for name, make in MALFORMED.items():
        a = raw(w.sock, make(w))
        assert a is None or a == {"ok": False, "reason": a.get("reason")} and a["ok"] is False, name
    assert w.events() == before and w.sessions() == 0
    assert verify_ack(w, raw(w.sock, frame(hello_request(w))), "cf-bridge-hello-ack")  # control: the receiver still serves
    assert w.sessions() == 1


def test_G09_codec_unit_strictness():
    b = cfb()
    good = canonical({"kind": "cf-bridge-hello", "body": {"a": 1}}).encode()
    assert b.decode_frame_body(good) == {"kind": "cf-bridge-hello", "body": {"a": 1}}
    for bad in (good + b" ", b'{"kind":"a","kind":"b"}', '{"k":"é"}'.encode(), b'{"a":1e3}', b'{"a":9007199254740993}',
                b'{"a":"\\ud800"}', b"\xef\xbb\xbf" + good):
        with pytest.raises(b.BridgeRefused):
            b.decode_frame_body(bad)


# ======================================================================= G10
def test_G10_session_survives_receiver_and_kernel_restart(world):
    w = world(budget=3).setup()
    r = w.run([chat()], [answer()])
    assert w.status() == [{"seq": 1, "state": "COMPLETED"}]
    s = w.session_id()
    w.stop_receiver(); w.start_receiver()
    ack = verify_ack(w, raw(w.sock, frame(admit_request(w, s, ordinal=2, req="7" * 64))), "cf-bridge-admit-ack")
    assert ack["ordinal"] == 2 and ack["session"] == s
    w.restart_kernel()
    assert verify_ack(w, raw(w.sock, frame(outcome_request(w, s, ordinal=2, req="7" * 64))), "cf-bridge-outcome-ack")["state"] == "VALIDATED"
    assert w.sessions() == 1 and w.wire_count() == 1


def _snapshot(path, dest):
    src, dst = sqlite3.connect(path), sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        src.close(); dst.close()


def _restore(snapshot, path):
    """Roll the ledger back to an earlier snapshot (or swap in another store), through SQLite."""
    _snapshot(snapshot, path)


@pytest.mark.parametrize("damage", ["rollback", "truncate", "swap"])
def test_G10_W_rollback_truncation_swap_fail_closed(world, tmp_path, damage):
    w = world(budget=2)
    w.admit2(); assert w.native_exec()["ok"] is True
    snap = tmp_path / "snap.sqlite"; _snapshot(w.h.path, snap)
    s = w.hello()["session"]
    if damage == "rollback":
        _restore(snap, w.h.path)
    elif damage == "truncate":
        for suffix in ("-wal", "-shm"):
            Path(str(w.h.path) + suffix).unlink(missing_ok=True)
        with open(w.h.path, "r+b") as f:
            f.truncate(4096)
    else:
        other = World32(tmp_path / "other")
        _snapshot(other.h.path, tmp_path / "o.sqlite"); _restore(tmp_path / "o.sqlite", w.h.path)
    with pytest.raises((Denied, sqlite3.Error, ValueError)):
        w.h.kernel = w.new_kernel()
        try:
            w.hello()
        except Denied:
            w.open2(1, s)
            raise AssertionError("open after damage")
        raise AssertionError("second hello after damage")


def test_G10_rollback_e2e_zero_wire(world, tmp_path):
    w = world()
    w.admit2(); assert w.native_exec()["ok"] is True
    snap = tmp_path / "snap.sqlite"; _snapshot(w.h.path, snap)
    w.layout(); w.start_kernel_service(); w.start_receiver()
    assert "lane_error" not in w.run([], [])
    w.stop_kernel_service(); _restore(snap, w.h.path)
    w.restart_kernel()
    jd = w.b / "journal2"; jd.mkdir(mode=0o700); os.chown(jd, w.ids.T[0], w.ids.T[1])
    r = w.run([chat()], [answer()], journal=jd)
    assert "lane_error" in r and r["wire"] == 0 and w.wire_count() == 0


# ======================================================================= G11
G11 = {
    "quota-3036": ([{"status": 429, "body": json.dumps({"errors": [{"code": 3036}]})}], "quota-terminal", "TERMINAL_REFUSED"),
    "paid-only-5035": ([{"status": 403, "body": json.dumps({"errors": [{"code": 5035}]})}], "paid-only-terminal", "TERMINAL_REFUSED"),
    "capacity-3040": ([{"status": 429, "body": json.dumps({"errors": [{"code": 3040}]})}], "capacity-terminal", "TERMINAL_REFUSED"),
    "bare-429": ([{"status": 429, "body": "too many"}], "http-terminal", "UNKNOWN"),
    "generic-500": ([{"status": 500, "body": json.dumps({"errors": [{"code": 3036}]})}], "http-terminal", "UNKNOWN"),
    "timeout": ([{"hang": True}], "unknown-timeout", "UNKNOWN"),
    "truncated-sse": ([{"status": 200, "contentType": "text/event-stream",
                        "chunks": ['data: {"id":"c","model":"%s","choices":[{"index":0,"delta":{"content":"x"}}]}\n\n' % MODEL]}],
                      "unknown-truncated", "UNKNOWN"),
}


@pytest.mark.parametrize("case", sorted(G11))
def test_G11_terminal_codes_exact_else_unknown_no_further_send(world, case):
    upstream, outcome, state = G11[case]
    w = world(budget=3).setup()
    stream = case == "truncated-sse"
    r = w.run([chat(stream=stream)] * 3, upstream, timeout_ms=800 if case == "timeout" else FIX_TIMEOUT_MS)
    assert r["wire"] == 1 and w.wire_count() == 1
    first = [x for x in r["receipt_lines"] if x["requestSha256"] is not None][0]
    assert first["outcome"] == outcome and first["sendSeq"] == 1
    assert w.status() == [{"seq": 1, "state": state}]
    assert [x["outcome"] for x in r["receipt_lines"][1:]] == ["refused-stopped", "refused-stopped"]
    with pytest.raises(Denied):
        w.open2(2, w.session_id(), req="3" * 64)


def test_G11_kernel_requires_exact_status_code_pair(world):
    w = world(budget=1)
    s = w.ready_direct()
    o = w.open2(1, s); w.admit2_send(1, s, o["opened"])
    assert w.outcome2(1, s, outcome="quota-terminal", status=500, code=3036, response_sha256=None, phase="terminal") == "UNKNOWN"
    assert cf().outcome_state_v2({"outcome": "quota-terminal", "upstream": True, "status": 429, "code": 3036,
                                  "response_sha256": None, "phase": "terminal"}) == "TERMINAL_REFUSED"
    assert cf().outcome_state_v2({"outcome": "paid-only-terminal", "upstream": True, "status": 429, "code": 5035,
                                  "response_sha256": None, "phase": "terminal"}) == "UNKNOWN"


# ======================================================================= G12 (controls + HOLD)
def test_G12_v1_historical_flow_still_valid_and_readable(tmp_path):
    w = b30.World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    o = w.open(1); w.admit_send(1, o["opened"])
    rec = {"seq": 1, "at": "2026-12-30T00:00:00.000Z", "outcome": "completed", "status": 200, "code": None,
           "requestSha256": "1" * 64, "upstream": True, "reason": "valid answer delivered"}
    assert w.outcome(1, rec) == "COMPLETED"
    assert w.h.kernel.cf_send_status(w.effect)["sends"] == [{"seq": 1, "state": "COMPLETED"}]
    assert w.h.kernel.receive_cooperative(b30.good_receipt(w)) == "OBSERVED"


def test_G12_b30_suite_and_legacy_files_unchanged():
    # Exact baseline bytes from 6a7b4106b7243aa7783dd5afee3892bfa75cdfac
    # (tree bf298154d1591c2a3b17789d0fbc9db9fa52f3b9); fixtures unchanged since.
    # B34 re-pins test_b30_cf_admission.py (was 138b1d917183adcde71b9d1720804dab3220206176a57eae0d773d185ec571d0):
    # its one change is that World boots the Harness WITH its qualification registry (first-boot trust
    # wiring, which B34 anchors), instead of swapping it into a second Kernel. No assertion changed.
    # CI intentionally uses shallow checkouts, so don't depend on a parent object.
    expected = {
        "tests/dr_reset/test_b30_cf_admission.py": "cf4832ef020de212e63d4fa9f7b96695b8e6dc46a14a92439f301e402bd01aa4",
        "tests/dr_reset/fixtures/b30/broker_harness.mjs": "ba088ff0f50979419037f058ab9103a3a8df27ffaeac7ce0bc9a42cf9484c990",
        "tests/dr_reset/fixtures/b30/ts_loader.mjs": "715c332ff82545f12651ef2d34183c230c26d02099290454f2393b08c604866f",
    }
    fixtures = ROOT / "tests/dr_reset/fixtures/b30"
    assert {x.relative_to(ROOT).as_posix() for x in fixtures.rglob("*") if not x.is_dir() or x.is_symlink()} == set(expected) - {
        "tests/dr_reset/test_b30_cf_admission.py"
    }
    for rel, wanted in expected.items():
        path = ROOT / rel
        assert path.is_file() and not path.is_symlink(), rel
        assert hashlib.sha256(path.read_bytes()).hexdigest() == wanted, rel


def test_G12_b32_gate_git_child_filters_deployment_secrets(monkeypatch):
    from scripts import b32_ci_gate

    secrets = ("AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET")
    for key in secrets:
        monkeypatch.setenv(key, "fixture-secret")
    def fake_run(*args, **kwargs):
        assert not set(secrets).intersection(kwargs["env"])
        assert kwargs["env"]["GIT_CONFIG_KEY_0"] == "safe.directory"
        return subprocess.CompletedProcess(args, 0, stdout="fixture")
    monkeypatch.setattr(b32_ci_gate.subprocess, "run", fake_run)
    assert b32_ci_gate.git("rev-parse", "HEAD") == "fixture"


def test_G12_production_tables_empty_and_kernel_holds(tmp_path):
    assert cf().CF_QUALIFIED_ROUTES == ()
    src = (TIMON / "orchestrator/src/cloudflare-bridge.ts").read_text()
    assert "CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES: readonly string[] = Object.freeze([]);" in src
    q = World32(tmp_path / "q", observers=False)
    with pytest.raises(Denied, match="trust registry"):  # B34: release wiring cannot reopen a qualified ledger
        Kernel(Ledger(q.h.path), q.h.principals, q.h.witness, clock=lambda: q.h.time, anchor=q.h.anchor,
               cf_clock_ms=lambda: q.ms)
    # The release wiring from first boot: qualification and observer registries EMPTY.
    w = World32(tmp_path / "w", qualify=False, observers=False)
    w.entry = q.entry  # an admission naming a qualification this Kernel does not have
    with pytest.raises(Denied, match="not registered"):
        w.admit2()
    with pytest.raises(Denied):
        w.h.kernel.cf_bridge_hello(w.h.sign("receiver", "cf-bridge-session", {"api": API}))


def test_G12_production_receiver_entry_holds_before_bind(tmp_path):
    sock = tmp_path / "bridge.sock"
    cfg = tmp_path / "cfg.json"; cfg.write_text(json.dumps({"socket": str(sock)}))
    p = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/dr_reset_cf_bridge_receiver.py"), "serve", "--config", str(cfg)],
                       capture_output=True, text=True, timeout=60, cwd=str(ROOT))
    assert p.returncode == 2 and json.loads(p.stdout)["status"] == "HOLD" and not sock.exists()


def test_G12_operational_timon_receiver_cf_hold_before_attempt():
    src = (ROOT / "scripts/dr_reset_timon_receiver.py").read_text()
    run = src[src.index("def run("):]
    assert run.index('raise Denied("CF route HOLD') < run.index('attempt(path,operation,"PREPARING",create=True)')


# ======================================================================= G13
@pytest.mark.parametrize("fault,kernel_state", [
    ({"before:cf-send-admit": "crash"}, "NOT_ADMITTED"),
    ({"after:cf-send-admit": "crash"}, "UNKNOWN"),
    ({"after:cf-send-admit": "refuse"}, "UNKNOWN"),
], ids=["crash-pre-admit", "crash-post-admit-pre-dispatch", "admit-ack-lost"])
def test_G13_crash_windows_before_dispatch_zero_wire_no_duplicate(world, fault, kernel_state):
    w = world(budget=2).setup(faults=fault)
    r = w.run([chat(), chat()], [answer(), answer()])
    assert r["wire"] == 0 and w.wire_count() == 0
    assert w.status() == [{"seq": 1, "state": kernel_state}]
    w.stop_receiver(); w.start_receiver()
    r2 = w.run([chat()], [answer()])
    assert "lane_error" in r2
    s = w.session_id()
    with pytest.raises(Denied):
        w.open2(1, s)
    with pytest.raises(Denied):
        w.open2(2, s, req="3" * 64)
    assert w.wire_count() == 0 and w.status() == [{"seq": 1, "state": kernel_state}]


# ======================================================================= G14
def _race(fns):
    out, barrier = [], threading.Barrier(len(fns))

    def go(f):
        barrier.wait()
        try:
            out.append(("ok", f()))
        except Denied as exc:
            out.append(("denied", str(exc)))
    ts = [threading.Thread(target=go, args=(f,)) for f in fns]
    [t.start() for t in ts]; [t.join(60) for t in ts]
    return sorted(x[0] for x in out)


def test_G14_races_one_durable_transition_each(world):
    w = world(budget=2)
    w.admit2(); assert w.native_exec()["ok"] is True
    assert _race([lambda: w.hello(), lambda: w.hello()]) == ["denied", "ok"] and w.sessions() == 1
    s = w.session_id()
    assert _race([lambda: w.open2(1, s), lambda: w.open2(1, s)]) == ["denied", "ok"]
    opened = json.loads(w.h.sql("SELECT payload FROM events WHERE kind='CF_SEND_OPENED' AND subject=?", (w.effect,))[0][0])["opened"]
    e1, e2 = w.evidence(), w.evidence(observed_at=w.ms)
    assert _race([lambda: w.admit2_send(1, s, opened, evidence=e1), lambda: w.admit2_send(1, s, opened, evidence=e2)]) == ["denied", "ok"]
    assert _race([lambda: w.outcome2(1, s), lambda: w.outcome2(1, s)]) == ["denied", "ok"]
    assert _race([lambda: w.delivery2(1, s), lambda: w.delivery2(1, s, delivered=False)]) == ["denied", "ok"]
    counts = {k: len(w.h.sql("SELECT 1 FROM events WHERE subject=? AND kind=?", (w.effect, k)))
              for k in ("CF_BRIDGE_SESSION", "CF_SEND_OPENED", "CF_SEND_ADMITTED", "CF_SEND_OUTCOME", "CF_SEND_DELIVERY")}
    assert counts == dict.fromkeys(counts, 1)


def test_G14_receiver_concurrent_admits_one_ordinal(world):
    w = world(budget=2).setup()
    assert "lane_error" not in w.run([], [])
    s = w.session_id()
    out = []
    ts = [threading.Thread(target=lambda r=r: out.append(raw(w.sock, frame(admit_request(w, s, req=r))))) for r in ("1" * 64, "8" * 64)]
    [t.start() for t in ts]; [t.join(30) for t in ts]
    acks = [a for a in out if isinstance(a, dict) and "signature" in a]
    assert len(acks) == 1 and w.status() == [{"seq": 1, "state": "UNKNOWN"}]
    assert len(w.h.sql("SELECT 1 FROM events WHERE subject=? AND kind='CF_SEND_OPENED'", (w.effect,))) == 1


# ======================================================================= R2 (Dot round 2: F1, F2)
def test_R2_F1_dot_direct_repro_delivery_ack_lost_not_receiptable(world):
    """Dot F1: the Kernel delivery record (ACK discarded) must not become a mission receipt."""
    w = world(budget=2)
    s = w.ready_direct()
    w.one_validated(s)
    assert w.delivery2(1, s) == "COMPLETED"  # the ACK is discarded: Timon never saw it
    lost = {"seq": 1, "at": "2026-12-30T00:00:00.000Z", "outcome": "unknown-unpersisted", "status": 200, "code": None,
            "requestSha256": "1" * 64, "upstream": True, "reason": "answer delivered but its completion is not durably recorded",
            "sendSeq": 1}
    chk = w.h.kernel.cf_send_receipt_check(w.effect, lost)
    assert (chk["receipt_state"], chk["anchored_state"], chk["consistent"]) == ("UNKNOWN", "COMPLETED", False)
    assert w.status() == [{"seq": 1, "state": "COMPLETED"}]  # delivery history stays separate from eligibility
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(w.ledger_sends2())))
    assert w.effect_state() == "SUBMITTING"


def _spoofs(w, att):
    b = att["body"]
    other = Ed25519PrivateKey.generate()
    return {
        "unregistered-key": w.sign_attestation(b, key=other),
        "registered-name-other-key": w.sign_attestation(b, key=other, signer="fixture-journal-observer"),
        "tampered-body": {**att, "body": {**b, "journal_sha256": "0" * 64}},
        "other-session": w.sign_attestation({**b, "session": "0" * 64}),
        "other-effect": w.sign_attestation({**b, "effect": "0" * 64}),
        "other-profile": w.sign_attestation({**b, "bridge_profile_sha256": "0" * 64}),
        "other-fence": w.sign_attestation({**b, "fence_profile_sha256": "0" * 64}),
        "other-mission": w.sign_attestation({**b, "mission": "00000000-0000-4000-8000-000000000009"}),
        "other-timon-pin": w.sign_attestation({**b, "timon_commit": "0" * 40}),
        "stale-partial": w.sign_attestation({**b, "sends": b["sends"][:1]}),
        "other-digest": w.sign_attestation({**b, "sends": [{**b["sends"][0], "response_sha256": "0" * 64}] + b["sends"][1:]}),
        "unverified": w.sign_attestation({**b, "recovery": "UNVERIFIED"}),
        "not-closed": w.sign_attestation({**b, "closed": False}),
        "unknown-state": w.sign_attestation({**b, "sends": [{**b["sends"][0], "state": "UNKNOWN"}] + b["sends"][1:]}),
        "extra-field": w.sign_attestation({**b, "stdout": "COMPLETED"}),
        "wrong-kind": {**w.sign_attestation(b), "kind": "cf-free-evidence"},
    }


def test_R2_F1_missing_or_spoofed_attestation_refused_then_real_one_observed(world):
    w = world(budget=2).setup()
    r = w.run([chat(tools=TOOLS), turn2()], [answer(content=None, finish="tool_calls", tool_calls=TOOL), answer(cid="cmpl-2")])
    assert r["wire"] == 2 and w.status() == [{"seq": 1, "state": "COMPLETED"}, {"seq": 2, "state": "COMPLETED"}]
    sends = w.ledger_sends2()
    att = w.observe_journal()
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends)))
    for name, spoof in _spoofs(w, att).items():
        with pytest.raises(Denied):
            w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends, attestation=spoof)))
        assert w.effect_state() == "SUBMITTING", name
    assert w.h.kernel.receive_cooperative(w.receipt(w.proof2(sends, attestation=att))) == "OBSERVED"
    assert w.wire_count() == 2


def test_R2_F1_observer_refuses_forged_or_copied_journal(world):
    w = world().setup()
    assert "lane_error" not in w.run([chat()], [answer()])
    j = w.journal()
    copy = w.b / "copy.jsonl"; copy.write_bytes(j.read_bytes()); os.chmod(copy, 0o600)
    with pytest.raises(AssertionError, match="observer refuses"):
        w.observe_journal(copy)
    rows = j.read_text().splitlines()
    i = max(n for n, x in enumerate(rows) if json.loads(x)["kind"] == "DELIVERY")
    forged = json.loads(rows[i]); forged["data"]["response_sha256"] = "0" * 64
    rows[i] = json.dumps(forged, separators=(",", ":"), sort_keys=True)
    j.write_text("\n".join(rows) + "\n")
    with pytest.raises(AssertionError, match="observer refuses"):
        w.observe_journal()
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(w.ledger_sends2())))


def test_R2_F1_release_observer_registry_empty_holds_receipt(world):
    w = world(observers=False).setup()  # the release wiring: no trusted journal observer
    assert "lane_error" not in w.run([chat()], [answer()])
    att = w.observe_journal()  # a real journal, signed by a key the Kernel does not trust
    assert cf().CF_JOURNAL_OBSERVERS == ()
    with pytest.raises(Denied, match="observer"):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(w.ledger_sends2(), attestation=att)))
    assert w.effect_state() == "SUBMITTING"


def test_R2_F2_slow_drip_beyond_absolute_deadline_refused_without_mutation(world):
    w = world()
    w.admit2(); assert w.native_exec()["ok"] is True
    w.layout(); w.start_kernel_service()
    w.start_receiver(io_deadline_ms=1000)  # FIXTURE value only
    data = frame(hello_request(w))
    before = w.events()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)
    s.connect(str(w.sock))
    answer_ = None
    try:
        step = -(-len(data) // 8)
        for k in range(0, len(data), step):  # every gap < 1 s, the whole frame > 1 s
            s.sendall(data[k:k + step]); time.sleep(0.3)
        head = s.recv(4)
        if len(head) == 4:
            answer_ = json.loads(s.recv(struct.unpack("!I", head)[0]))
    except OSError:
        pass
    finally:
        s.close()
    assert answer_ is None or answer_.get("ok") is False
    assert w.events() == before and w.sessions() == 0
    assert verify_ack(w, raw(w.sock, data), "cf-bridge-hello-ack")  # the same frame at normal speed passes
    assert w.sessions() == 1


# ======================================================================= R3 (Dot round 3: F1, F2)
def _pub(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def test_R3_F1_dot_repro_receiver_key_as_observer_alias_refused(world):
    w = world(budget=2)
    s = w.ready_direct()
    w.one_validated(s)
    assert w.delivery2(1, s) == "COMPLETED"  # ACK lost
    alias = (("observer-alias", _pub(w.h.keys["receiver"])),)
    with pytest.raises(Denied):  # reopen with an observer holding the receiver's own key
        w.new_kernel(observers=alias)
    sess = json.loads(w.h.sql("SELECT payload FROM events WHERE kind='CF_BRIDGE_SESSION' AND subject=?", (w.effect,))[0][0])
    body = {"version": "aios.cf-journal-attestation.v1", "store": w.h.ledger.store_id, "effect": w.effect, "operation": w.sub["operation"],
            "admission": w.admission, "session": s, "mission": sess["mission"], "agent": sess["agent"],
            "bridge_profile_sha256": sess["bridge_profile_sha256"], "fence_profile_sha256": sess["fence_profile_sha256"],
            "timon_commit": B31_COMMIT, "timon_tree": B31_TREE, "journal_sha256": "0" * 64, "closed": True, "recovery": "VERIFIED",
            "sends": [{"ordinal": 1, "state": "COMPLETED", "request_sha256": "1" * 64, "response_sha256": "2" * 64}]}
    att = w.sign_attestation(body, key=w.h.keys["receiver"], signer="observer-alias")
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(w.ledger_sends2(), attestation=att)))
    assert w.effect_state() == "SUBMITTING"


@pytest.mark.parametrize("case", ["receiver-key", "owner-key", "witness-key", "evidence-key", "principal-name", "evidence-name"])
def test_R3_F1_observer_collision_refused_at_first_boot(world, tmp_path, case):
    w = world(observers=False)
    k = {"receiver-key": ("obs", _pub(w.h.keys["receiver"])), "owner-key": ("obs", _pub(w.h.keys["owner"])),
         "witness-key": ("obs", _pub(w.h.keys["witness"])), "evidence-key": ("obs", w.entry["evidence_key"]),
         "principal-name": ("receiver", _pub(Ed25519PrivateKey.generate())),
         "evidence-name": (w.entry["evidence_source"], _pub(Ed25519PrivateKey.generate()))}[case]
    with pytest.raises(Denied, match="observer"):  # a FRESH ledger: no trust registry row yet
        Kernel(Ledger(tmp_path / f"fresh-{case}.sqlite"), w.h.principals, w.h.witness, clock=lambda: w.h.time,
               cf_qualifications=(w.entry,), cf_journal_observers=(k,))


def test_R3_F1_registry_substitution_or_change_after_restart_refused(world):
    w = world(budget=2)
    w.ready_direct()
    name, key = w.observers[0]
    other = _pub(Ed25519PrivateKey.generate())
    for changed in (((name, other),), (("other-observer", other),), (("other-observer", key),),
                    (w.observers[0], ("second-observer", other)), ()):
        with pytest.raises(Denied, match="trust registry"):
            w.new_kernel(observers=changed)
    w.h.kernel = w.new_kernel()  # control: the anchored registry reopens
    assert w.sessions() == 1


def test_R3_F1_empty_then_nonempty_for_existing_effect_refused(world):
    w = world(budget=2, observers=False)
    w.ready_direct()
    with pytest.raises(Denied, match="trust registry"):
        w.new_kernel(observers=(("fixture-journal-observer", _pub(w.observer_key)),))


@pytest.mark.parametrize("signer", [["fixture-journal-observer"], {"fixture-journal-observer": 1}, None, 7])
def test_R3_F1_malformed_attestation_signer_denied_not_typeerror(world, signer):
    w = world(budget=2)
    s = w.ready_direct()
    w.one_validated(s); w.delivery2(1, s)
    att = {"signer": signer, "kind": "cf-journal-attestation", "body": {}, "signature": "0" * 128}
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof2(w.ledger_sends2(), attestation=att)))


def _inprocess_receiver(w):
    w.admit2(); assert w.native_exec()["ok"] is True
    w.layout()
    b = cfb()
    return b.BridgeReceiver(w.binding(), b.endpoint_kernel(w.h.kernel), lambda seq, started: w.evidence(), w.h.keys["receiver"],
                            signer="receiver", profile_path=w.profile, profile_owners=[os.getuid()])


def test_R3_F2_lock_wait_beyond_deadline_refused_without_mutation(world):
    w = world()
    rcv = _inprocess_receiver(w)
    before = w.events()
    body = hello_request(w)["body"]
    out = []
    rcv.lock.acquire()  # another request holds the receiver
    try:
        t0 = time.monotonic()

        def go():
            try:
                out.append(("ok", rcv.handle("cf-bridge-hello", body, time.monotonic() + 0.3)))
            except Exception as exc:  # noqa: BLE001 - the kind is asserted below
                out.append((type(exc).__name__, str(exc)))
        t = threading.Thread(target=go, daemon=True); t.start(); t.join(3)
        waited = time.monotonic() - t0
    finally:
        rcv.lock.release()
    assert out and out[0][0] == "BridgeRefused" and waited < 2.5, out
    assert w.events() == before and w.sessions() == 0
    assert rcv.handle("cf-bridge-hello", body, time.monotonic() + 5)["kind"] == "cf-bridge-hello-ack"  # control
    assert w.sessions() == 1


def _raw_session(w, **receiver):
    w.admit2(); assert w.native_exec()["ok"] is True
    w.layout(); w.start_kernel_service(); w.start_receiver(**receiver)
    ack = verify_ack(w, raw(w.sock, frame(hello_request(w))), "cf-bridge-hello-ack")
    return ack["session"]


def test_R3_F2_delayed_evidence_past_deadline_no_admission(world):
    w = world()
    w.on_evidence = lambda world_, n: (time.sleep(2.2), "good")[1]
    s = _raw_session(w, ask=True, io_deadline_ms=1500)  # FIXTURE value
    a = raw(w.sock, frame(admit_request(w, s)))
    assert a is None or a.get("ok") is False
    time.sleep(1.2)  # let any late evidence reach the receiver: it must not admit anymore
    assert w.status() == [{"seq": 1, "state": "NOT_ADMITTED"}]
    assert not w.h.sql("SELECT 1 FROM events WHERE kind='CF_SEND_ADMITTED' AND subject=?", (w.effect,))


def test_R3_F2_slow_kernel_answer_after_open_stops_before_evidence_and_admit(world):
    w = world()
    s = _raw_session(w, faults={"delay-after:cf-send-open": 2.0}, io_deadline_ms=1500)
    a = raw(w.sock, frame(admit_request(w, s)))
    assert a is None or a.get("ok") is False
    time.sleep(1.0)
    assert w.status() == [{"seq": 1, "state": "NOT_ADMITTED"}]


def test_R3_F2_socket_kernel_call_bounded_by_deadline(tmp_path):
    path = tmp_path / "silent.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(str(path)); srv.listen(1)
    held = []
    threading.Thread(target=lambda: held.append(srv.accept()), daemon=True).start()  # accepts, never answers
    try:
        call = cfb().socket_kernel(str(path), os.getuid())
        t0 = time.monotonic()
        with pytest.raises((Denied, cfb().BridgeRefused)):
            call({"signer": "receiver", "kind": "cf-send-open", "body": {}, "signature": "0" * 128}, time.monotonic() + 0.5)
        assert time.monotonic() - t0 < 3
    finally:
        srv.close()
