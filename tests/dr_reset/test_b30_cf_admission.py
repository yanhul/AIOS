"""B30: AIOS admission for the B29 Timon Cloudflare Workers AI route.

Real Kernel + SQLite ledger + FixtureAnchor (W) + receiver principal + signed
envelopes; the ACTUAL pinned B29 broker (Timon db09a2c) runs under Node with a
fake UpstreamFetch that counts at the wire boundary in an independent file.
No network, no model, no credential, no cost. Fixture-only bridge.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.vnext_authority import (VERSION, Denied, Kernel, canonical, digest, REPO_PUBLIC_WRITER_CAPABILITY,
                                  REPO_PUBLIC_WRITER_MANIFEST, REPO_PUBLIC_WRITER_POLICY, REPO_PUBLIC_WRITER_NODE)
from core.vnext_ledger import Ledger
from core.vnext_ipc import recv_frame, send_frame, recv_fence_fds
from core.vnext_service import KernelService
from core.vnext_repo_decision import ORCHESTRA_COMMIT, ORCHESTRA_TREE, ORACLE_DIGEST
from core.vnext_timon_writer import PublicWriterReceiver, public_writer_graph, sha
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import git, commit, call
from tests.dr_reset.test_public_writer import BEFORE, A, RAW, WRITER, WriterFake
from tests.dr_reset.test_receiver_reconciliation import handoff_env

TIMON = Path(os.environ.get("B30_TIMON_CHECKOUT", "/home/claude/b30/timon"))
BROKER_TS = TIMON / "orchestrator/src/cloudflare-workers-ai-broker.ts"
# Exact bytes of the pinned B29 broker and its one import (Timon db09a2c).
PINNED = {"orchestrator/src/cloudflare-workers-ai-broker.ts": None, "orchestrator/src/strict-json.ts": None}
HARNESS = Path(__file__).parent / "fixtures/b30/broker_harness.mjs"
ACCOUNT = "0123456789abcdef0123456789abcdef"            # fixture account id, not real
MODEL = "@cf/fixture/b30-tool-model"                     # fixture model, not a vouched model
TOKEN = "FIXTURE_NOT_A_CREDENTIAL_" + "x" * 24           # shape-valid, never sent anywhere real
TOKEN_ID = hashlib.sha256(f"cloudflare-workers-ai\0{ACCOUNT}\0{TOKEN}".encode()).hexdigest()[:16]
ENDPOINT = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/ai/v1/chat/completions"
MISSION = "00000000-0000-4000-8000-000000000001"
# FIXTURE values only (owner must supply real ones): 2000 ms gate deadline.
FIXTURE_TIMEOUT_MS = 2000


def cf():
    from core import vnext_cf_admission
    return vnext_cf_admission


def cf_manifest():
    from core.vnext_authority import REPO_PUBLIC_WRITER_CF_MANIFEST
    return REPO_PUBLIC_WRITER_CF_MANIFEST


def pinned_timon():
    """Refuse to run the broker unless the checkout is exactly db09a2c/c1b7c17."""
    head = subprocess.run(["git", "-C", str(TIMON), "rev-parse", "HEAD", "HEAD^{tree}"], capture_output=True, text=True)
    dirty = subprocess.run(["git", "-C", str(TIMON), "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True)
    if head.returncode or head.stdout.split() != ["db09a2caea834e84558ff9cb1f9ac27f74bc2d4b",
                                                   "c1b7c17924ff5a5ace9b14c3bbd5b2c31858a0b5"] or dirty.stdout:
        pytest.fail("pinned B29 Timon checkout unavailable or not exact (NOT RUN would be dishonest)")
    for rel in PINNED:
        blob = subprocess.run(["git", "-C", str(TIMON), "rev-parse", "HEAD:" + rel], capture_output=True, text=True).stdout.strip()
        data = (TIMON / rel).read_bytes()
        if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != blob:
            pytest.fail("pinned broker bytes differ from the commit")


class World:
    """One CF pilot: real Kernel (optionally with a fixture qualification)."""

    def __init__(self, tmp_path, *, qualify=True, legacy=False, entry_patch=None, budget=1, cf_kernel=True):
        self.tmp = tmp_path
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.source_key = Ed25519PrivateKey.generate()
        self.entry = None
        if qualify:
            self.entry = {"version": "aios.cf-qualification.v1", "family": "cloudflare-workers-ai", "model": MODEL,
                          "account_sha256": hashlib.sha256(ACCOUNT.encode()).hexdigest(), "token_id": TOKEN_ID,
                          "endpoint": ENDPOINT, "timon_commit": "db09a2caea834e84558ff9cb1f9ac27f74bc2d4b",
                          "timon_tree": "c1b7c17924ff5a5ace9b14c3bbd5b2c31858a0b5", "binding_sha256": "b" * 64,
                          "evidence_source": "fixture-free-evidence-source",
                          "evidence_key": self.source_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
                          "request_timeout_ms": FIXTURE_TIMEOUT_MS, **(entry_patch or {})}
        self.ms = 100_000
        repo = tmp_path / "repo"; repo.mkdir(); git(repo, "init", "-q")
        path = repo / "core/vnext_ipc.py"; path.parent.mkdir(); path.write_bytes(BEFORE); (repo / "keep.txt").write_text("stable")
        base = commit(repo); tree = git(repo, "rev-parse", "HEAD^{tree}")
        p = tmp_path / "kernel"; p.mkdir()
        # B34: the qualification registry is trusted wiring anchored at the ledger's FIRST boot, so the
        # Harness boots with it (not swapped in afterwards).
        kwargs = {"cf_clock_ms": lambda: self.ms, **({"cf_qualifications": (self.entry,)} if qualify else {})} if cf_kernel else {}
        h = Harness(p, anchored=True, cooperative=True, kernel_kwargs=kwargs)
        if cf_kernel:
            h.kernel = Kernel(Ledger(h.path), h.principals, h.witness, clock=lambda: h.time, anchor=h.anchor, **kwargs)
        self.h = h
        self.receiver = PublicWriterReceiver(h.kernel, h.receiver.filename, "receiver", h.keys["receiver"])
        runner = {"orchestra_commit": ORCHESTRA_COMMIT, "orchestra_tree": ORCHESTRA_TREE, "oracle_sha256": ORACLE_DIGEST,
                  "dependency_inventory_sha256": "a" * 64, "adapter_sha256": "b" * 64, "python_sha256": "c" * 64}
        self.plan = {"store": h.ledger.store_id, "tenant": "public", "project": "public-writer", "repo": "yanhul/AIOS",
                     "base_commit": base, "base_tree": tree, "scope": [{"path": "core/vnext_ipc.py", "op": "modify"}],
                     "max_changed_bytes": 131072, "oracle": "oracle", "suite": sha(RAW), "runner": digest(runner),
                     "expires": 180, "writer": dict(WRITER)}
        manifest = REPO_PUBLIC_WRITER_MANIFEST if legacy else cf_manifest()
        c = {"version": VERSION, "store": h.ledger.store_id, "owner": "owner", "tenant": "public", "project": "public-writer",
             "mission": digest(self.plan), "node": REPO_PUBLIC_WRITER_NODE, "worker": "worker", "issuer": "issuer",
             "capability": REPO_PUBLIC_WRITER_CAPABILITY, "manifest": manifest, "policy": REPO_PUBLIC_WRITER_POLICY,
             "receiver": "receiver", "receiver_instance": self.receiver.instance, "target": "candidate.py", "action": "propose",
             "source": sha(RAW), "proposal_input": sha(BEFORE), "oracle_suite": self.plan["suite"],
             "oracle_runner": self.plan["runner"], "cost_usd": 0, "max_attempts": 1, "expires": 170}
        g, self.c = public_writer_graph(c)
        call(h, "owner", "repo-review-plan", self.plan)
        call(h, "owner", "mission-graph-plan", g)
        self.cd = call(h, "owner", "contract", self.c)
        self.effect = h.kernel.effect_id(self.c)
        h.permit = {"id": "repo-p", "contract": self.cd, "worker": "worker", "issuer_epoch": 1, "permit_epoch": 1, "expires": 160}
        assert h.kernel.claim(h.sign("worker", "claim", {"contract": self.cd, "effect": self.effect}),
                              h.sign("issuer", "permit", h.permit)) == "CLAIMED"
        self.sub = call(h, "broker", "submit", {"effect": self.effect})["submission"]
        env = handoff_env(h, self.sub); h.kernel.prepare_receiver_handoff(env)
        self.body = {"store": h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
                     "receiver_instance": self.receiver.instance, "handoff_proof": digest(env)}
        self.profile_raw = canonical({"fixture-native-profile": self.sub["operation"]}).encode()
        self.budget = budget
        self.admission = None
        self.wire = tmp_path / "wire.jsonl"

    # ---------------------------------------------------------------- signing
    def route(self):
        return cf().route_of(self.entry)

    def admission_body(self, **patch):
        h = self.h
        body = {"version": "aios.cf-route-admission.v1", "store": h.ledger.store_id, "contract": self.cd,
                "effect": self.effect, "route": self.route(), "qualification": digest(self.entry),
                "roster": h.kernel.trust_digest, "issuer": "issuer", "receiver": "receiver",
                "receiver_instance": self.receiver.instance, "profile_sha256": hashlib.sha256(self.profile_raw).hexdigest(),
                "opt_in": "explicit-cf-for-this-operation", "max_provider_sends": self.budget,
                "not_before": 90, "deadline": 165}
        body.update(patch)
        return body

    def admit(self, **patch):
        self.admission = call(self.h, "owner", "cf-route-admission", self.admission_body(**patch))
        return self.admission

    def evidence(self, **patch):
        body = {"version": "cloudflare-free-evidence.v1", "source": "fixture-free-evidence-source", "authoritative": True,
                "account_id": ACCOUNT, "token_id": TOKEN_ID, "model": MODEL, "plan": "workers-free",
                "provider_hard_cap": True, "paid_models_accessible": False, "observed_at": self.ms}
        body.update(patch)
        payload = {"version": VERSION, "kind": "cf-free-evidence", "signer": "fixture-free-evidence-source", "body": body}
        return {"signer": "fixture-free-evidence-source", "kind": "cf-free-evidence", "body": body,
                "signature": self.source_key.sign(canonical(payload).encode()).hex()}

    # ------------------------------------------------------------ native exec
    def native_exec(self):
        """Actual KernelService native-exec grant over a socketpair; FDs then closed."""
        h = self.h
        service = KernelService(h.kernel, {"receiver": os.getuid()}, public_timon_review=digest(self.plan),
                                public_timon_mode="native-backend")
        a, z = socket.socketpair()
        t = threading.Thread(target=service.handler(), args=(z, None, None), daemon=True); t.start()
        try:
            send_frame(a, {"request": h.sign("receiver", "receiver-exec-public-timon", self.body)})
            reply = recv_frame(a)
            if reply.get("ok") is not True:
                return reply
            fds = recv_fence_fds(a, 2)
            for fd in fds:
                os.close(fd)
            return reply
        finally:
            a.close(); t.join(5); z.close()

    # ------------------------------------------------------- gate (bridge)
    def open(self, seq, **patch):
        b = {"store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"],
             "admission": self.admission, "seq": seq, "mission": MISSION, "observed": self.route()}
        b.update(patch)
        return self.h.kernel.cf_send_open(self.h.sign("receiver", "cf-send-open", b))

    def admit_send(self, seq, opened, evidence=None, **patch):
        b = {"store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"], "seq": seq,
             "opened": opened, "observed": self.route(), "evidence": evidence or self.evidence()}
        b.update(patch)
        return self.h.kernel.cf_send_admit(self.h.sign("receiver", "cf-send-admit", b))

    def outcome(self, seq, receipt):
        b = {"store": self.h.ledger.store_id, "effect": self.effect, "operation": self.sub["operation"], "seq": seq,
             "receipt": receipt}
        return self.h.kernel.cf_send_outcome(self.h.sign("receiver", "cf-send-outcome", b))

    def wire_count(self):
        return len(self.wire.read_text().splitlines()) if self.wire.exists() else 0

    def bridge(self, requests, upstream, *, hook=None, record=True, timeout_ms=FIXTURE_TIMEOUT_MS, check_env=True):
        """Run the actual pinned B29 broker. Gate n => Kernel open + evidence + admit."""
        pinned_timon()
        proc = subprocess.Popen(["node", "--experimental-transform-types", "--no-warnings", str(HARNESS), str(BROKER_TS), str(self.wire)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        send = lambda v: (proc.stdin.write(json.dumps(v) + "\n"), proc.stdin.flush())
        recv = lambda: json.loads(proc.stdout.readline())
        gates, admitted, gated, states = [], [], [], {}
        try:
            send({"endpoint": ENDPOINT, "model": MODEL, "credential": TOKEN, "requestTimeoutMs": timeout_ms,
                  "requests": requests, "upstream": upstream})
            ready = recv(); assert ready["ready"]
            if check_env:
                env = native_env(ready["url"], ready["capability"])
                clean, port = cf().cf_native_environment(env, self.route())
                assert port == ready["port"] and TOKEN not in json.dumps(clean) and "TIMON_API_TOKEN" not in clean
            send({"go": True})
            while True:
                msg = recv()
                if "gate" in msg:
                    n = msg["gate"]; gates.append(n)
                    reply = {"ok": True}
                    try:
                        if hook:
                            hook(self, "before-open", n)
                        self.ms += 1  # fixture clock moves between gates; evidence is read fresh each time
                        o = self.open(n)
                        if hook:
                            hook(self, "before-admit", n)
                        self.admit_send(n, o["opened"])
                        admitted.append(n)
                        if hook:
                            r = hook(self, "after-admit", n)
                            if r: reply = r
                    except Denied as exc:
                        reply = {"ok": False, "reason": str(exc)[:200]}
                    send(reply)
                elif "receipt" in msg:
                    rec = msg["receipt"]
                    if rec["requestSha256"] is not None:  # this receipt ends the next gated request
                        n = gates[len(gated)]; gated.append(rec)
                        if record and n in admitted:
                            states[n] = self.outcome(n, rec)
                elif msg.get("done"):
                    break
            proc.wait(10)
        finally:
            if proc.poll() is None:
                proc.kill()
        assert gated == [r for r in msg["receipts"] if r["requestSha256"] is not None] and len(gated) == len(gates)
        assert msg["upstreamCalls"] == msg["wire"] == self.wire_count()
        return {"receipts": msg["receipts"], "gated": dict(zip(gates, gated)), "admitted": admitted, "states": states,
                "wire": self.wire_count(), "stopped": msg["stopped"]}

    # --------------------------------------------------------------- receipt
    def proof(self, sends=None, **patch):
        fake = WriterFake(self.plan, BEFORE, A)
        _, proof = fake.observe(MISSION, "b" * 40)
        proof["route"] = self.route()["opencode_model"]
        proof["local_stop"] = {"status": "LOCAL_SCOPE_EMPTY", "mission": MISSION, "scope_digest": "f" * 64, "method": "populated_zero"}
        if sends is not None:
            proof["cf"] = {"admission": self.admission, "qualification": digest(self.entry), "sends": sends}
        proof.update(patch)
        return proof

    def receipt(self, proof):
        sub = self.sub
        body = {"store": sub["store"], "effect": self.effect, "operation": sub["operation"], "submission": digest(sub),
                "receiver_instance": sub["receiver_instance"],
                "evidence": digest({"operation": sub["operation"], "submission": sub, "proposal": proof}),
                "outcome": "OBSERVED_SUCCESS", "proposal": proof}
        return self.h.sign("receiver", "receipt", body)

    def ledger_sends(self):
        rows = self.h.sql("SELECT kind,payload FROM events WHERE subject=? AND kind LIKE 'CF_SEND_%' ORDER BY seq", (self.effect,))
        out = {}
        for kind, payload in rows:
            v = json.loads(payload); out.setdefault(v["seq"], {})[kind] = v
        return [{"seq": s, "request_sha256": v["CF_SEND_OUTCOME"]["receipt"]["requestSha256"],
                 "evidence": v["CF_SEND_ADMITTED"]["evidence"]} for s, v in sorted(out.items())
                if "CF_SEND_OUTCOME" in v and v["CF_SEND_OUTCOME"]["state"] == "COMPLETED"]

    def effect_state(self):
        return self.h.sql("SELECT state FROM effects WHERE id=?", (self.effect,))[0][0]

    def reserved(self):
        return self.h.anchor.receiver_reservation(self.h.ledger.store_id, self.sub["operation"], "receiver",
                                                  self.sub["receiver_instance"], digest(self.sub))

    def mode(self):
        return self.h.sql("SELECT envelope FROM proofs WHERE subject=? AND kind='public-launch-mode'", (self.sub["operation"],))


def native_env(url, capability, model=MODEL):
    """The env B29 applyCloudflareOpencodeRoute builds (mirror of cloudflareOpencodeConfig, db09a2c)."""
    ns = "timon-cloudflare-workers-ai"
    bound = ns + "/" + model
    config = json.dumps({"model": bound, "small_model": bound, "enabled_providers": [ns], "share": "disabled",
                         "autoupdate": False, "mcp": {},
                         "provider": {ns: {"npm": "@ai-sdk/openai-compatible", "name": "Timon Cloudflare Workers AI broker",
                                           "options": {"baseURL": url, "apiKey": capability},
                                           "models": {model: {"name": model, "tool_call": True}}}}}, separators=(",", ":"))
    return {"PATH": "/usr/bin:/bin", "HOME": "/home/agent", "LANG": "C.UTF-8", "TIMON_MISSION_ID": MISSION,
            "TIMON_AGENT": "aios-fenced-x", "TIMON_API": "http://127.0.0.1:33001", "TIMON_API_TOKEN": "local-daemon-token",
            "OPENCODE_DISABLE_PROJECT_CONFIG": "1", "OPENCODE_PURE": "1", "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_DISABLE_EXTERNAL_SKILLS": "1", "OPENCODE_DISABLE_AUTOUPDATE": "1", "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
            "OPENCODE_AUTH_CONTENT": "{}", "OPENCODE_CONFIG_CONTENT": config, "XDG_CONFIG_HOME": "/m/c",
            "XDG_DATA_HOME": "/m/d", "XDG_CACHE_HOME": "/m/k", "XDG_STATE_HOME": "/m/s"}


def chat(messages=None, stream=False, **extra):
    return {"model": MODEL, "messages": messages or [{"role": "user", "content": "fix candidate.py"}], "stream": stream, **extra}


def answer(content="done", finish="stop", tool_calls=None, model=MODEL, cid="cmpl-1"):
    msg = {"role": "assistant", "content": content}
    if tool_calls is not None:
        msg["tool_calls"] = tool_calls
    return {"status": 200, "body": json.dumps({"id": cid, "object": "chat.completion", "model": model,
                                               "choices": [{"index": 0, "message": msg, "finish_reason": finish}]})}


def good_receipt(w):
    return w.receipt(w.proof(w.ledger_sends()))


# ============================================================== T01 legacy
@pytest.mark.parametrize("cf_kernel", [False, True], ids=["base-kernel", "kernel-with-cf-registry"])
def test_T01_legacy_signed_envelope_and_receipt_reconcile_unchanged(tmp_path, cf_kernel):
    w = World(tmp_path, qualify=cf_kernel, legacy=True, cf_kernel=cf_kernel)
    fake = WriterFake(w.plan, BEFORE, A)
    req = w.h.sign("broker", "receiver-send", {"effect": w.effect, "operation": w.sub["operation"]})
    receipt = w.receiver.run(req, w.sub, fake)
    assert w.h.kernel.receive_cooperative(receipt) == "OBSERVED"
    # Reconcile: the exact stored legacy receipt returns the same state, no new send.
    assert w.h.kernel.receive_cooperative(receipt) == "OBSERVED"
    assert receipt["body"]["proposal"]["route"] == "opencode/deepseek-v4.1-flash-free" and "cf" not in receipt["body"]["proposal"]
    assert w.wire_count() == 0 and fake.launches == 1
    from core import vnext_timon_stage as stage
    assert (stage.TIMON_SHA, stage.TIMON_TREE, stage.MODEL) == (
        "0a185945df9a5fbd0956e4729d1c4bb1de8f26ac", "2ac0faccf0738076a714295283b28286b58381a2", "opencode/deepseek-v4.1-flash-free")
    # A CF admission can never be attached to the legacy operation.
    if cf_kernel:
        with pytest.raises(Denied):
            w.admit()


# ===================================================== T02 default = HOLD
def test_T02_default_registry_holds_with_zero_sends_and_no_grant(tmp_path):
    w = World(tmp_path, qualify=False)
    assert cf().CF_QUALIFIED_ROUTES == ()
    # The production Kernel default has no registered qualification.
    entry = {"version": "aios.cf-qualification.v1", "family": "cloudflare-workers-ai", "model": MODEL,
             "account_sha256": hashlib.sha256(ACCOUNT.encode()).hexdigest(), "token_id": TOKEN_ID, "endpoint": ENDPOINT,
             "timon_commit": "db09a2caea834e84558ff9cb1f9ac27f74bc2d4b", "timon_tree": "c1b7c17924ff5a5ace9b14c3bbd5b2c31858a0b5",
             "binding_sha256": "b" * 64, "evidence_source": "s", "evidence_key": "0" * 64, "request_timeout_ms": 1}
    w.entry = entry
    with pytest.raises(Denied, match="HOLD"):
        w.admit()
    assert w.native_exec()["ok"] is False
    assert w.mode() == [] and w.reserved() is False
    w.admission = "0" * 64
    r = w.bridge([chat()], [answer()], check_env=False)
    assert r["wire"] == 0 and r["admitted"] == [] and r["stopped"] == "held"
    # Operational receiver entrypoint: HOLD before any attempt row.
    from scripts import dr_reset_timon_receiver as product
    monkey = product.retained
    try:
        product.retained = lambda *a, **k: (None, None, None, w.sub, None, None)
        with pytest.raises(Denied, match="no production broker bridge"):
            product.run({}, "receiver", tmp_path, tmp_path, w.effect, w.sub["operation"], {},
                        timon_repo=tmp_path, timon_state=tmp_path, workspace=tmp_path, source_git_dir=tmp_path, prompt=b"")
    finally:
        product.retained = monkey
    assert w.effect_state() == "SUBMITTING"


# ======================================= T03 qualification/evidence HOLD
@pytest.mark.parametrize("case", ["unsigned", "price-zero-only", "authoritative-false", "plan-unknown", "plan-paid",
                                  "hard-cap-false", "paid-access-unknown", "paid-access-true", "no-evidence"])
def test_T03_evidence_problems_hold_with_zero_sends(tmp_path, case):
    w = World(tmp_path)
    w.admit()
    assert w.native_exec()["ok"] is True
    def bad(world):
        e = world.evidence()
        b = dict(e["body"])
        if case == "unsigned":
            e["signature"] = "0" * 128
        elif case == "price-zero-only":
            b = {"price_usd": 0, "model": MODEL, "observed_at": world.ms}
        elif case == "authoritative-false":
            b["authoritative"] = False
        elif case == "plan-unknown":
            b["plan"] = "unknown"
        elif case == "plan-paid":
            b["plan"] = "workers-paid"
        elif case == "hard-cap-false":
            b["provider_hard_cap"] = False
        elif case == "paid-access-unknown":
            b["paid_models_accessible"] = None
        elif case == "paid-access-true":
            b["paid_models_accessible"] = True
        elif case == "no-evidence":
            return None
        if case != "unsigned":
            e = world.evidence(); e["body"] = b
            payload = {"version": VERSION, "kind": "cf-free-evidence", "signer": e["signer"], "body": b}
            e["signature"] = world.source_key.sign(canonical(payload).encode()).hex()
        return e
    # The bridge's evidence for this run is the bad one; every other step is real.
    w.admit_send = (lambda orig: (lambda n, opened, evidence=None, **p: orig(n, opened, evidence=bad(w) or {"signer": "x", "kind": "x", "body": {}, "signature": "0" * 128})))(w.admit_send)
    r = w.bridge([chat()], [answer()])
    assert r["wire"] == 0 and r["admitted"] == [] and r["stopped"] == "held"
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof([])))
    assert w.effect_state() == "SUBMITTING"


def test_T03_empty_or_absent_qualification_holds(tmp_path):
    w = World(tmp_path)
    with pytest.raises(Denied, match="not registered"):
        w.admit(qualification="c" * 64)
    with pytest.raises(Denied):
        Kernel(Ledger(w.h.path), w.h.principals, w.h.witness, clock=lambda: w.h.time, anchor=w.h.anchor,
               cf_qualifications=({},))
    assert w.native_exec()["ok"] is False and w.mode() == [] and w.reserved() is False


# =========================================== T04 identity binding rejects
ADMISSION_MUTATIONS = {
    "wrong-account": lambda w: {"route": {**w.route(), "account_sha256": "1" * 64}},
    "wrong-token-id": lambda w: {"route": {**w.route(), "token_id": "1" * 16}},
    "wrong-model": lambda w: {"route": {**w.route(), "model": "@cf/other/model", "opencode_model": "timon-cloudflare-workers-ai/@cf/other/model"}},
    "wrong-transport-url": lambda w: {"route": {**w.route(), "endpoint": ENDPOINT.replace("ai/v1", "ai/v2")}},
    "wrong-timon-commit": lambda w: {"route": {**w.route(), "timon_commit": "33a58dc" + "0" * 33}},
    "wrong-timon-tree": lambda w: {"route": {**w.route(), "timon_tree": "0" * 40}},
    "wrong-roster": lambda w: {"roster": "2" * 64},
    "wrong-issuer": lambda w: {"issuer": "other_worker"},
    "wrong-receiver-instance": lambda w: {"receiver_instance": "3" * 64},
    "deadline-beyond-contract": lambda w: {"deadline": 999},
    "expired-window": lambda w: {"not_before": 10, "deadline": 50},
    "not-yet-valid": lambda w: {"not_before": 150, "deadline": 160},
    "no-opt-in": lambda w: {"opt_in": "implicit"},
    "budget-zero": lambda w: {"max_provider_sends": 0},
    "wrong-contract": lambda w: {"contract": "4" * 64},
    "extra-key": lambda w: {"cost_usd": 0},
}


@pytest.mark.parametrize("case", sorted(ADMISSION_MUTATIONS))
def test_T04_admission_identity_mismatch_rejected(tmp_path, case):
    w = World(tmp_path)
    with pytest.raises(Denied):
        w.admit(**ADMISSION_MUTATIONS[case](w))
    assert w.native_exec()["ok"] is False and w.mode() == [] and w.reserved() is False and w.wire_count() == 0


@pytest.mark.parametrize("case", ["account", "token", "model", "future", "expired", "source", "other-key"])
def test_T04_evidence_identity_or_time_mismatch_rejected(tmp_path, case):
    w = World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    o = w.open(1)
    patch = {"account": {"account_id": "f" * 32}, "token": {"token_id": "0" * 16}, "model": {"model": "@cf/x/y"},
             "future": {"observed_at": w.ms + 1}, "expired": {"observed_at": w.ms - 1}, "source": {"source": "other"},
             "other-key": {}}[case]
    ev = w.evidence(**patch)
    if case == "other-key":
        other = Ed25519PrivateKey.generate()
        payload = {"version": VERSION, "kind": "cf-free-evidence", "signer": ev["signer"], "body": ev["body"]}
        ev["signature"] = other.sign(canonical(payload).encode()).hex()
    with pytest.raises(Denied):
        w.admit_send(1, o["opened"], evidence=ev)
    with pytest.raises(Denied):  # an abandoned gate latches STOP: no later send
        w.open(2)


@pytest.mark.parametrize("field", ["binding_sha256", "endpoint", "token_id", "timon_tree"])
def test_T04_observed_broker_binding_drift_rejected(tmp_path, field):
    w = World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    drift = {**w.route(), field: {"binding_sha256": "9" * 64, "endpoint": ENDPOINT + "x", "token_id": "9" * 16, "timon_tree": "9" * 40}[field]}
    with pytest.raises(Denied, match="drift"):
        w.open(1, observed=drift)
    assert w.ledger_sends() == []


def test_T04_qualification_for_other_timon_pin_refused_at_wiring(tmp_path):
    with pytest.raises(Denied):
        World(tmp_path, entry_patch={"timon_commit": "33a58dc" + "0" * 33})


def test_T04_profile_digest_and_unknown_route_manifest(tmp_path):
    from scripts.dr_reset_timon_backend_shim import cf_final
    w = World(tmp_path)
    w.admit()
    reply = w.native_exec(); assert reply["ok"] is True
    v = reply["value"]; assert set(v) == {"status", "submission", "deadline", "authority", "remote_acceptance", "cf_route"}
    env = native_env("http://127.0.0.1:4567/v1", "a" * 64)
    assert cf_final(env, v, w.profile_raw)["OPENCODE_CONFIG_CONTENT"]
    with pytest.raises(Denied, match="profile"):
        cf_final(env, v, w.profile_raw + b" ")
    c2 = {**w.c, "manifest": "5" * 64, "expires": 169}
    with pytest.raises(Denied):
        call(w.h, "owner", "contract", c2)


# ============================================== T05 cross-route / replay
def test_T05_cross_route_and_replay_rejected(tmp_path):
    legacy = World(tmp_path / "l", legacy=True)
    w = World(tmp_path / "c")
    # Legacy permit/contract + CF admission and CF evidence: refused.
    legacy.admission = None
    with pytest.raises(Denied):
        legacy.admit()
    fake = WriterFake(legacy.plan, BEFORE, A)
    req = legacy.h.sign("broker", "receiver-send", {"effect": legacy.effect, "operation": legacy.sub["operation"]})
    lr = legacy.receiver.run(req, legacy.sub, fake)
    b = dict(lr["body"]); p = dict(b["proposal"]); p["cf"] = {"admission": "0" * 64, "qualification": "0" * 64, "sends": []}
    b["proposal"] = p; b["evidence"] = digest({"operation": legacy.sub["operation"], "submission": legacy.sub, "proposal": p})
    with pytest.raises(Denied):
        legacy.h.kernel.receive_cooperative(legacy.h.sign("receiver", "receipt", b))
    # CF permit + legacy route evidence: refused, also through in-process/local-cli.
    w.admit(); assert w.native_exec()["ok"] is True
    r = w.bridge([chat()], [answer()])
    assert r["wire"] == 1
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(None, route="opencode/deepseek-v4.1-flash-free")))
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(w.ledger_sends(), route="opencode/deepseek-v4.1-flash-free")))
    # Replays: same open/admit/outcome, another operation, another fence/attempt.
    with pytest.raises(Denied):
        w.open(1)
    with pytest.raises(Denied):
        w.admit_send(1, "0" * 64)
    with pytest.raises(Denied):
        w.outcome(2, r["gated"][1])
    with pytest.raises(Denied):  # same broker receipt cannot be re-recorded differently
        w.outcome(1, {**r["gated"][1], "reason": "x"})
    assert w.native_exec()["ok"] is False  # second native grant for the same op
    other = World(tmp_path / "o")
    with pytest.raises(Denied):  # the signed admission of w replayed on another contract/effect
        call(other.h, "owner", "cf-route-admission", {**w.admission_body(), "store": other.h.ledger.store_id})
    with pytest.raises(Denied):
        other.h.kernel.receive_cooperative(w.receipt(w.proof(w.ledger_sends())))
    assert w.wire_count() == 1 and other.wire_count() == 0


def test_T05_evidence_replay_across_sends_rejected(tmp_path):
    w = World(tmp_path, budget=2)
    w.admit(); assert w.native_exec()["ok"] is True
    o1 = w.open(1); ev = w.evidence(); w.admit_send(1, o1["opened"], evidence=ev)
    w.outcome(1, {"seq": 1, "at": "2026-12-30T00:00:00.000Z", "outcome": "completed", "status": 200, "code": None,
                  "requestSha256": "1" * 64, "upstream": True, "reason": "valid answer delivered"})
    o2 = w.open(2)
    with pytest.raises(Denied, match="replay"):
        w.admit_send(2, o2["opened"], evidence=ev)
    assert w.h.kernel.cf_send_status(w.effect)["sends"] == [{"seq": 1, "state": "COMPLETED"}, {"seq": 2, "state": "NOT_ADMITTED"}]


# ================================================== T06 positive control
def test_T06_exact_signed_cf_route_one_send_one_mission_one_receipt(tmp_path):
    w = World(tmp_path)
    w.admit()
    reply = w.native_exec()
    assert reply["ok"] is True and reply["value"]["authority"] == "NATIVE_EXEC_ONLY" and reply["value"]["remote_acceptance"] == "UNKNOWN"
    assert reply["value"]["cf_route"]["route"] == w.route()
    r = w.bridge([chat()], [answer()])
    assert r["wire"] == 1 and r["admitted"] == [1] and r["states"] == {1: "COMPLETED"} and r["stopped"] is None
    wire = [json.loads(x) for x in w.wire.read_text().splitlines()]
    assert wire[0]["url"] == ENDPOINT and wire[0]["redirect"] == "error" and wire[0]["auth_is_fixture_token"] is True
    sends = w.ledger_sends()
    assert len(sends) == 1 and sends[0]["request_sha256"] == wire[0]["sha256"]
    assert w.h.kernel.receive_cooperative(good_receipt(w)) == "OBSERVED"
    assert w.effect_state() == "OBSERVED"
    assert len(w.h.sql("SELECT 1 FROM proofs WHERE subject=? AND kind='receipt'", (w.effect,))) == 1
    assert {json.loads(x)["mission"] for (x,) in
            w.h.sql("SELECT payload FROM events WHERE kind='CF_SEND_OPENED' AND subject=?", (w.effect,))} == {MISSION}
    assert w.h.kernel.cf_send_status(w.effect)["sends"] == [{"seq": 1, "state": "COMPLETED"}]
    # Observed: no further provider send for this operation (budget 1, effect not SUBMITTING).
    with pytest.raises(Denied):
        w.open(2)


# ================================== T07 drift / STOP before send; UNKNOWN
@pytest.mark.parametrize("inject", ["withdraw", "graph-stop", "revoke", "expire", "drift", "broker-latch"])
def test_T07_drift_or_stop_immediately_before_send_zero_sends(tmp_path, inject):
    w = World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    def hook(world, phase, n):
        h = world.h
        if phase != ("after-admit" if inject == "broker-latch" else "before-admit"):
            return None
        if inject == "withdraw":
            call(h, "owner", "cf-qualification-withdraw", {"store": h.ledger.store_id, "qualification": digest(world.entry)})
        elif inject == "graph-stop":
            stop = h.sign("owner", "mission-graph-stop", {"store": h.ledger.store_id, "graph": world.c["graph"]})
            h.anchor.record_graph_stop(h.ledger.store_id, world.c["graph"], stop)
        elif inject == "revoke":
            h.kernel.revoke(h.sign("owner", "revoke", {"domain": "permit", "subject": "repo-p"}))
        elif inject == "expire":
            world.ms += FIXTURE_TIMEOUT_MS + 1
        elif inject == "drift":
            world.route = lambda: {**cf().route_of(world.entry), "binding_sha256": "9" * 64}
        elif inject == "broker-latch":
            return {"ok": True, "latch": "AIOS STOP during evidence await"}
        return None
    r = w.bridge([chat()], [answer()], hook=hook)
    assert r["wire"] == 0
    assert r["stopped"] in ("held", "refused-stopped")
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(w.ledger_sends())))
    assert w.effect_state() != "OBSERVED"


@pytest.mark.parametrize("loss", ["timeout", "transport-reset", "truncated", "lost-ack"])
def test_T07_after_send_unknown_no_retry_resolve_prior_only(tmp_path, loss):
    w = World(tmp_path, budget=2)
    w.admit(); assert w.native_exec()["ok"] is True
    upstream = {"timeout": [{"hang": True}], "transport-reset": [{"status": 200, "reset": True, "chunks": ["{"]}],
                "truncated": [{"status": 200, "contentType": "text/event-stream",
                               "chunks": ['data: {"id":"c","model":"%s","choices":[{"index":0,"delta":{"role":"assistant","content":"x"}}]}\n\n' % MODEL]}],
                "lost-ack": [json.loads(json.dumps(answer()))]}[loss]
    reqs = [chat(stream=(loss == "truncated")), chat(stream=(loss == "truncated"))]  # SDK retry
    r = w.bridge(reqs, upstream, record=(loss != "lost-ack"), timeout_ms=300 if loss == "timeout" else FIXTURE_TIMEOUT_MS)
    assert r["wire"] == 1  # never a second wire send, even with the client retry
    status = w.h.kernel.cf_send_status(w.effect)["sends"]
    if loss == "lost-ack":
        assert status == [{"seq": 1, "state": "UNKNOWN"}]
    else:
        assert status[0]["state"] == "UNKNOWN" and r["gated"][1]["outcome"].startswith("unknown-")
    with pytest.raises(Denied):
        w.open(2)
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(w.ledger_sends())))
    if loss == "lost-ack":
        # Resolve the PRIOR attempt only, from the retained broker receipt.
        assert w.outcome(1, r["gated"][1]) == "COMPLETED"
        assert w.outcome(1, r["gated"][1]) == "COMPLETED"
        assert w.wire_count() == 1


# ========================================== T08 B29 terminal outcomes
T08 = {
    "quota-3036": ([{"status": 429, "body": json.dumps({"errors": [{"code": 3036, "message": "daily free allocation"}]})}], "quota-terminal", "TERMINAL_REFUSED"),
    "paid-only-5035": ([{"status": 403, "body": json.dumps({"errors": [{"code": 5035}]})}], "paid-only-terminal", "TERMINAL_REFUSED"),
    "capacity-3040": ([{"status": 429, "body": json.dumps({"errors": [{"code": 3040}]})}], "capacity-terminal", "TERMINAL_REFUSED"),
    "bare-429": ([{"status": 429, "body": "too many"}], "http-terminal", "UNKNOWN"),
    "redirect": ([{**answer(), "redirected": True}], "route-violation", "UNKNOWN"),
    "bad-model": ([answer(model="@cf/other/model")], "route-violation", "UNKNOWN"),
    "duplicate-key": ([{"status": 200, "body": '{"id":"c","id":"d","object":"chat.completion","model":"%s","choices":[]}' % MODEL}], "unknown-invalid", "UNKNOWN"),
    "truncated-sse": ([{"status": 200, "contentType": "text/event-stream", "chunks": ['data: {"id":"c","model":"%s","choices":[{"index":0,"delta":{"content":"x"}}]}\n\n' % MODEL]}], "unknown-truncated", "UNKNOWN"),
}


@pytest.mark.parametrize("case", sorted(T08))
def test_T08_b29_outcomes_terminal_or_unknown_no_follow_on_send(tmp_path, case):
    upstream, outcome, state = T08[case]
    w = World(tmp_path, budget=3)
    w.admit(); assert w.native_exec()["ok"] is True
    stream = case == "truncated-sse"
    r = w.bridge([chat(stream=stream), chat(stream=stream), chat(stream=stream)], upstream)  # SDK callback retries
    assert r["wire"] == 1 and r["gated"][1]["outcome"] == outcome
    assert [x["outcome"] for x in r["receipts"][1:]] == ["refused-stopped", "refused-stopped"]
    assert r["gated"][1]["upstream"] is True and r["states"][1] == state
    with pytest.raises(Denied):
        w.open(2)
    with pytest.raises(Denied):  # no false zero-cost success
        w.h.kernel.receive_cooperative(w.receipt(w.proof([{"seq": 1, "request_sha256": r["gated"][1]["requestSha256"],
                                                           "evidence": "0" * 64}])))
    assert w.effect_state() == "SUBMITTING"


# ============================================== T09 tool flow (two turns)
TOOL = [{"id": "call_b30_1", "type": "function", "function": {"name": "edit", "arguments": "{\"path\":\"candidate.py\"}"}}]
TOOLS = [{"type": "function", "function": {"name": "edit", "parameters": {"type": "object"}}}]


def turn2(tool_call_id="call_b30_1"):
    return chat([{"role": "user", "content": "fix"}, {"role": "assistant", "content": None, "tool_calls": TOOL},
                 {"role": "tool", "tool_call_id": tool_call_id, "content": "ok"}], tools=TOOLS)


def test_T09_two_turn_tool_flow_exactly_two_sends(tmp_path):
    w = World(tmp_path, budget=2)
    w.admit(); assert w.native_exec()["ok"] is True
    r = w.bridge([chat(tools=TOOLS), turn2()], [answer(content=None, finish="tool_calls", tool_calls=TOOL), answer(cid="cmpl-2")])
    assert r["wire"] == 2 and r["admitted"] == [1, 2] and r["states"] == {1: "COMPLETED", 2: "COMPLETED"}
    sends = w.ledger_sends(); assert len(sends) == 2 and sends[0]["request_sha256"] != sends[1]["request_sha256"]
    # Never claim the two-turn flow as one wire send, nor double-count.
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(sends[:1])))
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(sends + sends[:1])))
    assert w.h.kernel.receive_cooperative(w.receipt(w.proof(sends))) == "OBSERVED"


def test_T09_single_turn_budget_refuses_second_turn(tmp_path):
    w = World(tmp_path, budget=1)
    w.admit(); assert w.native_exec()["ok"] is True
    r = w.bridge([chat(tools=TOOLS), turn2()], [answer(content=None, finish="tool_calls", tool_calls=TOOL), answer(cid="cmpl-2")])
    assert r["wire"] == 1 and r["admitted"] == [1] and r["stopped"] == "held"


@pytest.mark.parametrize("case", ["wrong-id", "missing-finish", "malformed-args", "ambiguous-ids"])
def test_T09_bad_tool_flow_refusal_or_unknown_no_completed_receipt(tmp_path, case):
    w = World(tmp_path, budget=2)
    w.admit(); assert w.native_exec()["ok"] is True
    first = answer(content=None, finish="tool_calls", tool_calls=TOOL)
    if case == "missing-finish":
        first = answer(content=None, finish=None, tool_calls=TOOL)
    elif case == "malformed-args":
        first = answer(content=None, finish="tool_calls", tool_calls=[{**TOOL[0], "function": {"name": "edit", "arguments": "{bad"}}])
    elif case == "ambiguous-ids":
        first = answer(content=None, finish="tool_calls", tool_calls=[TOOL[0], TOOL[0]])
    r = w.bridge([chat(tools=TOOLS), turn2("call_wrong" if case == "wrong-id" else "call_b30_1")], [first, answer(cid="cmpl-2")])
    if case == "wrong-id":
        assert r["wire"] == 1 and r["receipts"][-1]["outcome"] == "refused-local"
        assert w.h.kernel.cf_send_status(w.effect)["sends"] == [{"seq": 1, "state": "COMPLETED"}]
    else:
        assert r["wire"] == 1 and r["states"][1] == "UNKNOWN"
        with pytest.raises(Denied):
            w.open(2)
        with pytest.raises(Denied):
            w.h.kernel.receive_cooperative(w.receipt(w.proof([])))
    # No fabricated two-turn completed receipt.
    fabricated = [{"seq": 1, "request_sha256": "1" * 64, "evidence": "2" * 64}, {"seq": 2, "request_sha256": "3" * 64, "evidence": "4" * 64}]
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(w.proof(fabricated)))


# ================================== T10 durable Timon state / completion
def timon_db(path, **row):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE missions(id,agent_name,status,interrupted_reason,free_only,ended_at,backend_override,model_override)")
        db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,mission_id,type,timestamp,payload)")
        r = {"id": MISSION, "agent_name": "aios-fenced-x", "status": "completed", "interrupted_reason": None, "free_only": 1,
             "ended_at": 2000, "backend_override": "opencode", "model_override": "timon-cloudflare-workers-ai/" + MODEL, **row}
        db.execute("INSERT INTO missions VALUES(?,?,?,?,?,?,?,?)", tuple(r[k] for k in
                   ("id", "agent_name", "status", "interrupted_reason", "free_only", "ended_at", "backend_override", "model_override")))
    return path


def add_result(path, ts=1000, cost=0, stop="end_turn", mission=MISSION, error=False):
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO events(mission_id,type,timestamp,payload) VALUES(?,?,?,?)",
                   (mission, "result", ts, json.dumps({"is_error": error, "total_cost_usd": cost, "stop_reason": stop})))


@pytest.mark.parametrize("case", ["missing-row", "no-result", "late-error", "nonzero-cost", "unknown-cost", "wrong-backend",
                                  "wrong-model", "late-after-stop", "wrong-mission", "running-failed", "non-free"])
def test_T10_durable_mission_contradiction_refuses_completion(tmp_path, case):
    route = {"opencode_model": "timon-cloudflare-workers-ai/" + MODEL, "model": MODEL}
    p = tmp_path / "timon.db"
    if case == "missing-row":
        timon_db(p, id="00000000-0000-4000-8000-000000000009")
    else:
        timon_db(p, **{"wrong-backend": {"backend_override": "claude"}, "wrong-model": {"model_override": "opencode/deepseek-v4.1-flash-free"},
                       "running-failed": {"status": "failed", "interrupted_reason": "crash"}, "non-free": {"free_only": 0}}.get(case, {}))
    if case != "no-result":
        add_result(p, cost={"nonzero-cost": 0.01, "unknown-cost": None}.get(case, 0),
                   mission="00000000-0000-4000-8000-000000000007" if case == "wrong-mission" else MISSION)
    if case == "late-error":
        add_result(p, ts=1100, error=True)
    if case == "late-after-stop":
        add_result(p, ts=5000)
    with sqlite3.connect(p) as db:
        with pytest.raises(Denied):
            cf().verify_cf_durable_mission(db, MISSION, "aios-fenced-x", route,
                                           stop_requested_ms=4000 if case == "late-after-stop" else None)
    timon_db(tmp_path / "ok.db"); add_result(tmp_path / "ok.db")
    with sqlite3.connect(tmp_path / "ok.db") as db:  # positive control
        assert cf().verify_cf_durable_mission(db, MISSION, "aios-fenced-x", route)


@pytest.mark.parametrize("case", ["nonzero-cost", "wrong-model", "wrong-mission", "no-local-stop", "stdout-only"])
def test_T10_kernel_rejects_completion_and_oracle_never_promotes(tmp_path, case):
    w = World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    assert w.bridge([chat()], [answer()])["wire"] == 1
    sends = w.ledger_sends()
    proof = {"nonzero-cost": lambda: w.proof(sends, total_cost_usd=1),
             "wrong-model": lambda: w.proof(sends, route="timon-cloudflare-workers-ai/@cf/other/model"),
             "wrong-mission": lambda: w.proof(sends, mission="00000000-0000-4000-8000-000000000002"),
             "no-local-stop": lambda: {k: v for k, v in w.proof(sends).items() if k != "local_stop"},
             "stdout-only": lambda: w.proof(None)}[case]()
    with pytest.raises(Denied):
        w.h.kernel.receive_cooperative(w.receipt(proof))
    with pytest.raises(Denied):
        call(w.h, "oracle", "repo-writer-finalize", {"effect": w.effect, "receipt": "0" * 64, "review_proof": "0" * 64, "result": "PASS"})
    assert w.effect_state() == "SUBMITTING"


# ================================================= T11 credential custody
def test_T11_native_env_only_broker_capability(tmp_path):
    w = World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    r = w.bridge([chat()], [answer()])  # bridge() checks the env built from the real broker url+capability
    assert r["wire"] == 1
    wire = json.loads(w.wire.read_text().splitlines()[0])
    assert wire["auth_is_fixture_token"] is True  # the token reached only the broker's fake wire


@pytest.mark.parametrize("case", ["raw-token-env", "billing-token-env", "cf-api-env", "other-url", "remote-url", "token-as-key",
                                  "other-model", "extra-provider", "duplicate-key", "legacy-config", "missing-home"])
def test_T11_wrong_raw_env_or_route_rejected(tmp_path, case):
    route = {"opencode_model": "timon-cloudflare-workers-ai/" + MODEL, "model": MODEL}
    env = native_env("http://127.0.0.1:4567/v1", "a" * 64)
    cfg = json.loads(env["OPENCODE_CONFIG_CONTENT"])
    ns = "timon-cloudflare-workers-ai"
    if case == "raw-token-env":
        env["CLOUDFLARE_API_TOKEN"] = TOKEN
    elif case == "billing-token-env":
        env["CF_BILLING_READ_TOKEN"] = TOKEN
    elif case == "cf-api-env":
        env["CLOUDFLARE_ACCOUNT_ID"] = ACCOUNT
    elif case == "other-url":
        cfg["provider"][ns]["options"]["baseURL"] = "http://127.0.0.1:4567/v2"
    elif case == "remote-url":
        cfg["provider"][ns]["options"]["baseURL"] = ENDPOINT
    elif case == "token-as-key":
        cfg["provider"][ns]["options"]["apiKey"] = TOKEN
    elif case == "other-model":
        cfg["model"] = ns + "/@cf/other/model"
    elif case == "extra-provider":
        cfg["provider"]["openai"] = {"options": {"apiKey": "x"}}
    elif case == "legacy-config":
        cfg = {"model": "opencode/deepseek-v4.1-flash-free", "small_model": "opencode/deepseek-v4.1-flash-free",
               "enabled_providers": ["opencode"], "share": "disabled", "autoupdate": False, "mcp": {}}
    elif case == "missing-home":
        del env["XDG_STATE_HOME"]
    env["OPENCODE_CONFIG_CONTENT"] = json.dumps(cfg)
    if case == "duplicate-key":
        env["OPENCODE_CONFIG_CONTENT"] = env["OPENCODE_CONFIG_CONTENT"][:-1] + ',"model":"x"}'
    with pytest.raises(cf().CfDenied):
        cf().cf_native_environment(env, route)
    from scripts.dr_reset_timon_backend_shim import cf_precheck
    with pytest.raises(Denied):
        cf_precheck(env)
    ok = native_env("http://127.0.0.1:4567/v1", "a" * 64)
    clean, port = cf().cf_native_environment(ok, route)
    assert port == 4567 and "TIMON_API_TOKEN" not in clean


def test_T11_untrusted_or_symlinked_profile_refused(tmp_path):
    from scripts.dr_reset_timon_backend_support import load_profile, root_file
    real = tmp_path / "profile.json"; real.write_text("{}")
    link = tmp_path / "link.json"; link.symlink_to(real)
    for p in (real, link):  # owned by the non-root test user, or a symlink: never a trusted profile
        with pytest.raises((Denied, OSError)):
            root_file(p, 8192)
        with pytest.raises((Denied, OSError)):
            load_profile(p)


# ======================================== T12 crash / lost ACK recovery
def test_T12_crash_after_fd_grant_before_dispatch_preserves_fence_no_respawn(tmp_path):
    w = World(tmp_path)
    w.admit(); assert w.native_exec()["ok"] is True
    # Simulated crash: the native launcher died after the FD grant, before dispatch.
    w.h.kernel = Kernel(Ledger(w.h.path), w.h.principals, w.h.witness, clock=lambda: w.h.time, anchor=w.h.anchor,
                        cf_qualifications=(w.entry,), cf_clock_ms=lambda: w.ms)
    assert w.reserved() is True and len(w.mode()) == 1 and w.effect_state() == "SUBMITTING"
    assert w.native_exec()["ok"] is False  # no automatic respawn / second grant
    assert w.h.kernel.cf_send_status(w.effect)["sends"] == []
    with pytest.raises(Denied):  # a send without its completed fence chain is not provable: UNKNOWN stays
        w.h.kernel.receive_cooperative(w.receipt(w.proof([])))
    assert w.wire_count() == 0


def test_T12_lost_ack_after_send_recovery_unknown_or_exact_observation_only(tmp_path):
    w = World(tmp_path, budget=2)
    w.admit(); assert w.native_exec()["ok"] is True
    r = w.bridge([chat()], [answer()], record=False)  # bridge died before recording the outcome
    assert r["wire"] == 1
    w.h.kernel = Kernel(Ledger(w.h.path), w.h.principals, w.h.witness, clock=lambda: w.h.time, anchor=w.h.anchor,
                        cf_qualifications=(w.entry,), cf_clock_ms=lambda: w.ms)
    assert w.h.kernel.cf_send_status(w.effect) == {"effect": w.effect, "sends": [{"seq": 1, "state": "UNKNOWN"}], "retry": False, "authority": "NONE"}
    with pytest.raises(Denied, match="UNKNOWN"):
        w.open(2)
    with pytest.raises(Denied):  # an outcome for a send never admitted
        w.outcome(2, r["gated"][1])
    assert w.outcome(1, r["gated"][1]) == "COMPLETED"  # exact retained observation resolves the prior attempt only
    assert w.reserved() is True and w.wire_count() == 1
