#!/usr/bin/env python3
"""Run a disposable, model-free B1 mission through signed JSON ingress.

Run from repository root with python -m scripts.dr_reset_reference_demo.
No host credentials, network, external tools, or persistent files are used.
"""
import json
from pathlib import Path
import sqlite3
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from core.vnext_authority import CAPABILITY, MANIFEST, POLICY, VERSION, Kernel, Principal, canonical, digest
from core.vnext_ledger import Ledger
from core.vnext_endpoint import ReferenceEndpoint


def main():
    keys = {role: Ed25519PrivateKey.generate() for role in
            ("owner", "issuer", "worker", "broker", "oracle", "witness")}
    principals = {role: Principal(role, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
                  for role, key in keys.items()}

    def signed(role, kind, body):
        payload = {"version": VERSION, "signer": role, "kind": kind, "body": body}
        return {"signer": role, "kind": kind, "body": body,
                "signature": keys[role].sign(canonical(payload).encode()).hex()}

    with tempfile.TemporaryDirectory(prefix="aios-vnext-fixture-") as root:
        path = Path(root) / "ledger.sqlite"
        ledger=Ledger(path)
        contract = dict(version=VERSION, store=ledger.store_id, owner="owner", tenant="demo", project="fixture",
                        mission="demo", node="one", worker="worker", issuer="issuer",
                        capability=CAPABILITY, manifest=MANIFEST, policy=POLICY,
                        target="local-counter", receiver="local", receiver_instance=None, action="increment", source=digest("demo"), proposal_input=None, oracle_suite=None, oracle_runner=None,
                        cost_usd=0, max_attempts=1, expires=200)
        permit = dict(id="demo-permit", contract=digest(contract), worker="worker",
                      issuer_epoch=1, permit_epoch=1, expires=180)

        def witness(issuer, permit_id, challenge):
            return signed("witness", "checkpoint", dict(
                issuer=issuer, permit=permit_id, issuer_epoch=1, permit_epoch=1,
                permit_digest=digest(permit), status="ACTIVE", observed_at=100, challenge=challenge))

        kernel = Kernel(ledger, principals, witness, clock=lambda:100)
        endpoint = ReferenceEndpoint(kernel)

        def send(role, kind, body, **extra):
            return endpoint.handle(canonical({"request":signed(role,kind,body),**extra}).encode())

        cid = send("owner", "contract", contract)
        effect = kernel.effect_id(contract)
        if send("worker", "claim", {"contract":cid,"effect":effect},
                permit=signed("issuer","permit",permit)) != "CLAIMED":
            raise RuntimeError("claim failed")
        if send("broker","send",{"effect":effect}) != "OBSERVED":
            raise RuntimeError("observation failed")
        # Read-only oracle independently checks the actual durable effect row.
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            observed = db.execute("SELECT receipt FROM effects WHERE id=? AND state='OBSERVED'", (effect,)).fetchall()
            sent = db.execute("SELECT request FROM fixture_sends WHERE effect=?", (effect,)).fetchall()
        if len(observed) != 1 or len(sent) != 1:
            raise RuntimeError("fixture evidence cardinality")
        receipt = json.loads(observed[0][0])
        evidence = json.loads(sent[0][0])
        if receipt != {"request":evidence,"observed":"fixture.counter.inserted"}:
            raise RuntimeError("fixture evidence mismatch")
        verdict = send("oracle","decision",dict(effect=effect,receipt=digest(receipt),
                                                  evidence=digest(evidence),result="PASS"))
        replay = send("broker","send",{"effect":effect})
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            count = db.execute("SELECT count(*) FROM fixture_sends").fetchone()[0]
        if verdict != "PASS" or replay != "TERMINAL" or count != 1:
            raise RuntimeError("terminal or replay invariant")
        print(json.dumps({"scope":"model-free transactional fixture", "terminal":verdict,
                          "actual_effects":count, "replay_state":replay, "cost_usd":0}))


if __name__ == "__main__":
    main()
