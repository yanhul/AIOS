"""P0/P1 trust boundary: independent trust pin, signing authorization and custody, runner attestation.

All keys here are throwaway test keys; custody names start with "test" or are ci-runner-file, which no
production verifier accepts. Nothing here is a production pin, credential or attestation.
"""
import http.server
import json
import os
import platform
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import BLOCKED, UNKNOWN, runner_attestation, signing, trust_pin
from core.eea.canonical import canonical_bytes, sha256_hex
from core.eea.ledger import NonceLedger
from core.eea.signer import Signer, key_id_for
from tests.test_eea_supervisor import _evidence, _run, pin_doc, pin_env, tpin
from tests.test_eea_supervisor import launches, repo, vctx  # noqa: F401,F811 - pytest fixtures
from core.eea.trust_anchor import load_trust_anchors
from core.eea.verify import verify

NOW = int(time.time())


# ------------------------------------------------------------------ trust pin

def _load(env, **kw):
    return trust_pin.load(env, repository_id=1, now=kw.pop("now", NOW), **kw)


def test_pin_missing_legacy_ambiguous_malformed_are_unknown(tmp_path):
    assert _load({}).status == UNKNOWN
    assert _load({trust_pin.LEGACY_ENV: "a" * 64}).status == UNKNOWN
    f = tmp_path / "pin.json"
    f.write_text(json.dumps(pin_doc("a" * 64)))
    f.chmod(0o644)
    assert _load({trust_pin.FILE_ENV: str(f), **pin_env("a" * 64)}).status == UNKNOWN
    for bad in ("not json", json.dumps({**pin_doc("a" * 64), "extra": 1}), json.dumps(pin_doc("A" * 64)),
                json.dumps(pin_doc("a" * 64, repository_id="1")), json.dumps(pin_doc("a" * 64, expires_at=NOW + 10**9))):
        assert _load({trust_pin.INLINE_ENV: bad}).status == UNKNOWN, bad


def test_pin_stale_and_future_unknown():
    assert _load(pin_env("a" * 64, issued_at=NOW - 7200, expires_at=NOW - 1)).status == UNKNOWN
    assert _load(pin_env("a" * 64, issued_at=NOW + 3600, expires_at=NOW + 7200)).status == UNKNOWN


def test_pin_for_another_repository_blocked():
    assert _load(pin_env("a" * 64, repository_id=999)).status == BLOCKED


def test_pin_file_permissions_and_location(tmp_path):
    d = tmp_path / "cfg"
    d.mkdir(mode=0o755)
    d.chmod(0o755)
    f = d / "pin.json"
    f.write_text(json.dumps(pin_doc("a" * 64)))
    f.chmod(0o644)
    good = _load({trust_pin.FILE_ENV: str(f)})
    assert good.status is None and good.pin.source == "file"
    f.chmod(0o666)
    assert _load({trust_pin.FILE_ENV: str(f)}).status == UNKNOWN  # world-writable pin
    f.chmod(0o644)
    d.chmod(0o777)
    assert _load({trust_pin.FILE_ENV: str(f)}).status == UNKNOWN  # writable directory
    d.chmod(0o755)
    link = d / "link.json"
    link.symlink_to(f)
    assert _load({trust_pin.FILE_ENV: str(link)}).status == UNKNOWN  # symlink
    assert _load({trust_pin.FILE_ENV: str(f)}, candidate_roots=(str(d),)).status == BLOCKED


def test_repository_modification_cannot_supply_the_pin(repo, launches):
    """A PR that edits anchors and also carries a pin-shaped file in its tree gets nothing from it."""
    rogue = Signer(Ed25519PrivateKey.generate(), "ci-runner-file")
    doc = json.dumps({"schema": "aios.eea.trust_anchors/v1", "allowed_custody": ["ci-runner-file"],
                      "keys": [{"key_id": rogue.key_id, "public_key": rogue.public_key_hex, "revoked": False}]})
    head = repo.candidate({"eea/trust_anchors.json": doc, "eea/trust_pin.json": json.dumps(pin_doc(sha256_hex(doc.encode())))})
    res = _run(repo, head, {trust_pin.FILE_ENV: str(repo.work / "eea/trust_pin.json")},
               candidate_roots=(str(repo.work),))
    assert res["status"] == BLOCKED and launches == [] and not repo.sentinel.exists()


def test_environment_injection_of_candidate_anchor_digest_blocked(repo, launches):
    """An injected pin naming the candidate's anchors cannot match the base anchors."""
    rogue = Signer(Ed25519PrivateKey.generate(), "ci-runner-file")
    doc = json.dumps({"schema": "aios.eea.trust_anchors/v1", "allowed_custody": ["ci-runner-file"],
                      "keys": [{"key_id": rogue.key_id, "public_key": rogue.public_key_hex, "revoked": False}]})
    res = _run(repo, repo.candidate(repo.benign), pin_env(sha256_hex(doc.encode())))
    assert res["status"] == BLOCKED and any("does not match pin" in r for r in res["reasons"])
    assert launches == []


def test_anchor_substitution_after_signing_rejected(vctx):
    """Evidence signed under one anchors set does not verify when another set is pinned."""
    r = vctx.repo
    ev = _evidence(r.signer, vctx.req, now=vctx.now)
    other = load_trust_anchors(r.git_dir, r.base, pin=tpin("1" * 64))
    assert verify(ev, vctx.req, other, now_ns=vctx.now, production=False).status == BLOCKED


def test_production_verifier_requires_bound_pin_attested_runner_and_custody(vctx):
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    v = verify(ev, vctx.req, vctx.anchors, now_ns=vctx.now, production=True)
    assert v.status == UNKNOWN and "custody" in v.reasons[0]
    assert not signing.is_production_custody("ci-runner-file")
    assert not signing.is_production_custody("kms:test-inmemory")
    assert signing.is_production_custody("kms:aws") and signing.is_production_custody("signer-service:aios")


# ------------------------------------------------------------------ signing authorization

class _TestBackend:
    """In-memory Ed25519 key for interface tests only. Its custody can never pass production checks."""
    custody = "signer-service:test-only"

    def __init__(self):
        self._k = Ed25519PrivateKey.generate()
        from cryptography.hazmat.primitives import serialization
        self.public_key_hex = self._k.public_key().public_bytes(serialization.Encoding.Raw,
                                                                serialization.PublicFormat.Raw).hex()
        self.key_id = key_id_for(self.public_key_hex)

    def sign_message(self, m):
        return self._k.sign(m).hex()


def _auth(authorizer, req, **over):
    a = {"schema": signing.AUTH_SCHEMA, "authorization_id": os.urandom(8).hex(), "repository_id": req["repository_id"],
         "pr_number": req["pr_number"], "pr_head_sha": req["pr_head_sha"], "merge_base_sha": req["merge_base_sha"],
         "run_id": req["run_id"], "issued_at": NOW - 10, "expires_at": NOW + 3600, "authorizer_key_id": None}
    pubhex = authorizer.public_key_hex
    a["authorizer_key_id"] = key_id_for(pubhex)
    a.update(over)
    a["signature"] = authorizer._key.sign(signing.authorization_bytes(a)).hex()
    return a


@pytest.fixture
def sctx(vctx, tmp_path):
    backend = _TestBackend()
    authorizer = Signer(Ed25519PrivateKey.generate(), "authorizer")
    dirs = []
    for n in ("auth", "nonce"):
        d = tmp_path / n
        d.mkdir(mode=0o700)
        dirs.append(NonceLedger(str(d)))
    authority = signing.SigningAuthority(backend, authorizer_keys={authorizer.key_id: authorizer.public_key_hex},
                                         auth_ledger=dirs[0], evidence_nonce_ledger=dirs[1], production=False)
    unsigned = {k: v for k, v in _evidence(vctx.repo.signer, vctx.req, now=vctx.now).items() if k != "signature"}
    unsigned["supervisor_identity"] = {"key_id": backend.key_id, "code_digest": "x" * 64, "custody": backend.custody}
    return type("S", (), dict(backend=backend, authorizer=authorizer, authority=authority, unsigned=unsigned,
                              req=vctx.req))


def test_signing_requires_valid_single_use_authorization(sctx):
    a = _auth(sctx.authorizer, sctx.req)
    sig = sctx.authority.sign(dict(sctx.unsigned), a)
    from core.eea.signer import verify_signature
    assert verify_signature(sctx.backend.public_key_hex, sctx.unsigned, sig)
    with pytest.raises(signing.SigningRefused):  # authorization replay
        sctx.authority.sign(dict(sctx.unsigned, nonce="z" * 32), a)
    with pytest.raises(signing.SigningRefused):  # evidence nonce replay with a fresh authorization
        sctx.authority.sign(dict(sctx.unsigned), _auth(sctx.authorizer, sctx.req))


@pytest.mark.parametrize("case", ["none", "unpinned", "badsig", "expired", "longttl", "other_head", "other_run"])
def test_signing_refuses_bad_authorization(sctx, case):
    if case == "none":
        a = None
    elif case == "unpinned":
        a = _auth(Signer(Ed25519PrivateKey.generate(), "x"), sctx.req)
    elif case == "badsig":
        a = _auth(sctx.authorizer, sctx.req)
        a["run_id"] = "other"
    elif case == "expired":
        a = _auth(sctx.authorizer, sctx.req, issued_at=NOW - 7200, expires_at=NOW - 1)
    elif case == "longttl":
        a = _auth(sctx.authorizer, sctx.req, expires_at=NOW + 10 * 86400)
    elif case == "other_head":
        a = _auth(sctx.authorizer, sctx.req, pr_head_sha="0" * 40)
    else:
        a = _auth(sctx.authorizer, sctx.req, run_id="run-999")
    with pytest.raises(signing.SigningRefused):
        sctx.authority.sign(dict(sctx.unsigned), a)


@pytest.mark.parametrize("mutate", [
    lambda u: u.update(status="PASS"),
    lambda u: u.pop("execution_units"),
    lambda u: u.update(execution_units=[]),
    lambda u: u.update(candidate_commit="0" * 40),
    lambda u: u.update(supervisor_identity={"key_id": "ed25519:" + "0" * 32, "code_digest": "x", "custody": "c"}),
    lambda u: u.update(extra_field=1),
])
def test_signing_refuses_arbitrary_or_unbound_payloads(sctx, mutate):
    u = json.loads(json.dumps(sctx.unsigned))
    mutate(u)
    with pytest.raises(signing.SigningRefused):
        sctx.authority.sign(u, _auth(sctx.authorizer, sctx.req))


def test_production_authority_refuses_non_production_custody(sctx, tmp_path):
    for custody_backend in (sctx.backend, Signer(Ed25519PrivateKey.generate(), "ci-runner-file")):
        with pytest.raises(signing.SigningRefused):
            signing.SigningAuthority(custody_backend, authorizer_keys={}, auth_ledger=None,
                                     evidence_nonce_ledger=None, production=True)


def test_kms_adapter_rejects_malformed_provider_signature():
    k = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    b = signing.KmsBackend("test-provider", "key/1", pub, lambda ref, m: b"\x00" * 10)
    assert b.custody == "kms:test-provider" and not signing.is_production_custody(b.custody)
    with pytest.raises(signing.SigningRefused):
        b.sign_message(b"m")


def test_remote_signer_over_http_and_malicious_service(sctx):
    """Real loopback HTTP round trip to a service running SigningAuthority; the client holds no key."""
    class H(http.server.BaseHTTPRequestHandler):
        evil = False

        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            try:
                out = signing.serve_request(sctx.authority, body)
                if H.evil:
                    out = json.dumps({"signature": "00" * 64}).encode()
                self.send_response(200)
            except signing.SigningRefused as exc:
                out = json.dumps({"error": str(exc)}).encode()
                self.send_response(403)
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/sign"
        client = signing.RemoteSigner(url, key_id=sctx.backend.key_id, public_key_hex=sctx.backend.public_key_hex,
                                      custody=sctx.backend.custody, authorization=_auth(sctx.authorizer, sctx.req))
        assert len(client.sign(dict(sctx.unsigned))) == 128
        with pytest.raises(signing.SigningRefused):  # same authorization again: service refuses (403)
            client.sign(dict(sctx.unsigned, nonce="y" * 32))
        H.evil = True
        client2 = signing.RemoteSigner(url, key_id=sctx.backend.key_id, public_key_hex=sctx.backend.public_key_hex,
                                       custody=sctx.backend.custody, authorization=_auth(sctx.authorizer, sctx.req))
        with pytest.raises(signing.SigningRefused):  # forged signature from the service is not accepted
            client2.sign(dict(sctx.unsigned, nonce="w" * 32))
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ runner attestation

def _statement(tmp_path, key, **over):
    body = {"schema": runner_attestation.SCHEMA, "runner_id": "r1", "image_id": "img", "kernel": platform.release(),
            "cgroup_delegated_root": os.path.realpath("/sys/fs/cgroup/eea-delegated"),
            "delegation_source": "infrastructure", "issued_at": NOW - 10, "expires_at": NOW + 3600,
            "key_id": key.key_id}
    body.update(over)
    sig = key._key.sign(runner_attestation.DOMAIN + canonical_bytes({k: body[k] for k in runner_attestation.FIELDS}))
    f = tmp_path / f"ra-{os.urandom(4).hex()}.json"
    f.write_text(json.dumps({**body, "signature": sig.hex()}))
    return str(f)


def test_runner_attestation_rules(tmp_path):
    infra = Signer(Ed25519PrivateKey.generate(), "infra")
    keys = {infra.key_id: infra.public_key_hex}
    root = "/sys/fs/cgroup/eea-delegated"
    ev = runner_attestation.evaluate
    assert ev({}, keys, root)["status"] == "unattested"
    wf = ev({runner_attestation.SOURCE_ENV: "workflow"}, keys, root)
    assert wf["status"] == "unattested" and wf["delegation_source"] == "workflow"
    ok = ev({runner_attestation.FILE_ENV: _statement(tmp_path, infra)}, keys, root)
    assert ok["status"] == "attested" and ok["delegation_source"] == "infrastructure"
    other = Signer(Ed25519PrivateKey.generate(), "x")
    for path, expect in ((_statement(tmp_path, other), "attestation key not pinned in trust anchors"),
                         (_statement(tmp_path, infra, kernel="0.0"), "kernel differs from the attested runner"),
                         (_statement(tmp_path, infra, delegation_source="workflow"),
                          "delegation not provided by infrastructure"),
                         (_statement(tmp_path, infra, expires_at=NOW - 1), "expired or not yet valid")):
        r = ev({runner_attestation.FILE_ENV: path}, keys, root)
        assert r["status"] == "invalid" and expect in r["reasons"], r
    assert ev({runner_attestation.FILE_ENV: _statement(tmp_path, infra)}, keys, "/sys/fs/cgroup/other")["status"] == \
        "invalid"


def test_production_verifier_rejects_unattested_runner_even_with_production_custody(vctx, monkeypatch):
    """Only the runner rule is under test: custody check is satisfied by naming a production kind."""
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    monkeypatch.setattr("core.eea.verify.is_production_custody", lambda c: True)
    v = verify(ev, vctx.req, vctx.anchors, now_ns=vctx.now, production=True)
    assert v.status == UNKNOWN and ("trust pin" in v.reasons[0] or "runner" in v.reasons[0])
