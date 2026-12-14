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
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import ATTESTED, BLOCKED, UNKNOWN, runner_attestation, signing, trust_pin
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
                                      custody=sctx.backend.custody, authorization=_auth(sctx.authorizer, sctx.req),
                                      insecure_loopback_for_tests=True)
        assert len(client.sign(dict(sctx.unsigned))) == 128
        with pytest.raises(signing.SigningRefused):  # same authorization again: service refuses (403)
            client.sign(dict(sctx.unsigned, nonce="y" * 32))
        H.evil = True
        client2 = signing.RemoteSigner(url, key_id=sctx.backend.key_id, public_key_hex=sctx.backend.public_key_hex,
                                       custody=sctx.backend.custody, authorization=_auth(sctx.authorizer, sctx.req),
                                       insecure_loopback_for_tests=True)
        with pytest.raises(signing.SigningRefused):  # forged signature from the service is not accepted
            client2.sign(dict(sctx.unsigned, nonce="w" * 32))
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ runner attestation

RA_ROOT = "/sys/fs/cgroup/eea-delegated"
RA_ANCHORS = "a" * 64
RA_LAUNCHER = "b" * 64


def _statement(tmp_path, key, **over):
    body = {"schema": runner_attestation.SCHEMA, "runner_id": "r1", "image_digest": "sha256:" + "c" * 64,
            "kernel": platform.release(), "cgroup_delegated_root": os.path.realpath(RA_ROOT),
            "cgroup_controllers": ["cpu", "memory", "pids"], "launcher_sha256": RA_LAUNCHER,
            "trust_anchors_sha256": RA_ANCHORS, "run_id": "run-1", "nonce": os.urandom(16).hex(),
            "delegation_source": "infrastructure", "issued_at": NOW - 10, "expires_at": NOW + 1800,
            "key_id": key.key_id}
    body.update(over)
    sig = key._key.sign(runner_attestation.DOMAIN + canonical_bytes({k: body[k] for k in runner_attestation.FIELDS}))
    f = tmp_path / f"ra-{os.urandom(4).hex()}.json"
    f.write_text(json.dumps({**body, "signature": sig.hex()}))
    return str(f)


def test_runner_attestation_rules(tmp_path, monkeypatch):
    """Statement checks with a throwaway infrastructure key; not evidence of any real runner."""
    monkeypatch.setattr(runner_attestation, "_controllers", lambda root: ["cpu", "memory", "pids"])
    infra = Signer(Ed25519PrivateKey.generate(), "infra")
    keys = {infra.key_id: infra.public_key_hex}
    nd = tmp_path / "ra-n"
    nd.mkdir(mode=0o700)
    led = NonceLedger(str(nd))

    def ev(env, root=RA_ROOT, **kw):
        args = dict(anchors_digest=RA_ANCHORS, run_id="run-1", nonce_ledger=led)
        args.update(kw)
        return runner_attestation.evaluate(env, keys, root, **args)
    assert ev({})["status"] == "unattested"
    wf = ev({runner_attestation.SOURCE_ENV: "workflow"})
    assert wf["status"] == "unattested" and wf["delegation_source"] == "workflow"
    good = _statement(tmp_path, infra)
    ok = ev({runner_attestation.FILE_ENV: good})
    assert ok["status"] == "attested" and ok["delegation_source"] == "infrastructure"
    assert ok["launcher_sha256"] == RA_LAUNCHER and ok["image_digest"].startswith("sha256:")
    replay = ev({runner_attestation.FILE_ENV: good})
    assert replay["status"] == "invalid" and "statement nonce already used (replay)" in replay["reasons"]
    other = Signer(Ed25519PrivateKey.generate(), "x")
    cases = ((_statement(tmp_path, other), {}, "attestation key not pinned in trust anchors"),
             (_statement(tmp_path, infra, kernel="0.0"), {}, "kernel differs from the attested runner"),
             (_statement(tmp_path, infra, delegation_source="workflow"), {}, "delegation not provided by infrastructure"),
             (_statement(tmp_path, infra, expires_at=NOW - 1), {}, "expired, not yet valid or validity too long"),
             (_statement(tmp_path, infra, expires_at=NOW + 7200), {}, "expired, not yet valid or validity too long"),
             (_statement(tmp_path, infra, image_digest="latest"), {}, "image digest malformed"),
             (_statement(tmp_path, infra, cgroup_controllers=["cpu", "memory"]), {},
              "cgroup controllers differ from the attested configuration"),
             (_statement(tmp_path, infra, trust_anchors_sha256="d" * 64), {},
              "attested trust-anchor digest differs from the pinned anchors"),
             (_statement(tmp_path, infra, run_id="run-2"), {}, "statement is for another run"),
             (_statement(tmp_path, infra, nonce="short"), {}, "nonce malformed"),
             (_statement(tmp_path, infra), {"nonce_ledger": None}, "no nonce ledger: statement freshness cannot be enforced"))
    for path, kw, expect in cases:
        r = ev({runner_attestation.FILE_ENV: path}, **kw)
        assert r["status"] == "invalid" and expect in r["reasons"], (expect, r)
    assert ev({runner_attestation.FILE_ENV: _statement(tmp_path, infra)}, "/sys/fs/cgroup/other")["status"] == "invalid"
    # tampering with any signed field after signing
    doc = json.loads(Path(_statement(tmp_path, infra)).read_text())
    doc["runner_id"] = "r2"
    t = tmp_path / "tampered.json"
    t.write_text(json.dumps(doc))
    assert "signature invalid" in ev({runner_attestation.FILE_ENV: str(t)})["reasons"]
    # launcher binding is confirmed after the Supervisor builds the launcher
    fresh = ev({runner_attestation.FILE_ENV: _statement(tmp_path, infra)})
    assert runner_attestation.confirm_launcher(fresh, RA_LAUNCHER)["status"] == "attested"
    bad = runner_attestation.confirm_launcher(fresh, "e" * 64)
    assert bad["status"] == "invalid" and bad["launcher_mismatch"] is True
    assert runner_attestation.confirm_launcher(None, RA_LAUNCHER)["status"] == "unattested"


def test_production_verifier_rejects_unattested_runner_even_with_production_custody(vctx, monkeypatch):
    """Only the runner rule is under test: custody check is satisfied by naming a production kind."""
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    monkeypatch.setattr("core.eea.verify.is_production_custody", lambda c: True)
    v = verify(ev, vctx.req, vctx.anchors, now_ns=vctx.now, production=True)
    assert v.status == UNKNOWN and ("trust pin" in v.reasons[0] or "runner" in v.reasons[0])


# ------------------------------------------------------------------ RemoteSigner transport rules

def _tls_material(tmp_path, host_ip="127.0.0.1"):
    """Throwaway loopback CA + server cert for transport tests only (not a production credential)."""
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, srv_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(name("eea-test-ca")).issuer_name(name("eea-test-ca"))
          .public_key(ca_key.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    srv = (x509.CertificateBuilder().subject_name(name("eea-test-signer")).issuer_name(ca.subject)
           .public_key(srv_key.public_key()).serial_number(2).not_valid_before(now - datetime.timedelta(minutes=5))
           .not_valid_after(now + datetime.timedelta(hours=1))
           .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host_ip))]), critical=False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
           .sign(ca_key, hashes.SHA256()))
    d = tmp_path / f"tls-{os.urandom(3).hex()}"
    d.mkdir()
    (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (d / "srv.pem").write_bytes(srv.public_bytes(serialization.Encoding.PEM))
    (d / "srv.key").write_bytes(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    return d


def _https_service(sctx, tls_dir, *, redirect=False):
    import ssl

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if redirect:
                self.send_response(307)
                self.send_header("Location", "https://127.0.0.1:1/elsewhere")
                self.end_headers()
                return
            try:
                out = signing.serve_request(sctx.authority, body)
                self.send_response(200)
            except signing.SigningRefused as exc:
                out = json.dumps({"error": str(exc)}).encode()
                self.send_response(403)
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tls_dir / "srv.pem"), str(tls_dir / "srv.key"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _client(sctx, url, **kw):
    return signing.RemoteSigner(url, key_id=sctx.backend.key_id, public_key_hex=sctx.backend.public_key_hex,
                                custody=sctx.backend.custody, authorization=_auth(sctx.authorizer, sctx.req), **kw)


def test_remote_signer_url_and_timeout_rules(sctx):
    for url, kw in (("http://127.0.0.1:9/sign", {}),                                   # http without test flag
                    ("http://10.0.0.1:9/sign", {"insecure_loopback_for_tests": True}),  # http to non-loopback
                    ("https://signer.example/sign", {}),                               # https without pinned CA
                    ("ftp://signer.example/x", {"ca_file": "/dev/null"}),
                    ("https://u:p@signer.example/sign", {"ca_file": __file__}),
                    ("https://signer.example/sign?x=1", {"ca_file": __file__})):
        with pytest.raises((ValueError, OSError)):
            _client(sctx, url, **kw)
    for t in (0, -1, 61, "5"):
        with pytest.raises(ValueError):
            _client(sctx, "http://127.0.0.1:9/sign", insecure_loopback_for_tests=True, timeout=t)


def test_remote_signer_tls_pinned_ca_hostname_redirect_proxy_and_timeout(sctx, tmp_path, monkeypatch):
    good, other = _tls_material(tmp_path), _tls_material(tmp_path)
    srv = _https_service(sctx, good)
    try:
        url = f"https://127.0.0.1:{srv.server_port}/sign"
        # environment proxies are ignored (a proxy here would make the request fail)
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
        assert len(_client(sctx, url, ca_file=str(good / "ca.pem")).sign(dict(sctx.unsigned))) == 128
        with pytest.raises(signing.SigningRefused, match="unavailable"):  # wrong CA: certificate not trusted
            _client(sctx, url, ca_file=str(other / "ca.pem")).sign(dict(sctx.unsigned, nonce="v" * 32))
        with pytest.raises(signing.SigningRefused, match="unavailable"):  # hostname does not match the SAN
            _client(sctx, f"https://localhost:{srv.server_port}/sign",
                    ca_file=str(good / "ca.pem")).sign(dict(sctx.unsigned, nonce="u" * 32))
    finally:
        srv.shutdown()
    red = _https_service(sctx, good, redirect=True)
    try:
        with pytest.raises(signing.SigningRefused, match="unavailable"):
            _client(sctx, f"https://127.0.0.1:{red.server_port}/sign",
                    ca_file=str(good / "ca.pem")).sign(dict(sctx.unsigned, nonce="t" * 32))
    finally:
        red.shutdown()
    import socket
    hang = socket.socket()
    hang.bind(("127.0.0.1", 0))
    hang.listen(1)  # accepts the TCP connection, never answers: timeout -> refused, not a hang
    try:
        t0 = time.monotonic()
        with pytest.raises(signing.SigningRefused):
            _client(sctx, f"https://127.0.0.1:{hang.getsockname()[1]}/sign", ca_file=str(good / "ca.pem"),
                    timeout=1).sign(dict(sctx.unsigned, nonce="s" * 32))
        assert time.monotonic() - t0 < 10
    finally:
        hang.close()


def test_supervisor_refuses_external_signer_not_pinned_by_anchors(repo, launches):
    other = Signer(Ed25519PrivateKey.generate(), "kms:aws")

    class Client:
        key_id, public_key_hex, custody = other.key_id, other.public_key_hex, other.custody

        def sign(self, unsigned):
            raise AssertionError("must not be asked to sign")
    res = _run(repo, repo.candidate(repo.benign), pin_env(repo.pin), signer=Client())
    assert res["status"] == UNKNOWN and launches == []
    assert any("not pinned by the trust anchors" in r for r in res["reasons"])


# ------------------------------------------------------------------ audit regression: runner attestation is re-verified

def _prod_ra_ctx(vctx, tmp_path, monkeypatch):
    import dataclasses
    monkeypatch.setattr("core.eea.verify.is_production_custody", lambda c: True)  # stands in for KMS custody only
    monkeypatch.setattr(runner_attestation, "_controllers", lambda root: ["cpu", "memory", "pids"])
    infra = Signer(Ed25519PrivateKey.generate(), "infra")  # throwaway test key, not an infrastructure key
    anchors = dataclasses.replace(vctx.anchors, runner_keys={infra.key_id: infra.public_key_hex})
    nd = tmp_path / f"ran-{os.urandom(3).hex()}"
    nd.mkdir(mode=0o700)

    def ra(**over):
        st = _statement(tmp_path, infra, **{"trust_anchors_sha256": anchors.digest, "run_id": vctx.req["run_id"],
                                            "launcher_sha256": "1" * 64, **over})
        return runner_attestation.evaluate({runner_attestation.FILE_ENV: st}, anchors.runner_keys, RA_ROOT,
                                           anchors_digest=anchors.digest, run_id=vctx.req["run_id"],
                                           nonce_ledger=NonceLedger(str(nd)))
    return anchors, ra


def _prod_ev(vctx, ra, **over):
    over.setdefault("init_digest", "1" * 64)
    return _evidence(vctx.repo.signer, vctx.req, now=vctx.now, trust_pin_digest=vctx.anchors.pin.digest,
                     runner_attestation=ra, **over)


def test_production_verifier_rejects_self_declared_runner_attestation(vctx, tmp_path, monkeypatch):
    """Audit finding: a bare {"status": "attested"} written by the runner used to be accepted."""
    anchors, _ra = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    for claim in ({"status": "attested", "delegation_source": "infrastructure"},
                  {"status": "attested", "delegation_source": "infrastructure", "statement": {"nonce": "x"}}):
        v = verify(_prod_ev(vctx, claim), vctx.req, anchors, nonce_ledger=vctx.nonces, now_ns=vctx.now,
                   production=True)
        assert v.status == UNKNOWN and "not independently verified" in v.reasons[0], v


def test_production_verifier_rechecks_statement_bindings_and_replay(vctx, tmp_path, monkeypatch):
    anchors, ra = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    good = ra()
    assert good["status"] == "attested" and "statement" in good, good
    v = verify(_prod_ev(vctx, good), vctx.req, anchors, nonce_ledger=vctx.nonces, now_ns=vctx.now, production=True)
    assert v.status == ATTESTED, v
    # same statement in another evidence (new evidence nonce): replay of the infrastructure statement
    v2 = verify(_prod_ev(vctx, good, nonce="m" * 32), vctx.req, anchors, nonce_ledger=vctx.nonces, now_ns=vctx.now,
                production=True)
    assert v2.status == BLOCKED and "runner attestation statement already used" in v2.reasons[0], v2
    # launcher recorded in evidence differs from the attested launcher
    v3 = verify(_prod_ev(vctx, ra(), nonce="k" * 32, init_digest="2" * 64), vctx.req, anchors, now_ns=vctx.now,
                production=True)
    assert v3.status == UNKNOWN and "attested launcher differs" in v3.reasons[0], v3
    # runner rewrote a recorded field / statement signed for another run / tampered statement
    forged = dict(ra(), runner_id="other")
    assert "evidence runner_id differs" in verify(_prod_ev(vctx, forged, nonce="h" * 32), vctx.req, anchors,
                                                  now_ns=vctx.now, production=True).reasons[0]
    tampered = ra()
    tampered = dict(tampered, statement=dict(tampered["statement"], image_digest="sha256:" + "f" * 64),
                    image_digest="sha256:" + "f" * 64)
    assert "signature invalid" in verify(_prod_ev(vctx, tampered, nonce="g" * 32), vctx.req, anchors,
                                         now_ns=vctx.now, production=True).reasons[0]
    other_run = ra(run_id="another-run")  # Supervisor already refuses it; verifier refuses it independently
    assert other_run["status"] == "invalid"
    smuggled = dict(good, statement=dict(other_run.get("statement") or json.loads(Path(
        _statement(tmp_path, Signer(Ed25519PrivateKey.generate(), "x"))).read_text())))
    assert verify(_prod_ev(vctx, smuggled, nonce="f" * 32), vctx.req, anchors, now_ns=vctx.now,
                  production=True).status == UNKNOWN


# ------------------------------------------------------------------ audit regression: untrusted names and encodings

@pytest.mark.parametrize("nonce", ["..", "/etc", "a/../../x", ".hidden", "", "x" * 200, "a\x00b"])
def test_signer_refuses_path_like_nonce_without_touching_ledgers(sctx, tmp_path, nonce):
    """Audit finding: the evidence nonce (runner input) was used as a file name in the signer's ledger."""
    auth = _auth(sctx.authorizer, sctx.req)
    with pytest.raises(signing.SigningRefused, match="safe identifier"):
        sctx.authority.sign(dict(sctx.unsigned, nonce=nonce), auth)
    assert sorted(os.listdir(tmp_path / "auth")) == [] and sorted(os.listdir(tmp_path / "nonce")) == []
    assert len(sctx.authority.sign(dict(sctx.unsigned), auth)) == 128  # authorization was not burned


def test_nonce_ledger_rejects_unsafe_names(tmp_path):
    from core.eea.ledger import LedgerError
    d = tmp_path / "n"
    d.mkdir(mode=0o700)
    nl = NonceLedger(str(d))
    for bad in ("..", "/etc", "../x", ".x", "a/b", ""):
        with pytest.raises(LedgerError):
            nl.consumed(bad)
        with pytest.raises(LedgerError):
            nl.consume(bad)
    assert nl.consume("ra-" + "a" * 32) and not nl.consume("ra-" + "a" * 32)


def test_verifier_lone_surrogate_is_a_verdict_not_a_crash(vctx):
    """Audit finding: canonical encoding raised UnicodeEncodeError for JSON-parsed lone surrogates."""
    from core.eea.canonical import CanonicalError, canonical_bytes
    bad = json.loads('{"x": "\\ud800"}')
    with pytest.raises(CanonicalError):
        canonical_bytes(bad)
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    ev["reasons"] = [bad["x"]]
    assert verify(ev, vctx.req, vctx.anchors, nonce_ledger=vctx.nonces, now_ns=vctx.now, production=False).status \
        == BLOCKED
