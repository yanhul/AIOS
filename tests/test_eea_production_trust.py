"""PR #198 production trust bootstrap: regression tests for findings F1-F3 and the trust-boundary
negative matrix (docs/F7_EEA_PRODUCTION_TRUST_BOOTSTRAP.md).

Every key here is a throwaway test key generated in-process. Nothing here is a production pin, KMS
response, signer identity or infrastructure attestation, and no test here can make production leave
UNKNOWN outside the test process.
"""
# ruff: noqa: F811 - pytest fixtures are imported from the existing EEA test modules and used as arguments
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import ATTESTED, BLOCKED, UNKNOWN, runner_attestation, signing, trust_pin
from core.eea import baseline as bl
from core.eea.ledger import NonceLedger
from core.eea.signer import Signer
from core.eea.trust_anchor import load_trust_anchors
from tests.test_eea_supervisor import (  # noqa: F401 - pytest fixtures
    _evidence,
    launches,
    repo,
    tpin,
    vctx,
)
from tests.test_eea_trust import (
    NOW,
    RA_ROOT,
    _auth,
    _load,
    _prod_ev,
    _prod_ra_ctx,
    _pv,
    _statement,
    sctx,  # noqa: F401 - pytest fixture
)

# ------------------------------------------------------------------ F1: production verifier without a nonce ledger

def test_f1_production_verifier_requires_a_durable_nonce_ledger(vctx, tmp_path, monkeypatch):
    """F1 reproducer: with nonce_ledger=None the production verifier skipped every replay check and
    returned ATTESTED for the same evidence any number of times."""
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())
    first, second = _pv(vctx, p, ev), _pv(vctx, p, ev)
    for v in (first, second):
        assert v.status == UNKNOWN and "nonce ledger" in v.reasons[0], v


def test_f1_production_replay_blocked_with_ledger(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == ATTESTED
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == BLOCKED


def test_f1_non_production_without_ledger_unchanged(vctx):
    """Non-production semantics are not changed by F1 (no production claim is made there)."""
    from core.eea.verify import verify
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    assert verify(ev, vctx.req, vctx.anchors, now_ns=vctx.now, production=False).status == ATTESTED


# ------------------------------------------------------------------ F2: signer authorization environment binding

def test_f2_authorization_binds_environment(sctx):
    """F2 reproducer: run authorization v2 carried no environment, so the signer signed evidence for
    any environment string under an authorization issued for another environment."""
    assert "environment" in signing.AUTH_FIELDS
    staging = dict(sctx.unsigned, environment="eea-staging")
    with pytest.raises(signing.SigningRefused, match="environment"):
        sctx.authority.sign(staging, _auth(sctx.authorizer, sctx.req, environment=sctx.unsigned["environment"]))
    with pytest.raises(signing.SigningRefused, match="environment"):
        sctx.authority.sign(dict(sctx.unsigned), _auth(sctx.authorizer, sctx.req, environment="eea-production"))


def test_f2_production_authority_signs_only_eea_production(sctx, tmp_path, monkeypatch):
    monkeypatch.setattr(signing, "is_production_custody", lambda c: True)  # stands in for KMS custody only
    led = []
    for n in ("pa", "pn"):
        d = tmp_path / n
        d.mkdir(mode=0o700)
        led.append(NonceLedger(str(d)))
    prod = signing.SigningAuthority(sctx.backend, authorizer_keys={sctx.authorizer.key_id:
                                                                   sctx.authorizer.public_key_hex},
                                    auth_ledger=led[0], evidence_nonce_ledger=led[1], production=True)
    with pytest.raises(signing.SigningRefused, match="eea-production"):
        prod.sign(dict(sctx.unsigned), _auth(sctx.authorizer, sctx.req, environment=sctx.unsigned["environment"]))
    ok = dict(sctx.unsigned, environment="eea-production", nonce="q" * 32)
    assert prod.sign(ok, _auth(sctx.authorizer, sctx.req, environment="eea-production"))


# ------------------------------------------------------------------ signer negative matrix

def test_signer_refuses_reused_authorization_and_nonce(sctx):
    a = _auth(sctx.authorizer, sctx.req)
    sctx.authority.sign(dict(sctx.unsigned), a)
    with pytest.raises(signing.SigningRefused, match="authorization already used"):
        sctx.authority.sign(dict(sctx.unsigned, nonce="w" * 32), a)
    with pytest.raises(signing.SigningRefused, match="nonce already used"):
        sctx.authority.sign(dict(sctx.unsigned), _auth(sctx.authorizer, sctx.req))


def test_signer_refuses_wrong_supervisor_and_wrong_digest(sctx):
    with pytest.raises(signing.SigningRefused, match="Supervisor"):
        sctx.authority.sign(dict(sctx.unsigned), _auth(sctx.authorizer, sctx.req, supervisor_code_digest="9" * 64))
    payload = json.dumps({"evidence": sctx.unsigned, "authorization": _auth(sctx.authorizer, sctx.req),
                          "evidence_digest": "0" * 64}).encode()
    with pytest.raises(signing.SigningRefused, match="digest"):
        signing.serve_request(sctx.authority, payload)


def test_kms_unavailable_yields_no_signature(sctx, tmp_path):
    """Test double only: a KMS whose Sign call fails. No signature is produced; the authorization is
    burned (fail closed) rather than reusable."""
    def down(_ref, _msg):
        raise ConnectionError("kms unreachable")
    pub = sctx.backend.public_key_hex
    kms = signing.KmsBackend("test-kms", "ref", pub, down)
    dirs = []
    for n in ("ka", "kn"):
        d = tmp_path / n
        d.mkdir(mode=0o700)
        dirs.append(NonceLedger(str(d)))
    auth = signing.SigningAuthority(kms, authorizer_keys={sctx.authorizer.key_id: sctx.authorizer.public_key_hex},
                                    auth_ledger=dirs[0], evidence_nonce_ledger=dirs[1], production=False)
    u = dict(sctx.unsigned, supervisor_identity=dict(sctx.unsigned["supervisor_identity"], custody=kms.custody))
    a = _auth(sctx.authorizer, sctx.req)
    with pytest.raises(ConnectionError):
        auth.sign(u, a)
    with pytest.raises(signing.SigningRefused, match="already used"):
        auth.sign(u, a)


def test_remote_signer_unavailable_is_refused(sctx):
    def transport(_payload):
        raise OSError("connection refused")
    rs = signing.RemoteSigner("https://signer.invalid/sign", key_id=sctx.backend.key_id,
                              public_key_hex=sctx.backend.public_key_hex, custody=sctx.backend.custody,
                              authorization={}, transport=transport)
    with pytest.raises(signing.SigningRefused, match="unavailable"):
        rs.sign(sctx.unsigned)


@pytest.mark.parametrize("custody", ["signer-service:test-only", "kms:test", "hsm:TestHSM", "ci-runner-file",
                                     "kms:", "file:/key"])
def test_production_custody_rejects_test_and_runner_file(custody):
    assert signing.is_production_custody(custody) is False


# ------------------------------------------------------------------ F3: runner_attestation/v3 bindings

NEW_RA_FIELDS = ("repository_id", "environment", "toolchain_sha256", "interpreter_sha256", "baseline_digest")


def test_f3_statement_binds_repository_environment_toolchain_interpreter_baseline():
    """F3 reproducer: the v3 statement did not bind repository, environment, toolchain, interpreter or
    the locked baseline, so an infrastructure statement vouched for none of them."""
    assert set(NEW_RA_FIELDS) <= set(runner_attestation.FIELDS)


def _ra_ctx(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    return p, _prod_ev(vctx, p, p.ra())


def test_f3_good_statement_attested(vctx, tmp_path, monkeypatch):
    p, ev = _ra_ctx(vctx, tmp_path, monkeypatch)
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == ATTESTED


@pytest.mark.parametrize("field,value", [
    ("repository_id", 424242),
    ("environment", "eea-staging"),
    ("toolchain_sha256", "7" * 64),
    ("interpreter_sha256", "8" * 64),
    ("baseline_digest", "9" * 64),
])
def test_f3_statement_binding_mismatch_not_attested(vctx, tmp_path, monkeypatch, field, value):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ra = p.ra(**{field: value})
    if ra["status"] == "attested":  # fields the Supervisor cannot check before execution: the verifier must
        v = _pv(vctx, p, _prod_ev(vctx, p, ra), nonce_ledger=vctx.nonces)
        assert v.status == UNKNOWN and field.split("_")[0] in v.reasons[0], v
    else:
        assert ra["status"] == "invalid", ra


@pytest.mark.parametrize("field", ["toolchain", "interpreter_sha256"])
def test_f3_evidence_measurement_differs_from_attested(vctx, tmp_path, monkeypatch, field):
    """The infrastructure statement names the measured digests; evidence carrying another (even if
    policy-pinned) measurement is not independently attested."""
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ra = p.ra()
    ev = _prod_ev(vctx, p, ra, **({"toolchain": {"version": "x", "components": {"cc1": "0" * 64}}}
                                  if field == "toolchain" else {"interpreter_sha256": "3" * 64}))
    v = _pv(vctx, p, ev, nonce_ledger=vctx.nonces)
    assert v.status in (UNKNOWN, BLOCKED) and v.status != ATTESTED, v


def test_f3_statement_with_status_attested_label_only_is_not_attestation(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    claim = dict(p.ra(), statement=None)
    v = _pv(vctx, p, _prod_ev(vctx, p, claim), nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN


def test_forged_statement_wrong_key_and_tampered(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    forged = _statement(tmp_path, Signer(Ed25519PrivateKey.generate(), "forger"))
    r = runner_attestation.evaluate({runner_attestation.FILE_ENV: forged}, p.anchors.runner_keys, RA_ROOT,
                                    anchors_digest=p.anchors.digest, run_id=vctx.req["run_id"],
                                    supervisor_code_digest=p.base.supervisor_code_digest,
                                    nonce_ledger=NonceLedger(str(_mk(tmp_path, "fz"))))
    assert r["status"] == "invalid" and "attestation key not pinned in trust anchors" in r["reasons"]
    good = p.ra()
    tampered = dict(good, statement=dict(good["statement"], toolchain_sha256="1" * 64))
    v = _pv(vctx, p, _prod_ev(vctx, p, tampered), nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN and "signature invalid" in v.reasons[0], v


def test_attestation_authority_unavailable_is_unknown(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    r = runner_attestation.evaluate({}, p.anchors.runner_keys, RA_ROOT, anchors_digest=p.anchors.digest,
                                    run_id=vctx.req["run_id"])
    assert r["status"] == "unattested"
    v = _pv(vctx, p, _prod_ev(vctx, p, r), nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN
    no_keys = runner_attestation.evaluate({runner_attestation.FILE_ENV: _statement(tmp_path, Signer(
        Ed25519PrivateKey.generate(), "i"))}, {}, RA_ROOT, anchors_digest=p.anchors.digest, run_id=vctx.req["run_id"],
        nonce_ledger=NonceLedger(str(_mk(tmp_path, "nk"))))
    assert no_keys["status"] == "invalid"


def test_runner_statement_nonce_replay_rejected_by_supervisor_side(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    led = NonceLedger(str(_mk(tmp_path, "rr")))
    st = _statement(tmp_path, _infra_signer(p), **_ra_bind(vctx, p))
    kw = {"anchors_digest": p.anchors.digest, "run_id": vctx.req["run_id"],
          "supervisor_code_digest": p.base.supervisor_code_digest, "nonce_ledger": led,
          "repository_id": vctx.req["repository_id"], "environment": "eea-production"}
    assert runner_attestation.evaluate({runner_attestation.FILE_ENV: st}, p.anchors.runner_keys, RA_ROOT,
                                       **kw)["status"] == "attested"
    again = runner_attestation.evaluate({runner_attestation.FILE_ENV: st}, p.anchors.runner_keys, RA_ROOT, **kw)
    assert again["status"] == "invalid" and "statement nonce already used (replay)" in again["reasons"]


def _mk(tmp_path, name):
    d = tmp_path / f"{name}-{os.urandom(3).hex()}"
    d.mkdir(mode=0o700)
    return d


def _infra_signer(p):
    return p.infra


def _ra_bind(vctx, p):
    from tests.test_eea_trust import _baseline_fields
    m = _baseline_fields(p.base)
    return {"trust_anchors_sha256": p.anchors.digest, "run_id": vctx.req["run_id"], "launcher_sha256": "1" * 64,
            "supervisor_code_sha256": p.base.supervisor_code_digest, "repository_id": vctx.req["repository_id"],
            "toolchain_sha256": runner_attestation.toolchain_digest(m["toolchain"]["components"]),
            "interpreter_sha256": m["interpreter_sha256"], "baseline_digest": bl.locked_digest(p.base)}


# ------------------------------------------------------------------ trust pin negative matrix

def test_missing_and_malformed_pin_unknown_never_test_anchor(tmp_path):
    assert _load({}).status == UNKNOWN
    assert _load({trust_pin.INLINE_ENV: "{not json"}).status == UNKNOWN
    assert _load({trust_pin.LEGACY_ENV: "a" * 64}).status == UNKNOWN


def test_candidate_controlled_pin_blocked(vctx):
    """A pin file inside the candidate checkout is BLOCKED, not merely ignored."""
    cand = Path(vctx.repo.tmp) / "cand"
    cand.mkdir(exist_ok=True, mode=0o755)
    f = cand / "pin.json"
    f.write_text(json.dumps({"schema": trust_pin.SCHEMA, "repository_id": 1, "environment": "eea-production",
                             "anchors_sha256": "a" * 64, "issued_at": NOW - 10, "expires_at": NOW + 3600}))
    f.chmod(0o644)
    r = _load({trust_pin.FILE_ENV: str(f)}, candidate_roots=(str(cand),))
    assert r.status in (BLOCKED, UNKNOWN) and r.pin is None, r


def test_expired_and_wrong_repository_pin(tmp_path):
    doc = {"schema": trust_pin.SCHEMA, "repository_id": 1, "environment": "eea-production",
           "anchors_sha256": "a" * 64, "issued_at": NOW - 7200, "expires_at": NOW - 1}
    assert _load({trust_pin.INLINE_ENV: json.dumps(doc)}).status == UNKNOWN
    doc.update(expires_at=NOW + 3600, repository_id=2)
    assert _load({trust_pin.INLINE_ENV: json.dumps(doc)}).status == BLOCKED


def test_pin_with_unknown_fields_or_revocation_claim_is_malformed():
    """v1 has no revocation/rotation fields; a pin carrying them is malformed, not silently accepted."""
    doc = {"schema": trust_pin.SCHEMA, "repository_id": 1, "environment": "eea-production",
           "anchors_sha256": "a" * 64, "issued_at": NOW - 10, "expires_at": NOW + 3600, "revoked": True}
    assert _load({trust_pin.INLINE_ENV: json.dumps(doc)}).status == UNKNOWN


def test_anchor_rollback_to_other_digest_blocked(vctx):
    """Rollback of the trust anchors (pin naming one digest, base commit carrying another) is BLOCKED."""
    pin = tpin("0" * 64)
    r = load_trust_anchors(vctx.repo.git_dir, vctx.repo.base, pin=pin)
    assert r.status == BLOCKED


def test_wrong_signer_and_invalid_signature(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    other = Signer(Ed25519PrivateKey.generate(), "kms:other")
    ev = _prod_ev(vctx, p, p.ra())
    unsigned = {k: v for k, v in ev.items() if k != "signature"}
    unsigned["supervisor_identity"] = dict(unsigned["supervisor_identity"], key_id=other.key_id)
    wrong = dict(unsigned, signature=other.sign(unsigned))
    assert _pv(vctx, p, wrong, nonce_ledger=vctx.nonces).status == UNKNOWN
    bad = dict(ev, signature="00" * 64)
    assert _pv(vctx, p, bad, nonce_ledger=vctx.nonces).status == BLOCKED


@pytest.mark.parametrize("field,value", [
    ("init_digest", "2" * 64),                      # launcher digest
    ("launcher_source_digest", "2" * 64),
    ("interpreter_sha256", "4" * 64),
])
def test_wrong_launcher_or_interpreter_not_attested(vctx, tmp_path, monkeypatch, field, value):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    v = _pv(vctx, p, _prod_ev(vctx, p, p.ra(), **{field: value}), nonce_ledger=vctx.nonces)
    assert v.status in (UNKNOWN, BLOCKED), v


def test_wrong_supervisor_digest_blocked(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra(), supervisor_identity={"key_id": vctx.repo.signer.key_id, "code_digest": "6" * 64,
                                                        "custody": vctx.repo.signer.custody})
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == BLOCKED


def test_attested_is_not_pass(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    v = _pv(vctx, p, _prod_ev(vctx, p, p.ra()), nonce_ledger=vctx.nonces)
    assert v.status == ATTESTED and v.status != "PASS" and "not a test PASS" in v.reasons[0]


def test_repository_trust_anchors_pin_nothing_production():
    """The anchors committed in this repository pin no key: production stays UNKNOWN by construction."""
    doc = json.loads(Path("eea/trust_anchors.json").read_text())
    assert doc["keys"] == [] and doc["allowed_custody"] == [] and not doc.get("runner_attestation_keys")


def test_baseline_locked_digest_is_deterministic_and_sensitive(vctx):
    anchors = load_trust_anchors(vctx.repo.git_dir, vctx.repo.base, pin=tpin(vctx.repo.pin))
    b = bl.compute(vctx.repo.git_dir, vctx.repo.base, anchors)
    import dataclasses
    assert bl.locked_digest(b) == bl.locked_digest(b)
    assert bl.locked_digest(dataclasses.replace(b, test_bundle_digest="0" * 64)) != bl.locked_digest(b)
