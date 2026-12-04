"""Regression tests for audit findings C1 (patch-path guard), M1 (provider env)
and L1 (unambiguous HMAC messages)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from adapters.bounded_process import provider_env, scoped_provider_signing_env
from core.agent_repair_worker import AgentRepairWorker, RepairWorkerError
from core.repo_paths import UnsafePatchPath, canonical_patch_parts, safe_patch_target
from core.repository_patch_adapter import _safe_repo_path

BYPASSES = [
    "./.git/config", ".git/config", ".GIT/config", "a//.git/config", "a/.git/hooks/pre-commit",
    "./.github/workflows/x.yml", ".github/workflows/x.yml", ".GitHub/CODEOWNERS",
    "./.aios/state.json", "./secrets/k", "Secrets/k", "./tests/test_x.py", "x/Tests/a.py",
    "./conftest.py", "pkg/CONFTEST.py", "../x", "a/../../x", "/etc/passwd", "a/./b",
    "a/", "", " ", "a\\b", "C:/x", "a/b:stream", "a\x00b", ".gitmodules",
]


@pytest.fixture()
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    return tmp_path.resolve()


@pytest.mark.parametrize("raw", BYPASSES)
def test_every_call_site_rejects_non_canonical_or_protected_paths(repo, raw):
    with pytest.raises(UnsafePatchPath):
        canonical_patch_parts(raw)
    with pytest.raises(ValueError):
        _safe_repo_path(repo, raw)
    worker = AgentRepairWorker.__new__(AgentRepairWorker)
    worker.root = repo
    with pytest.raises(RepairWorkerError):
        worker._safe_path(raw)


@pytest.mark.parametrize("raw", ["src/app.py", "core/x.py", "README.md", ".github_notes.md"])
def test_canonical_source_paths_are_accepted(repo, raw):
    assert safe_patch_target(repo, raw) == repo.joinpath(*raw.split("/"))


def test_symlinked_component_is_refused(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (repo / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(UnsafePatchPath):
        safe_patch_target(repo, "link/x.py")


def test_trusted_test_tree_mode_allows_tests_but_not_git():
    assert canonical_patch_parts("tests/test_a.py", protected=False) == ("tests", "test_a.py")
    for raw in ("./tests/test_a.py", ".git/config", "a//b", "../x"):
        with pytest.raises(UnsafePatchPath):
            canonical_patch_parts(raw, protected=False)


def test_provider_env_drops_authority_material():
    src = {
        "PATH": "/bin", "HOME": "/h", "LC_ALL": "C", "KICAD8_SYMBOL_DIR": "/s",
        "AIOS_AUTHORITY_ATTESTATION_SECRET": "x" * 32, "AIOS_PROVIDER_SIGNING_KEYS": "{}",
        "AIOS_PROVIDER_KEYRING": "{}", "GITHUB_TOKEN": "t", "AWS_SECRET_ACCESS_KEY": "k",
        "OPENAI_API_KEY": "k", "MY_PASSWORD": "p", "RANDOM_VAR": "r",
    }
    assert provider_env(src) == {"PATH": "/bin", "HOME": "/h", "LC_ALL": "C",
                                 "KICAD8_SYMBOL_DIR": "/s"}


def test_scoped_signing_env_contains_only_own_provider():
    src = {"AIOS_PROVIDER_SIGNING_KEYS": json.dumps({"a": "s" * 16, "b": "t" * 16})}
    env = scoped_provider_signing_env("a", src)
    assert json.loads(env["AIOS_PROVIDER_SIGNING_KEYS"]) == {"a": "s" * 16}
    assert scoped_provider_signing_env("zzz", src) == {}


def test_subprocess_provider_cannot_read_ambient_secrets(monkeypatch):
    from adapters.bounded_process import run_bounded
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "s" * 32)
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", json.dumps({"p": "k" * 16}))
    code = "import os,json;print(json.dumps(sorted(k for k in os.environ if k.startswith('AIOS_'))))"
    out = run_bounded([sys.executable, "-c", code], timeout=30, max_stdout_bytes=4096,
                      max_stderr_bytes=4096, env=provider_env())
    assert json.loads(out.stdout) == []


@pytest.mark.parametrize("fields", [
    ("a\nb", "c", "d"), ("a", "b\r", "d"), ("a", "b", "c\nd"),
])
def test_artifact_attestation_rejects_line_breaks(fields):
    from core.artifact_attestation import attest_artifact, verify_artifact_attestation
    with pytest.raises(ValueError):
        attest_artifact(*fields, secret="s" * 32)
    good = attest_artifact("a", "b", "c", secret="s" * 32)
    assert verify_artifact_attestation(*fields, good, "s" * 32) is False


def test_artifact_attestation_field_boundary_collision_is_impossible():
    from core.artifact_attestation import attest_artifact, verify_artifact_attestation
    att = attest_artifact("a", "b", "c", secret="s" * 32)
    assert verify_artifact_attestation("a", "b", "c", att, "s" * 32)
    with pytest.raises(ValueError):
        attest_artifact("a\nb", "c", "d", secret="s" * 32)


def test_permit_attestation_message_rejects_line_breaks():
    from core import attestation
    with pytest.raises(ValueError):
        attestation._message("CT-1", "PT-1\nx", "issuer")
    with pytest.raises(ValueError):
        attestation._message("CT-1", "PT-1", "iss\r")


def test_evidence_attestation_message_rejects_separator():
    from core import evidence
    rec = {"digest": "d", "provider": "p\\nq", "run_id": "r"}
    with pytest.raises(ValueError):
        evidence._attestation_message(rec)
    rec = {"digest": "d", "provider": "p", "run_id": "r"}
    assert evidence._attestation_message(rec).count(b"\\n") == 3


def test_lower_layers_use_public_effect_validation():
    root = Path(__file__).resolve().parents[1]
    for rel in ("core/gateway_effect_adapter.py", "core/external_effect.py", "core/repair_reconcile.py"):
        assert "_validate_persisted_effect" not in (root / rel).read_text(encoding="utf-8"), rel


def test_gateway_retry_permit_verifier_is_public_key_only():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from core.gateway_retry_permit import GatewayRetryPermitSigner, PERMIT_FIELDS
    signer = GatewayRetryPermitSigner(Ed25519PrivateKey.generate())
    fields = {k: "x" for k in PERMIT_FIELDS if k not in {"key_id", "type", "algorithm", "permit_id"}}
    permit = signer.sign(fields)
    verifier = signer.verifier()
    assert not hasattr(verifier, "sign") and not hasattr(verifier, "_private_key")
    assert verifier.verify(permit)
    assert not verifier.verify({**permit, "actor": "attacker"})
    other = GatewayRetryPermitSigner(Ed25519PrivateKey.generate()).verifier()
    assert not other.verify(permit)


def test_l2_gateway_adapter_holds_no_issuing_capability():
    root = Path(__file__).resolve().parents[1]
    src = (root / "core" / "gateway_effect_adapter.py").read_text(encoding="utf-8")
    for name in ("issue_retry_authorization", "GatewayRetryPermitSigner", "issuer_secret"):
        assert name not in src, name
