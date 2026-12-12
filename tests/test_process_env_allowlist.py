# AIOS-CONTRACT: Subprocess boundaries must use an explicit allowlist and scrub all secrets,
#                signing keys, keyrings, tokens, and cloud credentials.
# AIOS-REGRESSION: P0 denylist in core/process_env.py previously leaked Ed25519 keys, keyrings,
#                  GITHUB_TOKEN, AWS_*, and arbitrary *_SECRET/*_TOKEN variables.
# AIOS-OWNER: AIOS security boundary
# AIOS-COVERAGE-GAP: Allowlist + sensitive-pattern scrubbing across default and explicit env.

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.process_env import child_process_environment, is_sensitive_env_key  # noqa: E402


SECRET_KEYS = (
    "AIOS_AUTHORITY_ATTESTATION_SECRET",
    "AIOS_EVIDENCE_SIGNING_SECRET",
    "AIOS_AUTHORITY_SIGNING_KEY",
    "AIOS_AUTHORITY_SIGNING_KEY_FILE",
    "AIOS_AUTHORITY_TRUSTED_KEYS",
    "AIOS_PROVIDER_SIGNING_KEYS",
    "AIOS_PROVIDER_KEYRING",
    "AIOS_RETRY_ISSUER_KEYRING",
    "AIOS_PROVIDER_ED25519_KEYRING",
    "AIOS_TRY_OPERATION_KEYRING",
    "AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE",
    "AIOS_GATEWAY_RETRY_PUBLIC_KEYS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "TRY_PROVIDER_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "CUSTOM_API_KEY",
    "DB_PASSWORD",
    "UNLISTED_RANDOM_VAR",
)


def test_default_env_allowlists_safe_vars_and_withholds_secrets(monkeypatch):
    for idx, key in enumerate(SECRET_KEYS):
        monkeypatch.setenv(key, f"secret-value-{idx}")
    monkeypatch.setenv("AIOS_TEST_ENV_DUMP", "/tmp/env_dump.json")
    monkeypatch.setenv("MINIMIND_ROOT", "/tmp/minimind")
    monkeypatch.setenv("AIOS_POLICY_DIGEST", "sha256:" + "0" * 64)

    child = child_process_environment()

    for key in SECRET_KEYS:
        assert key not in child, f"secret/unlisted key leaked: {key}"
    assert child["AIOS_TEST_ENV_DUMP"] == "/tmp/env_dump.json"
    assert child["MINIMIND_ROOT"] == "/tmp/minimind"
    assert child["AIOS_POLICY_DIGEST"] == "sha256:" + "0" * 64


def test_explicit_env_is_also_allowlisted_and_scrubbed():
    parent = dict(os.environ)
    for key in SECRET_KEYS:
        parent[key] = "explicit-secret"
    parent["AIOS_CONTRACT_ID"] = "CT-" + "a" * 64
    parent["AIOS_ABSORPTION_REPAIR_MAX_ATTEMPTS"] = "2"

    child = child_process_environment(parent)

    for key in SECRET_KEYS:
        assert key not in child, f"explicit env leaked: {key}"
    assert child["AIOS_CONTRACT_ID"] == "CT-" + "a" * 64
    assert child["AIOS_ABSORPTION_REPAIR_MAX_ATTEMPTS"] == "2"


@pytest.mark.parametrize("key", [
    "AIOS_AUTHORITY_SIGNING_KEY",
    "GITHUB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "GOOGLE_API_KEY",
    "AZURE_TENANT_ID",
    "MY_CUSTOM_TOKEN",
    "SERVICE_PASSWORD",
])
def test_sensitive_key_classifier(key):
    assert is_sensitive_env_key(key)
