"""Batch 1 P0 regressions for least-privilege subprocess environments.

All credential values below are synthetic. These tests exercise both the shared
spawn boundary and MiniMind's test-mode child environment.
"""
from __future__ import annotations

import json
import os
import sys

from core.process_env import child_process_environment, is_sensitive_env_key


FAKE_SECRETS = {
    "AIOS_AUTHORITY_ATTESTATION_SECRET": "fake-attestation-secret",
    "AIOS_EVIDENCE_SIGNING_SECRET": "fake-evidence-secret",
    "AIOS_AUTHORITY_SIGNING_KEY": "fake-private-key",
    "AIOS_AUTHORITY_SIGNING_KEY_FILE": "/fake/private/key.pem",
    "AIOS_PROVIDER_SIGNING_KEYS": "{}",
    "AIOS_PROVIDER_KEYRING": '{"minimind":"fake-hmac-key"}',
    "AIOS_RETRY_ISSUER_KEYRING": '{"issuer":"fake-hmac-key"}',
    "AIOS_PROVIDER_ED25519_KEYRING": '{"keys":{}}',
    "AIOS_TRY_OPERATION_KEYRING": '{"key":"fake"}',
    "AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": "/fake/retry/private.pem",
    "GITHUB_TOKEN": "fake-github-token",
    "GH_TOKEN": "fake-gh-token",
    "TRY_PROVIDER_TOKEN": "fake-provider-token",
    "AWS_SECRET_ACCESS_KEY": "fake-aws-secret",
    "GOOGLE_APPLICATION_CREDENTIALS": "/fake/google-credentials.json",
    "OPENAI_API_KEY": "fake-openai-key",
    "FUTURE_INTEGRATION_SECRET": "fake-future-secret",
}


def test_sensitive_inventory_is_filtered_and_parent_is_unchanged():
    parent = {
        "PATH": os.environ.get("PATH", ""),
        "AIOS_TEST_ENV_DUMP": "/tmp/aios-env-dump.json",
        "AIOS_CONTRACT_ID": "contract-test",
        "CUSTOM_UNTRUSTED_SETTING": "must-not-inherit",
        **FAKE_SECRETS,
    }
    before = dict(parent)

    child = child_process_environment(parent)

    assert parent == before, "environment filtering must not mutate the parent"
    assert set(FAKE_SECRETS).isdisjoint(child)
    assert "CUSTOM_UNTRUSTED_SETTING" not in child
    assert child["AIOS_CONTRACT_ID"] == "contract-test"
    assert child["AIOS_TEST_ENV_DUMP"] == parent["AIOS_TEST_ENV_DUMP"]
    assert all(is_sensitive_env_key(name) for name in FAKE_SECRETS)


def test_sensitive_key_classifier_covers_common_secret_shapes():
    for name in (
        "AWS_ACCESS_KEY_ID",
        "AZURE_CLIENT_SECRET",
        "GOOGLE_API_KEY",
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "AIOS_NEW_PROVIDER_KEYRING",
        "AIOS_NEW_SIGNING_KEY",
    ):
        assert is_sensitive_env_key(name), name


def test_minimind_test_child_uses_shared_allowlist():
    from adapters.minimind.runner import MiniMindAdapter, UNISOLATED_FOR_TESTS

    parent = {
        "PATH": os.environ.get("PATH", ""),
        "AIOS_CONTRACT_ID": "contract-test",
        "CUSTOM_UNTRUSTED_SETTING": "must-not-inherit",
        **FAKE_SECRETS,
    }
    # A valid empty provider-key map lets the adapter reach the environment
    # filter without pretending the parent holds MiniMind's signing key.
    parent["AIOS_PROVIDER_SIGNING_KEYS"] = "{}"

    child = MiniMindAdapter(name="minimind", isolation=UNISOLATED_FOR_TESTS).child_environment(parent)

    assert set(FAKE_SECRETS).isdisjoint(child)
    assert "CUSTOM_UNTRUSTED_SETTING" not in child
    assert child["AIOS_CONTRACT_ID"] == "contract-test"
    assert "PATH" in child


def test_run_bounded_child_receives_only_filtered_environment(tmp_path):
    from adapters.bounded_process import run_bounded

    dump = tmp_path / "child-env.json"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "AIOS_TEST_ENV_DUMP": str(dump),
        "AIOS_CONTRACT_ID": "contract-test",
        "CUSTOM_UNTRUSTED_SETTING": "must-not-inherit",
        **FAKE_SECRETS,
    }
    env["AIOS_PROVIDER_SIGNING_KEYS"] = "{}"
    before = dict(env)
    probe = (
        "import json, os; "
        "open(os.environ['AIOS_TEST_ENV_DUMP'], 'w', encoding='utf-8').write(json.dumps(dict(os.environ)))"
    )

    result = run_bounded(
        [sys.executable, "-c", probe],
        timeout=15,
        max_stdout_bytes=4096,
        max_stderr_bytes=4096,
        env=env,
    )

    assert result.returncode == 0
    received = json.loads(dump.read_text(encoding="utf-8"))
    assert set(FAKE_SECRETS).isdisjoint(received)
    assert "CUSTOM_UNTRUSTED_SETTING" not in received
    assert received["AIOS_CONTRACT_ID"] == "contract-test"
    assert env == before, "run_bounded must not mutate the supplied environment"


def test_run_bounded_default_environment_filters_inherited_secrets(tmp_path, monkeypatch):
    from adapters.bounded_process import run_bounded

    dump = tmp_path / "inherited-child-env.json"
    monkeypatch.setenv("AIOS_TEST_ENV_DUMP", str(dump))
    monkeypatch.setenv("AIOS_CONTRACT_ID", "contract-test")
    monkeypatch.setenv("CUSTOM_UNTRUSTED_SETTING", "must-not-inherit")
    for name, value in FAKE_SECRETS.items():
        monkeypatch.setenv(name, "{}" if name == "AIOS_PROVIDER_SIGNING_KEYS" else value)

    probe = (
        "import json, os; "
        "open(os.environ['AIOS_TEST_ENV_DUMP'], 'w', encoding='utf-8').write(json.dumps(dict(os.environ)))"
    )
    result = run_bounded(
        [sys.executable, "-c", probe],
        timeout=15,
        max_stdout_bytes=4096,
        max_stderr_bytes=4096,
    )

    assert result.returncode == 0
    received = json.loads(dump.read_text(encoding="utf-8"))
    assert set(FAKE_SECRETS).isdisjoint(received)
    assert "CUSTOM_UNTRUSTED_SETTING" not in received
    assert received["AIOS_CONTRACT_ID"] == "contract-test"


def test_public_trust_anchors_are_not_classified_as_secrets():
    public = {
        "PATH": os.environ.get("PATH", ""),
        "AIOS_AUTHORITY_TRUSTED_KEYS": '{"keys":{"root":"public-key"}}',
        "AIOS_GATEWAY_RETRY_PUBLIC_KEYS": '{"keys":{"retry":"public-key"}}',
    }
    child = child_process_environment(public)
    # Trust anchors are public data, not secrets, but are deliberately withheld
    # from generic child processes. A caller must scope them explicitly.
    assert "AIOS_AUTHORITY_TRUSTED_KEYS" not in child
    assert "AIOS_GATEWAY_RETRY_PUBLIC_KEYS" not in child
    assert not is_sensitive_env_key("AIOS_AUTHORITY_TRUSTED_KEYS")
    assert not is_sensitive_env_key("AIOS_GATEWAY_RETRY_PUBLIC_KEYS")


def test_provider_signing_environment_scopes_key_to_selected_provider():
    import json
    from core.provider_authority import provider_signing_environment

    parent = {
        "AIOS_PROVIDER_SIGNING_KEYS": json.dumps({
            "process-provider": "process-provider-secret-123",
            "other-provider": "other-provider-secret-456",
        })
    }
    scoped = provider_signing_environment("process-provider", parent)
    assert set(scoped) == {"AIOS_PROVIDER_SIGNING_KEYS"}
    assert json.loads(scoped["AIOS_PROVIDER_SIGNING_KEYS"]) == {
        "process-provider": "process-provider-secret-123"
    }
    assert "other-provider" not in scoped["AIOS_PROVIDER_SIGNING_KEYS"]
    assert provider_signing_environment("missing-provider", parent) == {}
