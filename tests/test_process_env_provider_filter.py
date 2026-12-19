from __future__ import annotations

from core.process_env import child_process_environment


def test_child_environment_removes_all_provider_credentials_without_mutating_input():
    source = {
        "PATH": "/usr/bin",
        "AIOS_PROVIDER_OPENAI_API_KEY": "fake-openai",
        "AIOS_PROVIDER_SIGNING_KEYS": "fake-signing",
        "AIOS_PROVIDER_CUSTOM_SECRET": "fake-custom",
        "AIOS_AUTHORITY_ATTESTATION_SECRET": "fake-authority",
        "AIOS_EVIDENCE_SIGNING_SECRET": "fake-evidence",
        "APP_MODE": "test",
    }

    child = child_process_environment(source)

    assert child == {"PATH": "/usr/bin", "APP_MODE": "test"}
    assert source["AIOS_PROVIDER_OPENAI_API_KEY"] == "fake-openai"
    assert source["AIOS_PROVIDER_SIGNING_KEYS"] == "fake-signing"
    assert source["AIOS_PROVIDER_CUSTOM_SECRET"] == "fake-custom"


def test_child_environment_filters_provider_credentials_from_process_environment(monkeypatch):
    monkeypatch.setenv("AIOS_PROVIDER_OPENAI_API_KEY", "fake-openai")
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", "fake-signing")
    monkeypatch.setenv("AIOS_CHILD_ENV_TEST", "visible")

    child = child_process_environment()

    assert "AIOS_PROVIDER_OPENAI_API_KEY" not in child
    assert "AIOS_PROVIDER_SIGNING_KEYS" not in child
    assert child["AIOS_CHILD_ENV_TEST"] == "visible"
