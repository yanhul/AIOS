"""Adversarial B09 tests for subprocess credential isolation."""
from __future__ import annotations

import json
import os
import sys

from core.process_env import child_process_environment, is_sensitive_env_key, is_runtime_control_env_key


def test_allowlist_does_not_mutate_caller_mapping():
    source = {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "AIOS_AUTHORITY_SIGNING_KEY": "synthetic-private-key",
        "GITHUB_TOKEN": "synthetic-token",
        "FUTURE_UNKNOWN_CREDENTIAL": "synthetic-credential",
        "PYTHONPATH": "/tmp/hijack",
        "LD_PRELOAD": "/tmp/evil.so",
        "UNRELATED_CONFIGURATION": "not-allowlisted",
    }
    before = dict(source)
    assert child_process_environment(source) == {"PATH": "/usr/bin", "HOME": "/tmp"}
    assert source == before


def test_secret_name_detection_is_case_insensitive_and_catches_future_credentials():
    for key in (
        "github_token",
        "FUTURE_UNKNOWN_CREDENTIAL",
        "AIOS_PROVIDER_SIGNING_KEYS",
        "FUTURE_ACCESS_KEY",
        "AWS_SECRET_ACCESS_KEY",
    ):
        assert is_sensitive_env_key(key), key


def test_runtime_hook_detection_covers_interpreters_loaders_and_shells():
    for key in (
        "PYTHONPATH", "pythonstartup", "PYTHONHOME", "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "RUBYOPT",
        "PERL5OPT", "BASH_ENV", "GIT_CONFIG_GLOBAL",
    ):
        assert is_runtime_control_env_key(key), key


def test_posix_allowlist_excludes_unknown_and_sensitive_values():
    source = {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "LC_MESSAGES": "C",
        "GITHUB_TOKEN": "synthetic-token",
        "AIOS_PROVIDER_SIGNING_KEYS": '{"provider-a":"synthetic-secret"}',
        "FUTURE_UNKNOWN_CREDENTIAL": "synthetic-value",
        "PYTHONPATH": "/tmp/hijack",
        "LD_PRELOAD": "/tmp/evil.so",
        "UNRELATED_CONFIGURATION": "drop-me",
    }
    assert child_process_environment(source, platform_name="posix") == {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "LC_MESSAGES": "C",
    }


def test_windows_allowlist_is_case_insensitive_and_drops_secrets_and_hooks():
    source = {
        "Path": r"C:\Windows\System32",
        "SystemRoot": r"C:\Windows",
        "github_token": "synthetic-token",
        "pythonpath": r"C:\attacker",
        "ComSpec": r"C:\Windows\System32\cmd.exe",
    }
    assert child_process_environment(source, platform_name="nt") == {
        "Path": r"C:\Windows\System32",
        "SystemRoot": r"C:\Windows",
        "ComSpec": r"C:\Windows\System32\cmd.exe",
    }


def test_real_child_process_cannot_read_parent_credentials(monkeypatch):
    from adapters.bounded_process import run_bounded

    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-gh-token")
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", '{"provider-a":"synthetic-signing-secret"}')
    monkeypatch.setenv("PYTHONPATH", "/synthetic/hijack")
    code = "import json,os; print(json.dumps(dict(os.environ)))"
    proc = run_bounded(
        [sys.executable, "-c", code],
        timeout=10,
        max_stdout_bytes=16384,
        max_stderr_bytes=4096,
    )
    assert proc.returncode == 0, proc.stderr
    child = json.loads(proc.stdout.decode("utf-8"))
    assert "GITHUB_TOKEN" not in child
    assert "AIOS_PROVIDER_SIGNING_KEYS" not in child
    assert "PYTHONPATH" not in child


def test_explicit_env_cannot_reintroduce_credentials():
    from adapters.bounded_process import run_bounded

    supplied = dict(os.environ)
    supplied.update({
        "GITHUB_TOKEN": "synthetic-token",
        "FUTURE_UNKNOWN_CREDENTIAL": "synthetic-credential",
        "AIOS_PROVIDER_SIGNING_KEYS": '{"provider-a":"synthetic-secret"}',
        "PYTHONPATH": "/tmp/hijack",
    })
    proc = run_bounded(
        [sys.executable, "-c", "import json,os; print(json.dumps(dict(os.environ)))"],
        timeout=10,
        max_stdout_bytes=16384,
        max_stderr_bytes=4096,
        env=supplied,
    )
    assert proc.returncode == 0, proc.stderr
    child = json.loads(proc.stdout.decode("utf-8"))
    supplied_path = next(value for key, value in supplied.items() if key.upper() == "PATH")
    child_path = next(value for key, value in child.items() if key.upper() == "PATH")
    assert child_path == supplied_path
    assert not any(key.upper() in {
        "GITHUB_TOKEN", "FUTURE_UNKNOWN_CREDENTIAL",
        "AIOS_PROVIDER_SIGNING_KEYS", "PYTHONPATH",
    } for key in child)


def test_subprocess_adapter_child_does_not_receive_provider_key(monkeypatch):
    from adapters.process import SubprocessAdapter

    if not sys.platform.startswith("linux"):
        # F1 contract: no parent-environ boundary off Linux; explicit risk acceptance.
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")
    monkeypatch.setenv(
        "AIOS_PROVIDER_SIGNING_KEYS",
        '{"provider-a":"synthetic-provider-signing-secret"}',
    )
    code = (
        "import json,os; "
        "print(json.dumps({"
        "'provider':'provider-a','effect_id':'effect-1','attempt_id':'attempt-1',"
        "'provider_operation_id':'op-1','outcome':'OBSERVED_SUCCESS',"
        "'observation':{'child_has_signing_key':"
        "'AIOS_PROVIDER_SIGNING_KEYS' in os.environ}}))"
    )
    adapter = SubprocessAdapter(name="provider-a", command=[sys.executable, "-c", code])
    receipt = adapter.execute(
        contract={},
        effect={"effect_id": "effect-1"},
        attempt_id="attempt-1",
    )
    assert receipt.observation["child_has_signing_key"] is False


def test_environment_mapping_must_be_a_mapping():
    import pytest
    with pytest.raises(ValueError):
        child_process_environment(["PATH=/usr/bin"])


def test_gateway_receives_only_its_public_verifier_keys(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from core import gateway_effect_adapter as gateway

    if not sys.platform.startswith("linux"):
        # F1 contract: no parent-environ boundary off Linux; explicit risk acceptance.
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", '{"key-1":"public-material"}')
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-parent-token")
    captured = {}

    def fake_run(*args, **kwargs):
        captured.update(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout='{"ok":true}\n', stderr="")

    monkeypatch.setattr(gateway.subprocess, "run", fake_run)
    transport = gateway.GatewayCLITransport(
        cli_path="/synthetic/gateway",
        state_path=str(tmp_path / "state"),
        human_identity="test-actor",
        governance={
            "policy": "p",
            "evidence_criteria": "e",
            "promotion_criteria": "m",
            "terminal_conditions": "t",
            "trust_roots": "r",
        },
    )
    assert transport.request("PING") == {"ok": True}
    assert captured["AIOS_GATEWAY_RETRY_PUBLIC_KEYS"] == '{"key-1":"public-material"}'
    assert "GITHUB_TOKEN" not in captured


def test_signing_grant_is_explicit_and_provider_scoped(monkeypatch):
    import json
    import pytest
    from adapters.bounded_process import run_bounded
    from core.provider_authority import grant_provider_signing_key

    if not sys.platform.startswith("linux"):
        # F1 contract: no parent-environ boundary off Linux; explicit risk acceptance.
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")
    monkeypatch.setenv(
        "AIOS_PROVIDER_SIGNING_KEYS",
        json.dumps({
            "provider-a": "synthetic-provider-a-secret",
            "provider-b": "synthetic-provider-b-secret",
        }),
    )
    with pytest.raises(PermissionError):
        grant_provider_signing_key("provider-a", authorized_providers=frozenset({"provider-b"}))
    grant = grant_provider_signing_key(
        "provider-a", authorized_providers=frozenset({"provider-a"})
    )
    assert grant is not None
    # F3: the grant arrives over a one-shot pipe, never as an environment value.
    code = ("import json,os\n"
            "env_has = 'AIOS_PROVIDER_SIGNING_KEYS' in os.environ\n"
            "from core.provider_authority import consume_inherited_provider_signing_keys as c\n"
            "print(json.dumps({'env_has': env_has, 'keys': c()}))")
    proc = run_bounded(
        [sys.executable, "-c", code],
        timeout=10,
        max_stdout_bytes=4096,
        max_stderr_bytes=4096,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        provider_signing_grant=grant,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.decode("utf-8")) == {
        "env_has": False,
        "keys": {"provider-a": "synthetic-provider-a-secret"},
    }


def test_signing_grant_rejects_mismatched_adapter_identity(monkeypatch):
    import json
    import pytest
    from adapters.process import SubprocessAdapter
    from core.provider_authority import grant_provider_signing_key

    if not sys.platform.startswith("linux"):
        # F1 contract: no parent-environ boundary off Linux; explicit risk acceptance.
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")
    monkeypatch.setenv(
        "AIOS_PROVIDER_SIGNING_KEYS",
        json.dumps({"provider-a": "synthetic-provider-a-secret"}),
    )
    grant = grant_provider_signing_key(
        "provider-a", authorized_providers=frozenset({"provider-a"})
    )
    adapter = SubprocessAdapter(
        name="provider-b",
        command=[sys.executable, "-c", "print('{}')"],
        signing_key_grant=grant,
    )
    with pytest.raises(PermissionError, match="does not match"):
        adapter.execute(contract={}, effect={"effect_id": "e"}, attempt_id="a")


def test_internal_test_profile_adds_only_the_non_sensitive_probe_path():
    source = {
        "PATH": "/usr/bin",
        "AIOS_TEST_ENV_DUMP": "/tmp/env-dump.json",
        "GITHUB_TOKEN": "synthetic-token",
        "PYTHONPATH": "/tmp/hijack",
    }
    assert child_process_environment(source) == {"PATH": "/usr/bin"}
    assert child_process_environment(source, profile="internal_test") == {
        "PATH": "/usr/bin",
        "AIOS_TEST_ENV_DUMP": "/tmp/env-dump.json",
    }


def test_minimind_child_environment_uses_the_strict_allowlist():
    from adapters.minimind.runner import MiniMindAdapter, UNISOLATED_FOR_TESTS

    parent = {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "FUTURE_UNKNOWN_CREDENTIAL": "synthetic-credential",
        "AIOS_PROVIDER_SIGNING_KEYS": '{"other-provider":"synthetic-signing-secret"}',
        "PYTHONPATH": "/tmp/hijack",
        "LD_PRELOAD": "/tmp/evil.so",
    }
    child = MiniMindAdapter(
        isolation=UNISOLATED_FOR_TESTS,
    ).child_environment(parent)
    assert child == {"PATH": "/usr/bin", "HOME": "/tmp"}

def test_runtime_hook_detection_covers_git_and_jvm_execution_controls():
    for key in (
        "GIT_SSH", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_TEMPLATE_DIR",
        "GIT_EXTERNAL_DIFF", "GIT_DIR", "GIT_WORK_TREE",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    ):
        assert is_runtime_control_env_key(key), key

def test_gateway_transport_spawns_real_child_with_only_public_retry_keys(monkeypatch, tmp_path):
    from core.gateway_effect_adapter import GatewayCLITransport

    if not sys.platform.startswith("linux"):
        # F1 contract: no parent-environ boundary off Linux; explicit risk acceptance.
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", '{"key-1":"public-material"}')
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-parent-token")
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "synthetic-private-secret")
    cli = tmp_path / "gateway_probe.py"
    cli.write_text(
        "import json, os; print(json.dumps({"
        "'ok': True,"
        "'public': os.environ.get('AIOS_GATEWAY_RETRY_PUBLIC_KEYS'),"
        "'github_present': 'GITHUB_TOKEN' in os.environ,"
        "'authority_secret_present': 'AIOS_AUTHORITY_ATTESTATION_SECRET' in os.environ"
        "}))",
        encoding="utf-8",
    )
    transport = GatewayCLITransport(
        cli_path=str(cli),
        state_path=str(tmp_path / "state"),
        human_identity="test-actor",
        governance={
            "policy": "p",
            "evidence_criteria": "e",
            "promotion_criteria": "m",
            "terminal_conditions": "t",
            "trust_roots": "r",
        },
        python=sys.executable,
    )
    result = transport.request("PING")
    assert result == {
        "ok": True,
        "public": '{"key-1":"public-material"}',
        "github_present": False,
        "authority_secret_present": False,
    }
