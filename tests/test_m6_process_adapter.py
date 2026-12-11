import json
import sys

import pytest

from adapters.process import SubprocessAdapter
from adapters.bounded_process import provider_env
from core.authority import persist_contract, persist_permit
from core.capabilities import Capability, CapabilityRegistry
from core.contract import contract_identity
from core.policy_registry import persist_policy
from core.runtime import execute


def make_contract(policy_digest):
    return {
        "contract_type": "EXECUTION_CONTRACT",
        "task_id": "task-process",
        "scope": "process-test",
        "actor": "agent:test",
        "capabilities": ["process-provider@1"],
        "input_digest": "input-1",
        "allowed_effects": ["external_effect"],
        "evidence_required": ["provider_receipt"],
        "max_attempts": 1,
        "terminal_states": ["SUCCESS", "FAILURE"],
        "policy_digest": policy_digest,
    }


def setup(tmp_path):
    registry = CapabilityRegistry()
    registry.register(Capability("process-provider", "1", "test-fixture", "test", status="ACTIVE"))
    registry.persist(str(tmp_path), "test-fixture")
    policy = persist_policy(str(tmp_path), {"policy_type":"GOVERNING_POLICY","name":"process-fixture"})
    contract = make_contract(policy)
    cid = contract_identity(contract)
    persist_contract(str(tmp_path), contract)
    permit = persist_permit(str(tmp_path), contract, "root")
    return cid, permit["permit_id"]


def test_subprocess_adapter_returns_bound_receipt(tmp_path):
    cid, pid = setup(tmp_path)
    code = (
        "import json,sys; r=json.load(sys.stdin); OP='proc-1'; OBS={'exit':0}; "
        "from core.provider_authority import ProviderReceiptSigner as S; rec={'provider':'process-provider','effect_id':r['effect']['effect_id'],'attempt_id':r['attempt_id'],'provider_operation_id':OP,'outcome':'OBSERVED_SUCCESS','observation':OBS}; rec['authentication']=S.from_env('process-provider').sign(effect=r['effect'],attempt_id=r['attempt_id'],provider_operation_id=OP,outcome='OBSERVED_SUCCESS',observation=OBS); print(json.dumps(rec))"
    )
    adapter = SubprocessAdapter("process-provider", [sys.executable, "-c", code], pass_scoped_signing_key=True)
    result = execute(str(tmp_path), cid, pid, "op-1", "agent:test", adapter)
    assert result["state"] == "OBSERVED_SUCCESS"
    assert result["provider_observation"]["provider_operation_id"] == "proc-1"


def test_subprocess_malformed_output_becomes_unknown(tmp_path):
    cid, pid = setup(tmp_path)
    adapter = SubprocessAdapter("process-provider", [sys.executable, "-c", "print('not-json')"])
    result = execute(str(tmp_path), cid, pid, "op-1", "agent:test", adapter)
    assert result["state"] == "UNKNOWN"
    assert "JSON" in result["unknown_reason"]


def test_subprocess_timeout_becomes_unknown(tmp_path):
    cid, pid = setup(tmp_path)
    code = "import time; time.sleep(1)"
    adapter = SubprocessAdapter("process-provider", [sys.executable, "-c", code], timeout_seconds=0.05)
    result = execute(str(tmp_path), cid, pid, "op-1", "agent:test", adapter)
    assert result["state"] == "UNKNOWN"
    assert "timed out" in result["unknown_reason"]


def test_subprocess_output_limit_becomes_unknown(tmp_path):
    cid, pid = setup(tmp_path)
    code = "print('x' * 10000)"
    adapter = SubprocessAdapter("process-provider", [sys.executable, "-c", code], max_output_bytes=128)
    result = execute(str(tmp_path), cid, pid, "op-1", "agent:test", adapter)
    assert result["state"] == "UNKNOWN"
    assert "output limit" in result["unknown_reason"]


def test_subprocess_command_is_not_shell_interpolated(tmp_path):
    cid, pid = setup(tmp_path)
    code = "import json,sys; r=json.load(sys.stdin); OP='proc-safe'; OBS={'safe':True}; " + "from core.provider_authority import ProviderReceiptSigner as S; rec={'provider':'process-provider','effect_id':r['effect']['effect_id'],'attempt_id':r['attempt_id'],'provider_operation_id':OP,'outcome':'OBSERVED_SUCCESS','observation':OBS}; rec['authentication']=S.from_env('process-provider').sign(effect=r['effect'],attempt_id=r['attempt_id'],provider_operation_id=OP,outcome='OBSERVED_SUCCESS',observation=OBS); print(json.dumps(rec))"
    adapter = SubprocessAdapter(
        "process-provider",
        [sys.executable, "-c", code, "literal;not;a;shell;command"],
        pass_scoped_signing_key=True,
    )
    result = execute(str(tmp_path), cid, pid, "op-1", "agent:test", adapter)
    assert result["state"] == "OBSERVED_SUCCESS"


def test_provider_env_cannot_inject_arbitrary_secrets_or_other_provider_keys():
    source = {
        "PATH": "/usr/bin",
        "AIOS_AUTHORITY_ATTESTATION_SECRET": "authority-secret",
        "GITHUB_TOKEN": "github-token",
        "CUSTOM_SECRET": "untrusted-secret",
        "AIOS_PROVIDER_SIGNING_KEYS": json.dumps({
            "process-provider": "provider-key",
            "other-provider": "other-provider-key",
        }),
    }
    env = provider_env(source, provider="process-provider")
    assert env["PATH"] == "/usr/bin"
    assert env["AIOS_PROVIDER_SIGNING_KEYS"] == json.dumps(
        {"process-provider": "provider-key"}, sort_keys=True
    )
    assert "other-provider-key" not in str(env)
    assert not ({"AIOS_AUTHORITY_ATTESTATION_SECRET", "GITHUB_TOKEN", "CUSTOM_SECRET"} & set(env))

    without_provider = provider_env(source)
    assert "AIOS_PROVIDER_SIGNING_KEYS" not in without_provider
    with pytest.raises(TypeError):
        provider_env(source, extra={"AIOS_AUTHORITY_ATTESTATION_SECRET": "injected"})
