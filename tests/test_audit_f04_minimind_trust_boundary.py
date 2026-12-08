# AIOS-CONTRACT: A MiniMind effect reaches OBSERVED_* only with a receipt signed by the MiniMind
#                workload's own Ed25519 private key and verified against the registered public key
#                and key id, bound to effect/contract/permit/attempt/provider/operation/outcome/
#                receipt digest/receipt id/validity window. MiniMind is Ed25519-only: no HMAC key
#                (incl. the whole AIOS_PROVIDER_KEYRING) can sign for it. Only PROMOTE is
#                OBSERVED_SUCCESS; REJECT/INCONCLUSIVE/BLOCKED are OBSERVED_FAILURE.
# AIOS-REGRESSION: Audit F-04 / F-04.1 — parent adapter signed untrusted child results; symmetric
#                  HMAC keyring holders could forge MiniMind receipts.
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: Forged/replayed/rebound/expired/tampered receipts, key/key-id impersonation,
#                    missing/malformed keys, HMAC downgrade, parent re-signing, schema.
# AIOS-BASELINE: Extends tests/test_audit_f04_provider_receipt.py.

import json
import os
import sys
from dataclasses import replace

import pytest

pytest.importorskip("cryptography")

from adapters.minimind.runner import UNISOLATED_FOR_TESTS, MiniMindAdapter, WITHHELD_ENV  # noqa: E402
from core import effect_authority as ea  # noqa: E402
from core import provider_ed25519 as ed  # noqa: E402
from core.authority import persist_contract, persist_permit  # noqa: E402
from core.capabilities import Capability, CapabilityRegistry  # noqa: E402
from core.contract import contract_identity  # noqa: E402
from core.effect_authority import PROVIDER_KEYRING_ENV, create_effect, dispatch  # noqa: E402
from core.policy_registry import persist_policy  # noqa: E402
from core.provider_authority import PROVIDER_SIGNING_KEYS_ENV, ProviderReceiptSigner, authenticate_receipt  # noqa: E402
from core.runtime import execute_attempt  # noqa: E402
from tests.provider_keys import (
    KEYRING_SPEC, SECRETS, ed25519_keyring_spec, ed25519_private_pem, ed25519_public_hex,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STUB = os.path.join(REPO, "tests", "minimind_workload_stub.py")
ACTOR = "agent-1"
TASK = "mm-task"
ARTIFACTS = {"workload_revision": "rev-1", "dataset_digest": "sha256:data", "tokenizer_digest": "sha256:tok",
             "model_digest": "sha256:model", "environment_digest": "sha256:env"}


def _receipt(terminal_state="PROMOTE", **over):
    evidence = {name: {**ARTIFACTS, "steps": 1} for name in ("training_receipt", "evaluation_receipt", "provenance")}
    evidence["evaluation_receipt"].update({"independent": True, "holdout": True})
    value = {"capability": "minimind.learning@1", "task_id": TASK, "terminal_state": terminal_state,
             "artifacts": dict(ARTIFACTS), "evidence": evidence}
    value.update(over)
    return value


def _key_file(tmp_path, label="minimind-workload-test-key"):
    """The workload's own secret store (a 0600 PEM file); AIOS never reads it."""
    path = tmp_path / f"{label}.pem"
    if not path.exists():
        path.write_bytes(ed25519_private_pem(label))
        path.chmod(0o600)
    return str(path)


def _setup(tmp_path, op="op-1"):
    aios = str(tmp_path)
    fx_path = os.path.join(aios, ".mm_contract.json")
    if not os.path.exists(fx_path):
        registry = CapabilityRegistry()
        registry.register(Capability("minimind", "1", "test-fixture", "external_effect", status="ACTIVE"))
        registry.register(Capability("minimind.learning", "1", "test-fixture", "external_effect", status="ACTIVE"))
        registry.persist(aios, "test-fixture")
        policy = persist_policy(aios, {"policy_type": "GOVERNING_POLICY", "name": "minimind-f04"})
        contract = {
            "contract_type": "EXECUTION_CONTRACT", "task_id": TASK, "scope": "test", "actor": ACTOR,
            "capabilities": ["minimind@1", "minimind.learning@1"], "input_digest": "input",
            "allowed_effects": ["external_effect"], "evidence_required": ["provider_receipt"], "max_attempts": 2,
            "terminal_states": ["OBSERVED_SUCCESS", "OBSERVED_FAILURE", "UNKNOWN"], "policy_digest": policy,
        }
        persist_contract(aios, contract)
        permit = persist_permit(aios, contract, ACTOR)
        with open(fx_path, "w", encoding="utf-8") as fh:
            json.dump({"contract": contract, "permit_id": permit["permit_id"]}, fh)
    with open(fx_path, encoding="utf-8") as fh:
        fx = json.load(fh)
    effect = create_effect(aios, contract_identity(fx["contract"]), op, ACTOR, fx["permit_id"], "external_effect")
    attempt = f"{effect['effect_id']}:attempt:1"
    dispatch(aios, effect["effect_id"], ACTOR, attempt, "minimind")
    return fx["contract"], ea._load(ea._path(aios, effect["effect_id"])), attempt


def _adapter(tmp_path, name="cfg", signed=True, **cfg):
    cfg.setdefault("receipt", _receipt())
    if signed and "key_file" not in cfg and "hmac_key" not in cfg:
        cfg["key_file"] = _key_file(tmp_path)
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    # -I ignores PYTHONDONTWRITEBYTECODE; -B is required so the test workload
    # cannot create __pycache__ inside the root-owned signer code tree.
    return MiniMindAdapter(command=[sys.executable, "-I", "-B", STUB, REPO, str(path)], isolation=UNISOLATED_FOR_TESTS)


def _run(tmp_path, adapter, op="op-1", **kw):
    contract, effect, attempt = _setup(tmp_path, op)
    result = execute_attempt(str(tmp_path), contract, effect, ACTOR, adapter, attempt, **kw)
    path = ea._path(str(tmp_path), effect["effect_id"])
    stored = ea._load(path)
    assert stored["state"] == result["state"]  # returned state == persisted state
    with open(path, encoding="utf-8") as fh:
        assert "PRIVATE KEY" not in fh.read()  # private key never persisted
    return result, effect


def _assert_unknown(result, reason=None):
    assert result["state"] == "UNKNOWN", result
    assert "provider_observation" not in result
    if reason:
        assert reason in result["unknown_reason"], result["unknown_reason"]


def _saved_auth(tmp_path, name="seed"):
    saved = tmp_path / f"{name}.envelope.json"
    _run(tmp_path, _adapter(tmp_path, name, save=str(saved)), op=f"op-{name}")
    return json.loads(saved.read_text())


