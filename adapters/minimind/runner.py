"""Bounded subprocess adapter for an externally owned MiniMind workload.

Trust boundary (audit F-04/F-04.1, model A: provider-authenticated execution)
----------------------------------------------------------------------------
The MiniMind workload is a separately installed process. It - not this
adapter - signs its own receipt with its **Ed25519 private key**, which it
obtains from its own secret store (separate uid/container/secret mount). The
AIOS verifier holds only the public key (``AIOS_PROVIDER_ED25519_KEYRING``);
MiniMind is Ed25519-only, so no HMAC key in ``AIOS_PROVIDER_KEYRING`` can
sign for it. The AIOS parent process and the executing agent never hold the
private key:

* this adapter has no signer and never signs or re-signs a workload result;
* it refuses to run (fail closed) if the parent environment exposes the
  ``minimind`` signing key, because then the parent could forge receipts;
* it withholds every AIOS signing key and verifier keyring from the child
  environment (an HMAC verifier keyring would let the child forge too).

The adapter only validates the workload receipt schema and its bindings and
derives the effect outcome from the workload's terminal state:
``PROMOTE`` -> ``OBSERVED_SUCCESS``; ``REJECT``/``INCONCLUSIVE``/``BLOCKED``
-> ``OBSERVED_FAILURE``. ``core.effect_authority.observe`` verifies the
Ed25519 signature against the registered public key and key id; anything not
verifiable stays ``UNKNOWN``.

Runtime isolation (deployment level, see ``docs/TRUST_ANCHORS.md``): ``isolation`` must be a
:class:`~adapters.minimind.isolation.WorkloadIsolation`; it is verified before every launch and
the workload is started only through its restricted ``sudo`` launcher. With ``isolation=None``
the adapter refuses to run. ``UNISOLATED_FOR_TESTS`` is an explicit, named opt-out for in-process
tests only; it never claims isolation (``isolation_status == "UNISOLATED"``).
"""
from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from adapters.bounded_process import (
    OutputLimitExceeded,
    output_limit_error,
    run_bounded,
    timeout_error,
)
from core.effect_authority import PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV
from core.provider_authority import PROVIDER_SIGNING_KEYS_ENV
from core.process_env import child_process_environment
from core.provider_ed25519 import ED25519_KEYRING_ENV
from core.runtime import ProviderReceipt

from .contract import MINIMIND_CAPABILITY, outcome_for_terminal_state, validate_receipt
from .isolation import IsolationError, WorkloadIsolation


class _Unisolated:
    """Explicit test-only opt-out: same-UID execution, never reported as isolated."""

    def __repr__(self):
        return "UNISOLATED_FOR_TESTS"


UNISOLATED_FOR_TESTS = _Unisolated()

# Never forwarded to the workload process.
WITHHELD_ENV = frozenset({
    PROVIDER_SIGNING_KEYS_ENV, PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV, ED25519_KEYRING_ENV,
    "AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET",
})
_ENVELOPE_REQUIRED = {"minimind_receipt", "outcome", "provider_operation_id"}
_ENVELOPE_ALLOWED = _ENVELOPE_REQUIRED | {"authentication"}


def provider_operation_id(provider: str, task_id: str, attempt_id: str) -> str:
    """Deterministic operation id the workload must sign (shared with the workload side)."""
    return f"{provider}:{task_id}:{attempt_id}"


def _parent_holds_key(provider: str, environ: Mapping[str, str]) -> bool:
    raw = environ.get(PROVIDER_SIGNING_KEYS_ENV)
    if not raw:
        return False
    try:
        keys = json.loads(raw)
    except ValueError:
        return True  # unparseable: cannot prove the key is absent -> fail closed
    return not isinstance(keys, dict) or provider in keys


@dataclass(frozen=True)
class MiniMindAdapter:
    """Execute one bounded MiniMind workload operation through a subprocess."""

    command: Sequence[str] = ()
    name: str = "minimind"
    timeout_seconds: float = 60.0
    max_output_bytes: int = 256 * 1024
    max_input_bytes: int = 128 * 1024
    isolation: WorkloadIsolation | _Unisolated | None = None

    @property
    def isolation_status(self) -> str:
        if isinstance(self.isolation, WorkloadIsolation):
            return "DEDICATED_UID"
        return "UNISOLATED" if self.isolation is UNISOLATED_FOR_TESTS else "MISSING"

    def _launch(self, environ: Mapping[str, str] | None = None):
        """Return (command, env) or raise IsolationError. Never falls back to same-UID execution."""
        if isinstance(self.isolation, WorkloadIsolation):
            if self.command:
                raise ValueError("command must be empty when isolation is configured (launcher is fixed)")
            self.child_environment(environ)  # parent-held key check still applies
            self.isolation.verify()
            return self.isolation.launch_command(), self.isolation.child_environment()
        if self.isolation is UNISOLATED_FOR_TESTS:
            if not self.command or any(not isinstance(part, str) or not part for part in self.command):
                raise ValueError("command must contain non-empty strings")
            return list(self.command), self.child_environment(environ)
        raise IsolationError("MiniMind workload isolation is not configured: refusing to run (fail closed)")

    def child_environment(self, environ: Mapping[str, str] | None = None) -> dict:
        source = os.environ if environ is None else environ
        if _parent_holds_key(self.name, source):
            raise PermissionError(
                f"AIOS parent environment exposes the {self.name!r} provider signing key; "
                "workload receipts would be forgeable by the parent (fail closed)")
        # Apply the shared allowlist as well as the MiniMind-specific key check.
        # A denylist alone misses newly introduced credentials (for example cloud
        # tokens or future AIOS keyrings) and arbitrary inherited parent settings.
        return child_process_environment(source)

    def execute(self, *, contract: dict, effect: dict, attempt_id: str) -> ProviderReceipt:
        if not self.name.strip():
            raise ValueError("provider name must be non-empty")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.max_output_bytes <= 0 or self.max_input_bytes <= 0:
            raise ValueError("I/O limits must be positive")
        capability = self._capability(contract)
        task_id = contract.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("contract task_id must be a non-empty string")
        command, env = self._launch()

        request = json.dumps(
            {"contract": dict(contract), "effect": dict(effect), "attempt_id": attempt_id},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(request) > self.max_input_bytes:
            raise ValueError("MiniMind request exceeds input limit")

        try:
            completed = run_bounded(
                command,
                input=request,
                timeout=self.timeout_seconds,
                max_stdout_bytes=self.max_output_bytes,
                max_stderr_bytes=self.max_output_bytes,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise timeout_error("MiniMind workload timed out", exc) from exc
        except OutputLimitExceeded as exc:
            raise output_limit_error(f"MiniMind {exc.stream} exceeds output limit", exc) from exc

        if completed.returncode != 0:
            detail = completed.stderr[:512].decode("utf-8", "replace").strip()
            raise RuntimeError(f"MiniMind workload exited with code {completed.returncode}"
                               + (f": {detail}" if detail else ""))

        try:
            envelope = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("MiniMind stdout is not valid JSON") from exc
        if (not isinstance(envelope, dict) or not _ENVELOPE_REQUIRED.issubset(envelope)
                or not set(envelope).issubset(_ENVELOPE_ALLOWED)):
            raise ValueError("MiniMind signed receipt envelope schema mismatch")

        receipt = validate_receipt(envelope["minimind_receipt"])
        if receipt["task_id"] != task_id:
            raise ValueError("MiniMind receipt task binding mismatch")
        if receipt["capability"] != capability:
            raise ValueError("MiniMind receipt capability binding mismatch")
        expected_outcome = outcome_for_terminal_state(receipt["terminal_state"])
        if envelope["outcome"] != expected_outcome:
            raise ValueError(f"MiniMind outcome {envelope['outcome']!r} does not match terminal_state "
                             f"{receipt['terminal_state']!r} (expected {expected_outcome})")
        operation_id = provider_operation_id(self.name, task_id, attempt_id)
        if envelope["provider_operation_id"] != operation_id:
            raise ValueError("MiniMind provider_operation_id binding mismatch")

        return ProviderReceipt(
            provider=self.name,
            effect_id=effect["effect_id"],
            attempt_id=attempt_id,
            provider_operation_id=operation_id,
            outcome=expected_outcome,
            observation={"minimind_receipt": receipt},
            # Signed by the workload itself; absent/invalid -> observe() keeps UNKNOWN.
            # The parent passes it through unmodified and never signs on its behalf.
            authentication=envelope.get("authentication"),
        )

    @staticmethod
    def _capability(contract: dict) -> str:
        if MINIMIND_CAPABILITY not in contract.get("capabilities", []):
            raise PermissionError("MiniMind capability is not granted by contract")
        return MINIMIND_CAPABILITY


__all__ = ["UNISOLATED_FOR_TESTS", "WITHHELD_ENV", "MiniMindAdapter", "provider_operation_id"]
