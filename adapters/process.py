"""Capability-only bounded subprocess provider adapter.

AIOS owns authorization and durable state. The subprocess receives one bounded
JSON request and must return one bounded JSON receipt. It cannot write AIOS
state through this adapter.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Sequence

from core.runtime import ProviderReceipt
from core.provider_authority import ProviderSigningKeyGrant
from core.process_env import child_process_environment

from adapters.bounded_process import OutputLimitExceeded, output_limit_error, run_bounded, timeout_error


@dataclass(frozen=True)
class SubprocessAdapter:
    name: str
    command: Sequence[str]
    timeout_seconds: float = 30.0
    max_output_bytes: int = 64 * 1024
    max_stderr_bytes: int = 64 * 1024
    max_input_bytes: int = 64 * 1024
    env_profile: str = "untrusted"
    signing_key_grant: ProviderSigningKeyGrant | None = None

    def execute(self, *, contract: dict, effect: dict, attempt_id: str) -> ProviderReceipt:
        if not self.name.strip():
            raise ValueError("provider name must be non-empty")
        if not self.command or any(not isinstance(part, str) or not part for part in self.command):
            raise ValueError("command must contain non-empty strings")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.max_output_bytes <= 0 or self.max_input_bytes <= 0 or self.max_stderr_bytes <= 0:
            raise ValueError("I/O limits must be positive")

        request = json.dumps(
            {"contract": dict(contract), "effect": dict(effect), "attempt_id": attempt_id},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(request) > self.max_input_bytes:
            raise ValueError("provider request exceeds input limit")

        if self.signing_key_grant is not None and self.signing_key_grant.provider != self.name:
            raise PermissionError("provider signing grant does not match this adapter")

        try:
            completed = run_bounded(
                list(self.command),
                input=request,
                timeout=self.timeout_seconds,
                max_stdout_bytes=self.max_output_bytes,
                max_stderr_bytes=self.max_stderr_bytes,
                env=child_process_environment(profile=self.env_profile),
                env_profile=self.env_profile,
                provider_signing_grant=self.signing_key_grant,
            )
        except subprocess.TimeoutExpired as exc:
            raise timeout_error("provider timed out", exc) from exc
        except OutputLimitExceeded as exc:
            raise output_limit_error(f"provider {exc.stream} exceeds output limit", exc) from exc

        if completed.returncode != 0:
            raise RuntimeError(f"provider exited with code {completed.returncode}")

        try:
            payload = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("provider stdout is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("provider receipt must be a JSON object")

        return ProviderReceipt(
            provider=payload.get("provider", ""),
            effect_id=payload.get("effect_id", ""),
            attempt_id=payload.get("attempt_id", ""),
            provider_operation_id=payload.get("provider_operation_id", ""),
            outcome=payload.get("outcome", ""),
            observation=payload.get("observation", {}),
            # Signed by the provider process with its own key (core.provider_authority);
            # absent -> non-authoritative (UNKNOWN). AIOS never signs on its behalf.
            authentication=payload.get("authentication"),
        )


__all__ = ["SubprocessAdapter"]
