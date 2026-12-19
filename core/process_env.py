"""Environment policy for subprocess boundaries.

Deployment-held authority/evidence secrets and provider credentials must never
be inherited by child processes. Callers may pass an explicit environment;
this helper always copies it and removes protected material without mutating
the parent mapping.
"""
from __future__ import annotations

import os
from typing import Mapping

_CHILD_SECRET_ENV = frozenset({
    "AIOS_AUTHORITY_ATTESTATION_SECRET",
    "AIOS_EVIDENCE_SIGNING_SECRET",
})


def child_process_environment(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a child environment with authority/evidence/provider secrets withheld."""
    source = os.environ if env is None else env
    return {
        key: value
        for key, value in source.items()
        if key not in _CHILD_SECRET_ENV and not key.startswith("AIOS_PROVIDER_")
    }
