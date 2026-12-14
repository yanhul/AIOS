"""Runner (infrastructure) attestation (P1).

A cgroup subtree created by the workflow with sudo proves only that the job could create it; it is
not infrastructure policy. Production needs a statement signed by an infrastructure key that is
pinned in the trust anchors (``runner_attestation_keys``), naming the runner, its image, kernel and
the delegated cgroup root, with ``delegation_source: "infrastructure"``. Without it, evidence records
``runner_attestation.status = "unattested"`` and a production verifier returns UNKNOWN.
"""
from __future__ import annotations

import json
import os
import platform
import time

from .canonical import digest
from .signer import verify_signature

SCHEMA = "aios.eea.runner_attestation/v1"
DOMAIN = b"aios.eea.runner_attestation/v1\x00"
FILE_ENV = "AIOS_EEA_RUNNER_ATTESTATION_FILE"
SOURCE_ENV = "AIOS_EEA_DELEGATION_SOURCE"  # self-declared label only ("workflow"); never upgrades trust
FIELDS = ("schema", "runner_id", "image_id", "kernel", "cgroup_delegated_root", "delegation_source",
          "issued_at", "expires_at", "key_id")


def evaluate(env, runner_keys: dict, cgroup_root: str | None, now=None) -> dict:
    now = int(time.time()) if now is None else now
    declared = env.get(SOURCE_ENV) or "unknown"
    out = {"status": "unattested", "delegation_source": "workflow" if declared == "workflow" else "unknown",
           "digest": None, "reasons": []}
    path = env.get(FILE_ENV)
    if not path:
        out["reasons"].append("no runner attestation provided")
        return out
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read(65536))
        body = {k: doc[k] for k in FIELDS}
        sig = str(doc["signature"])
    except (OSError, ValueError, KeyError, TypeError):
        out.update(status="invalid", reasons=["runner attestation malformed"])
        return out
    out["digest"] = digest(doc)
    pub = runner_keys.get(body["key_id"])
    checks = [
        (body["schema"] == SCHEMA, "schema"),
        (pub is not None, "attestation key not pinned in trust anchors"),
        (pub is not None and verify_signature(pub, body, sig, domain=DOMAIN), "signature invalid"),
        (isinstance(body["issued_at"], int) and isinstance(body["expires_at"], int)
         and body["issued_at"] - 300 <= now < body["expires_at"], "expired or not yet valid"),
        (body["kernel"] == platform.release(), "kernel differs from the attested runner"),
        (cgroup_root is not None and os.path.realpath(cgroup_root) == body["cgroup_delegated_root"],
         "delegated cgroup root differs from the attested one"),
        (body["delegation_source"] == "infrastructure", "delegation not provided by infrastructure"),
    ]
    failed = [msg for ok, msg in checks if not ok]
    if failed:
        out.update(status="invalid", reasons=failed)
        return out
    out.update(status="attested", delegation_source="infrastructure", runner_id=body["runner_id"],
               image_id=body["image_id"])
    return out
