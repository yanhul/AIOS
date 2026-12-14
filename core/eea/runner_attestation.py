"""Runner (infrastructure) attestation (P1).

A cgroup subtree created by the workflow with sudo proves only that the job could create it; it is
not infrastructure policy. Production needs a per-run statement signed by an infrastructure key that
is pinned in the trust anchors (``runner_attestation_keys``). Without it, evidence records
``runner_attestation.status = "unattested"`` and a production verifier returns UNKNOWN.

Statement ``aios.eea.runner_attestation/v2`` (signed with DOMAIN over the canonical FIELDS):
  runner_id               infrastructure identity of the runner (claim; recorded)
  image_digest            "sha256:<64 hex>" of the runner image (claim; recorded)
  kernel                  must equal platform.release() here
  cgroup_delegated_root   must equal realpath of the delegated root this run uses
  cgroup_controllers      sorted list; must equal <root>/cgroup.controllers here
  launcher_sha256         must equal the digest of the launcher this run builds from base
  trust_anchors_sha256    must equal the pinned anchors digest in force
  run_id, nonce           must equal the request run_id; nonce (>=32 hex) is consumed once
  delegation_source       must be "infrastructure"
  issued_at, expires_at   validity window, at most MAX_TTL_S
  key_id                  pinned runner attestation key
Workflow self-declaration (SOURCE_ENV="workflow") is a label only and never yields "attested".
"""
from __future__ import annotations

import json
import os
import platform
import re
import time

from .canonical import digest
from .signer import verify_signature

SCHEMA = "aios.eea.runner_attestation/v2"
DOMAIN = b"aios.eea.runner_attestation/v2\x00"
FILE_ENV = "AIOS_EEA_RUNNER_ATTESTATION_FILE"
SOURCE_ENV = "AIOS_EEA_DELEGATION_SOURCE"  # self-declared label only ("workflow"); never upgrades trust
FIELDS = ("schema", "runner_id", "image_digest", "kernel", "cgroup_delegated_root", "cgroup_controllers",
          "launcher_sha256", "trust_anchors_sha256", "run_id", "nonce", "delegation_source",
          "issued_at", "expires_at", "key_id")
MAX_TTL_S = 3600
_IMG = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_NONCE = re.compile(r"^[0-9a-f]{32,128}$")


def _controllers(root):
    try:
        with open(os.path.join(root, "cgroup.controllers"), encoding="ascii") as fh:
            return sorted(fh.read().split())
    except OSError:
        return None


def evaluate(env, runner_keys: dict, cgroup_root: str | None, *, anchors_digest: str | None, run_id: str | None,
             nonce_ledger=None, now=None) -> dict:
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
    t_ok = (type(body["issued_at"]) is int and type(body["expires_at"]) is int
            and body["issued_at"] - 300 <= now < body["expires_at"]
            and 0 < body["expires_at"] - body["issued_at"] <= MAX_TTL_S)
    ctl = body["cgroup_controllers"]
    checks = [
        (body["schema"] == SCHEMA, "schema"),
        (pub is not None, "attestation key not pinned in trust anchors"),
        (pub is not None and verify_signature(pub, body, sig, domain=DOMAIN), "signature invalid"),
        (t_ok, "expired, not yet valid or validity too long"),
        (isinstance(body["image_digest"], str) and bool(_IMG.match(body["image_digest"])), "image digest malformed"),
        (body["kernel"] == platform.release(), "kernel differs from the attested runner"),
        (cgroup_root is not None and os.path.realpath(cgroup_root) == body["cgroup_delegated_root"],
         "delegated cgroup root differs from the attested one"),
        (isinstance(ctl, list) and ctl == sorted(ctl) and cgroup_root is not None and _controllers(cgroup_root) == ctl,
         "cgroup controllers differ from the attested configuration"),
        (isinstance(body["launcher_sha256"], str) and bool(_HEX64.match(body["launcher_sha256"])),
         "launcher digest malformed"),
        (anchors_digest is not None and body["trust_anchors_sha256"] == anchors_digest,
         "attested trust-anchor digest differs from the pinned anchors"),
        (run_id is not None and body["run_id"] == run_id, "statement is for another run"),
        (isinstance(body["nonce"], str) and bool(_NONCE.match(body["nonce"])), "nonce malformed"),
        (body["delegation_source"] == "infrastructure", "delegation not provided by infrastructure"),
    ]
    failed = [msg for ok, msg in checks if not ok]
    if not failed:
        if nonce_ledger is None:
            failed.append("no nonce ledger: statement freshness cannot be enforced")
        elif not nonce_ledger.consume("ra-" + body["nonce"]):
            failed.append("statement nonce already used (replay)")
    if failed:
        out.update(status="invalid", reasons=failed)
        return out
    out.update(status="attested", delegation_source="infrastructure", runner_id=body["runner_id"],
               image_digest=body["image_digest"], launcher_sha256=body["launcher_sha256"],
               cgroup_controllers=ctl, nonce=body["nonce"])
    return out


def confirm_launcher(ra: dict | None, built_launcher_sha256: str) -> dict:
    """After the Supervisor builds the launcher from base: an attestation for another binary is invalid."""
    ra = dict(ra or {"status": "unattested"})
    if ra.get("status") == "attested" and ra.get("launcher_sha256") != built_launcher_sha256:
        ra.update(status="invalid", delegation_source="unknown")
        ra["launcher_mismatch"] = True
    return ra
