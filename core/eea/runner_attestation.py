"""Runner (infrastructure) attestation (P1).

A cgroup subtree created by the workflow with sudo proves only that the job could create it; it is
not infrastructure policy. Production needs a per-run statement signed by an infrastructure key that
is pinned in the trust anchors (``runner_attestation_keys``). Without it, evidence records
``runner_attestation.status = "unattested"`` and a production verifier returns UNKNOWN.

Statement ``aios.eea.runner_attestation/v3`` (signed with DOMAIN over the canonical FIELDS):
  runner_id               infrastructure identity of the runner (claim; recorded)
  image_digest            "sha256:<64 hex>" of the runner image (claim; recorded)
  kernel                  must equal platform.release() here
  cgroup_delegated_root   must equal realpath of the delegated root this run uses
  cgroup_controllers      sorted list; must equal <root>/cgroup.controllers here
  launcher_sha256         must equal the digest of the launcher this run builds from base
  supervisor_code_sha256  digest of the Supervisor code the infrastructure launched (R5); must equal the
                          base-commit Supervisor code digest the verifier computes itself
  trust_anchors_sha256    must equal the pinned anchors digest in force
  repository_id           must equal the requested repository (F3)
  environment             must equal the environment of the independent trust pin (F3)
  toolchain_sha256        digest (toolchain_digest) of the compiler components the infrastructure measured;
                          the verifier requires it to equal the toolchain recorded in signed evidence (F3)
  interpreter_sha256      interpreter binary the infrastructure measured; must equal evidence (F3)
  baseline_digest         baseline.locked_digest of the verifier-owned baseline at the base commit (F3)
  run_id, nonce           must equal the request run_id; nonce (>=32 hex) is consumed once
  delegation_source       must be "infrastructure"
  issued_at, expires_at   validity window, at most MAX_TTL_S
  key_id                  pinned runner attestation key
Workflow self-declaration (SOURCE_ENV="workflow") is a label only and never yields "attested".

The Supervisor runs before the toolchain and interpreter are measured, so it checks only the fields it
knows; the independent verifier (verify_in_evidence) checks every field. The Supervisor's "attested"
verdict is never trusted by the verifier. No infrastructure authority issues these statements yet:
production stays UNKNOWN (docs/F7_EEA_PRODUCTION_TRUST_BOOTSTRAP.md).
"""
from __future__ import annotations

import json
import os
import platform
import re
import time

from .canonical import CanonicalError, digest
from .ledger import LedgerError
from .signer import verify_signature

SCHEMA = "aios.eea.runner_attestation/v3"
DOMAIN = b"aios.eea.runner_attestation/v3\x00"
FILE_ENV = "AIOS_EEA_RUNNER_ATTESTATION_FILE"
SOURCE_ENV = "AIOS_EEA_DELEGATION_SOURCE"  # self-declared label only ("workflow"); never upgrades trust
FIELDS = ("schema", "runner_id", "image_digest", "kernel", "cgroup_delegated_root", "cgroup_controllers",
          "launcher_sha256", "supervisor_code_sha256", "trust_anchors_sha256", "run_id", "nonce", "delegation_source",
          "issued_at", "expires_at", "key_id", "repository_id", "environment", "toolchain_sha256",
          "interpreter_sha256", "baseline_digest")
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


def toolchain_digest(components) -> str | None:
    """Digest of a measured toolchain ``{component: sha256}``; None when malformed."""
    if not isinstance(components, dict) or not components or not all(
            isinstance(k, str) and isinstance(v, str) and _HEX64.match(v) for k, v in components.items()):
        return None
    return digest(dict(sorted(components.items())))


def check_statement(doc, runner_keys: dict, *, anchors_digest: str | None, run_id: str | None,
                    at: int, supervisor_code_digest: str | None, repository_id=None,
                    environment: str | None = None) -> tuple[dict | None, list]:
    """Checks that need no host access; shared by the Supervisor and the independent verifier."""
    try:
        body = {k: doc[k] for k in FIELDS}
        sig = str(doc["signature"])
    except (KeyError, TypeError):
        return None, ["runner attestation malformed"]
    pub = runner_keys.get(body["key_id"]) if isinstance(body["key_id"], str) else None
    try:
        sig_ok = pub is not None and verify_signature(pub, body, sig, domain=DOMAIN)
    except (CanonicalError, UnicodeError, ValueError):
        sig_ok = False
    t_ok = (type(body["issued_at"]) is int and type(body["expires_at"]) is int
            and body["issued_at"] - 300 <= at < body["expires_at"]
            and 0 < body["expires_at"] - body["issued_at"] <= MAX_TTL_S)
    ctl = body["cgroup_controllers"]
    checks = [
        (body["schema"] == SCHEMA, "schema"),
        (pub is not None, "attestation key not pinned in trust anchors"),
        (sig_ok, "signature invalid"),
        (t_ok, "expired, not yet valid or validity too long"),
        (isinstance(body["image_digest"], str) and bool(_IMG.match(body["image_digest"])), "image digest malformed"),
        (isinstance(ctl, list) and all(isinstance(c, str) for c in ctl) and ctl == sorted(ctl),
         "cgroup controllers malformed"),
        (isinstance(body["launcher_sha256"], str) and bool(_HEX64.match(body["launcher_sha256"])),
         "launcher digest malformed"),
        (anchors_digest is not None and body["trust_anchors_sha256"] == anchors_digest,
         "attested trust-anchor digest differs from the pinned anchors"),
        (run_id is not None and body["run_id"] == run_id, "statement is for another run"),
        (supervisor_code_digest is not None and body["supervisor_code_sha256"] == supervisor_code_digest,
         "attested Supervisor code differs from the base-commit Supervisor"),
        (isinstance(body["nonce"], str) and bool(_NONCE.match(body["nonce"])), "nonce malformed"),
        (body["delegation_source"] == "infrastructure", "delegation not provided by infrastructure"),
        (type(body["repository_id"]) is int and repository_id is not None and body["repository_id"] == repository_id,
         "statement is for another repository"),
        (isinstance(body["environment"], str) and environment is not None and body["environment"] == environment,
         "statement is for another environment"),
        (all(isinstance(body[k], str) and bool(_HEX64.match(body[k]))
             for k in ("toolchain_sha256", "interpreter_sha256", "baseline_digest")),
         "toolchain/interpreter/baseline digest malformed"),
    ]
    return body, [msg for ok, msg in checks if not ok]


def evaluate(env, runner_keys: dict, cgroup_root: str | None, *, anchors_digest: str | None, run_id: str | None,
             supervisor_code_digest: str | None = None, nonce_ledger=None, now=None, repository_id=None,
             environment: str | None = None) -> dict:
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
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        out["digest"] = digest(doc)
    except (OSError, ValueError, TypeError, UnicodeError):
        out.update(status="invalid", reasons=["runner attestation malformed"])
        return out
    body, failed = check_statement(doc, runner_keys, anchors_digest=anchors_digest, run_id=run_id, at=now,
                                   supervisor_code_digest=supervisor_code_digest, repository_id=repository_id,
                                   environment=environment)
    if body is not None:
        if body["kernel"] != platform.release():
            failed.append("kernel differs from the attested runner")
        if cgroup_root is None or os.path.realpath(cgroup_root) != body["cgroup_delegated_root"]:
            failed.append("delegated cgroup root differs from the attested one")
        if cgroup_root is None or _controllers(cgroup_root) != body["cgroup_controllers"]:
            failed.append("cgroup controllers differ from the attested configuration")
    if not failed:
        if nonce_ledger is None:
            failed.append("no nonce ledger: statement freshness cannot be enforced")
        else:
            try:
                if not nonce_ledger.consume("ra-" + body["nonce"]):
                    failed.append("statement nonce already used (replay)")
            except LedgerError as exc:
                failed.append(f"statement nonce ledger {exc.status}: {exc}")
    if failed:
        out.update(status="invalid", reasons=failed)
        return out
    out.update(status="attested", delegation_source="infrastructure", runner_id=body["runner_id"],
               image_digest=body["image_digest"], launcher_sha256=body["launcher_sha256"],
               cgroup_controllers=body["cgroup_controllers"], nonce=body["nonce"],
               statement={k: doc[k] for k in FIELDS + ("signature",)})  # carried so the verifier re-checks it; the runner's own verdict is not trusted
    return out


def verify_in_evidence(ra, runner_keys: dict, *, anchors_digest: str | None, run_id: str | None,
                       launcher_sha256: str | None, started_at_ns, supervisor_code_digest: str | None,
                       repository_id=None, environment: str | None = None, toolchain=None,
                       interpreter_sha256: str | None = None, baseline_digest: str | None = None) -> list:
    """Independent verifier: re-check the infrastructure statement carried in signed evidence.
    Returns failure reasons (empty = acceptable). The Supervisor's ``status`` field is not evidence."""
    if not isinstance(ra, dict) or not isinstance(ra.get("statement"), dict):
        return ["runner attestation statement absent (a status claim alone is not attestation)"]
    if type(started_at_ns) is not int:
        return ["evidence start time missing"]
    doc = ra["statement"]
    body, failed = check_statement(doc, runner_keys, anchors_digest=anchors_digest, run_id=run_id,
                                   at=started_at_ns // 10**9, supervisor_code_digest=supervisor_code_digest,
                                   repository_id=repository_id, environment=environment)
    if body is None:
        return failed
    tc = toolchain_digest((toolchain or {}).get("components") if isinstance(toolchain, dict) else None)
    if tc is None or body["toolchain_sha256"] != tc:
        failed.append("attested toolchain measurement differs from the toolchain recorded in evidence")
    if interpreter_sha256 is None or body["interpreter_sha256"] != interpreter_sha256:
        failed.append("attested interpreter measurement differs from the interpreter recorded in evidence")
    if baseline_digest is None or body["baseline_digest"] != baseline_digest:
        failed.append("attested baseline digest differs from the verifier-owned baseline")
    if launcher_sha256 is None or body["launcher_sha256"] != launcher_sha256:
        failed.append("attested launcher differs from the launcher recorded in evidence")
    for k in ("runner_id", "image_digest", "launcher_sha256", "nonce", "cgroup_controllers"):
        if ra.get(k) != body[k]:
            failed.append(f"evidence {k} differs from the signed statement")
    if ra.get("status") != "attested" or ra.get("delegation_source") != "infrastructure":
        failed.append("evidence does not record the statement as attested")
    return failed


def confirm_launcher(ra: dict | None, built_launcher_sha256: str) -> dict:
    """After the Supervisor builds the launcher from base: an attestation for another binary is invalid."""
    ra = dict(ra or {"status": "unattested"})
    if ra.get("status") == "attested" and ra.get("launcher_sha256") != built_launcher_sha256:
        ra.update(status="invalid", delegation_source="unknown")
        ra["launcher_mismatch"] = True
    return ra
