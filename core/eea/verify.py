"""EEA verifier (design sections 9, 10). Separate from the Supervisor; trusts only pinned anchors.

Returns ATTESTED / BLOCKED / UNKNOWN (R7):
  ATTESTED  the execution facts in the evidence were cryptographically verified against pinned anchors
            (and, in production, a verifier-owned baseline and an infrastructure statement). It says
            nothing about test correctness: an exit status is a recorded fact, not a verdict.
  BLOCKED   an explicit policy violation (substitution, replay, forged/revoked signature, mismatch with a pinned value).
  UNKNOWN   required evidence is unavailable or unverifiable (including ledger storage errors).
PASS (the applicable verification policy succeeded) is never produced here; it belongs to a separate
policy layer that may consume ATTESTED facts. The verifier refuses any evidence containing PASS.

Concurrency / GitHub API note (P1-4):
``verify()`` is a pure-data verifier over ``evidence`` and caller-supplied ``request``. It does NOT
hold an atomic lock against GitHub PR updates; an external verifier service must re-fetch PR head,
base, merge-base, and environment deployment approval from GitHub API before accepting ``ATTESTED``.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import (
    ATTESTED,
    BLOCKED,
    PRODUCTION_ENVIRONMENT,
    SCHEMA,
    STATUSES,
    UNKNOWN,
    runner_attestation,
    trust_pin,
)
from .baseline import Baseline, locked_digest
from .baseline import compare as compare_baseline
from .canonical import CanonicalError, digest
from .evidence import GRANULARITY, OUTCOMES, REF_FIELDS, TOP_FIELDS, UNIT_FIELDS
from .ledger import LedgerError
from .signer import verify_signature
from .signing import is_production_custody

REQUEST_FIELDS = ("repository_id", "repository", "pr_number", "pr_head_sha", "pr_base_sha", "merge_base_sha",
                  "patch_digest", "run_id", "candidate_tree")


@dataclass(frozen=True)
class Verdict:
    status: str
    reasons: tuple[str, ...]


def _u(*r):
    return Verdict(UNKNOWN, tuple(r))


def _b(*r):
    return Verdict(BLOCKED, tuple(r))


def _contains_pass(value) -> bool:
    if isinstance(value, str):
        return value.upper() == "PASS"
    if isinstance(value, dict):
        return any(_contains_pass(k) or _contains_pass(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_pass(v) for v in value)
    return False


def _unit_lifecycle(u) -> Verdict | None:
    ir, ev, out = u["init_report"], u["cgroup_events"], u["termination_outcome"]
    if not isinstance(ir, dict) or not isinstance(ev, dict):
        return _u(f"unit {u['unit_id']}: lifecycle evidence missing")
    for k in ("exit_status", "signal", "survivors_killed", "reaped"):
        if k not in ir:
            return _u(f"unit {u['unit_id']}: init report incomplete")
    for k in ("pids_max", "memory_max", "oom_kill"):
        if not isinstance(ev.get(k), int) or isinstance(ev.get(k), bool) or ev[k] < 0:
            return _u(f"unit {u['unit_id']}: cgroup events incomplete")
    if out not in OUTCOMES:
        return _u(f"unit {u['unit_id']}: termination outcome unknown")
    if ir["exit_status"] != u["exit_status"] or ir["signal"] != u["signal"]:
        return _b(f"unit {u['unit_id']}: init report contradicts observed end")
    contradictions = {
        "exited": not (isinstance(u["exit_status"], int) and u["signal"] is None and not u["timed_out"]
                       and u["observed_end"] == f"exit:{u['exit_status']}"),
        "signaled": not (isinstance(u["signal"], int) and u["observed_end"] == f"signal:{u['signal']}"),
        "timeout": not (u["timed_out"] is True and u["observed_end"] == "timeout"),
        "oom_kill": not (ev["oom_kill"] > 0),
        "pids_max": not (ev["pids_max"] > 0),
    }
    if contradictions[out]:
        return _b(f"unit {u['unit_id']}: termination_outcome {out} contradicts resource/lifecycle evidence")
    if out == "exited" and (ev["oom_kill"] > 0 or ev["pids_max"] > 0):
        return _b(f"unit {u['unit_id']}: resource kill recorded but outcome claims normal exit")
    if u["output_truncated"] is not (u["stdout_bytes_total"] > 16 * 2**20 or u["stderr_bytes_total"] > 16 * 2**20):
        return _b(f"unit {u['unit_id']}: output_truncated inconsistent with byte totals")
    return None


def verify(evidence, request: dict, anchors, *, nonce_ledger=None, evidence_ledger=None, now_ns: int,
           production: bool = True, baseline=None) -> Verdict:
    """``request`` holds the values the verifier expects, computed independently of the evidence."""
    if anchors.status is not None:
        return Verdict(anchors.status, anchors.reasons)
    # G5: an incomplete request is unverifiable (UNKNOWN), never a KeyError escaping to the caller
    if not isinstance(request, dict) or any(f not in request for f in REQUEST_FIELDS):
        return _u("verification request incomplete")
    if not isinstance(evidence, dict):
        return _u("evidence missing")
    missing = [f for f in TOP_FIELDS + ("signature",) if f not in evidence]
    if missing:
        return _u(f"evidence fields missing: {missing}")
    if evidence["schema"] != SCHEMA:
        return _u("schema/domain mismatch")
    ident = evidence["supervisor_identity"]
    key_id = ident.get("key_id") if isinstance(ident, dict) else None
    if key_id in getattr(anchors, "revoked_keys", ()):
        return _b(f"signer key {key_id} is revoked")
    if key_id not in anchors.keys:
        return _u("signer is not a pinned trust anchor")
    unsigned = {k: v for k, v in evidence.items() if k != "signature"}
    try:
        ok = verify_signature(anchors.keys[key_id], unsigned, str(evidence["signature"]))
    except CanonicalError:
        ok = False
    if not ok:
        return _b("signature invalid")
    if _contains_pass(unsigned):
        return _b("evidence contains a PASS value")
    if evidence["status"] not in STATUSES:
        return _b("status not in the EEA status set")
    custody = ident.get("custody")
    if custody not in anchors.allowed_custody or (production and not is_production_custody(custody)):
        return _u(f"custody {custody!r} not acceptable here (signature valid, custody unproven)")
    if production:
        pin = getattr(anchors, "pin", None)
        if pin is None or evidence["trust_pin_digest"] != pin.digest:
            return _u("evidence not bound to the independent trust pin in force")
        # R4: exactly the protected production environment, taken from the pin, bound in signed evidence
        if pin.environment != PRODUCTION_ENVIRONMENT:
            return _u(f"trust pin environment {pin.environment!r} is not {PRODUCTION_ENVIRONMENT!r}")
        if evidence["environment"] != pin.environment:
            return _b("evidence environment differs from the trust pin environment (substitution)")
        # R1 (A5): only a signed v2 pin whose sequence was checked against an independent high-water mark
        if not trust_pin.production_pin_ok(pin):
            return _u("trust pin is not a parse_v2-verified v2 pin checked against an independent high-water "
                      "mark and a signed revocation list")
        # R3: every baseline digest is computed by the verifier itself (baseline.compute), never taken from
        # the request; the caller cannot weaken it by omitting or editing request fields.
        if not isinstance(baseline, Baseline):
            return _u("verifier-owned baseline missing (baseline.compute from the base commit is required)")
        if baseline.base_commit != request["merge_base_sha"] or baseline.trust_anchors_digest != anchors.digest:
            return _u("verifier baseline is for another base commit or trust anchors")
        mism = compare_baseline(evidence, baseline)
        if mism:
            return _b(*mism)
        ra = evidence["runner_attestation"]
        if not isinstance(ra, dict) or ra.get("status") != "attested" or \
                ra.get("delegation_source") != "infrastructure":
            return _u("runner not attested by infrastructure (workflow-created delegation is not proof)")
        ra_status, ra_fail = runner_attestation.classify_in_evidence(
            ra, getattr(anchors, "runner_keys", {}) or {}, anchors_digest=getattr(anchors, "digest", None),
            run_id=request.get("run_id"), launcher_sha256=evidence["init_digest"], started_at_ns=evidence["started_at"],
            supervisor_code_digest=baseline.supervisor_code_digest, repository_id=request.get("repository_id"),
            environment=pin.environment, toolchain=evidence["toolchain"],
            interpreter_sha256=evidence["interpreter_sha256"], baseline_digest=locked_digest(baseline),
            revoked_runner_keys=getattr(anchors, "revoked_runner_keys", ()) or (),
        )
        if ra_fail:
            return Verdict(ra_status, ("runner attestation not independently verified: " + "; ".join(ra_fail),))
        # F1: replay protection is mandatory in production; without a durable ledger the same evidence
        # (and the same runner statement) would verify as ATTESTED any number of times.
        if nonce_ledger is None:
            return _u("production verification requires a durable nonce ledger (replay protection unavailable)")
        # R1 (A1): a ledger that can be rolled back with its storage cannot exclude replay
        if getattr(nonce_ledger, "rollback_protected", False) is not True:
            return _u("nonce ledger is not rollback-protected: replay after storage rollback cannot be excluded")
        ra_nonce = "ra-" + ra["statement"]["nonce"]
        try:
            if nonce_ledger.consumed(ra_nonce):
                return _b("runner attestation statement already used (replay)")
        except LedgerError as exc:
            return Verdict(exc.status, (str(exc),))
        except OSError as exc:
            return _u(f"nonce ledger I/O error: {exc}")
        except Exception as exc:  # noqa: BLE001 - G4
            return _u(f"nonce ledger backend error: {type(exc).__name__}")
    if evidence_ledger is not None:
        try:
            if not evidence_ledger.contains(evidence):
                return _u("evidence not found in the Supervisor ledger")
        except LedgerError as exc:
            return Verdict(exc.status, (str(exc),))
        except OSError as exc:
            return _u(f"evidence ledger I/O error: {exc}")
        except Exception as exc:  # noqa: BLE001 - G4
            return _u(f"evidence ledger backend error: {type(exc).__name__}")
    if type(evidence["started_at"]) is not int or type(evidence["finished_at"]) is not int \
            or type(evidence["expires_at"]) is not int or evidence["started_at"] > evidence["finished_at"]:
        return _u("evidence timestamps malformed")
    if now_ns >= evidence["expires_at"]:
        return _u("evidence expired (stale)")
    ref = evidence["base_ref_resolution"]
    if not isinstance(ref, dict) or any(f not in ref for f in REF_FIELDS) or type(ref["resolved_at"]) is not int:
        return _u("base_ref_resolution incomplete")
    # Stale: base/merge-base moved. Substitution: same base, different candidate or run.
    for f in ("pr_base_sha", "merge_base_sha", "repository_id", "pr_number"):
        if ref[f] != request[f]:
            return _u(f"{f} differs from request: stale evidence, new run required")
    if evidence["base_commit"] != request["merge_base_sha"] or evidence["base_commit"] != ref["merge_base_sha"]:
        return _u("base_commit is not the requested merge base")
    for f, got in (("pr_head_sha", ref["pr_head_sha"]), ("candidate_commit", evidence["candidate_commit"]),
                   ("patch_digest", evidence["patch_digest"]), ("run_id", evidence["run_id"]),
                   ("repository", evidence["repository"]), ("candidate_tree", evidence["candidate_tree"])):
        want = request["pr_head_sha"] if f == "candidate_commit" else request[f]
        if got != want:
            return _b(f"{f} substitution: evidence does not bind the requested candidate/run")
    # Non-production only: optional caller-supplied digests. In production the verifier-owned baseline
    # (checked above) is authoritative and request digests are ignored, so they can neither weaken nor
    # replace it.
    for f in (() if production else ("test_bundle_digest", "resource_policy_digest", "trust_anchors_digest",
                                     "runtime_digest", "sandbox_policy_digest")):
        if f in request and evidence[f] != request[f]:
            return _b(f"{f} does not match the locked baseline")
    try:
        if nonce_ledger is not None and nonce_ledger.consumed(str(evidence["nonce"])):
            return _b("nonce already consumed (replay)")
    except LedgerError as exc:
        return Verdict(exc.status, (str(exc),))
    except OSError as exc:
        return _u(f"nonce ledger I/O error: {exc}")
    except Exception as exc:  # noqa: BLE001 - G4: a backend fault is UNKNOWN, never an escaping exception
        return _u(f"nonce ledger backend error: {type(exc).__name__}")
    if evidence["status"] != ATTESTED:
        return Verdict(evidence["status"], tuple(evidence["reasons"]) or ("supervisor did not attest",))
    # Plan: exact partition of the base inventory.
    inv, units = evidence["base_inventory"], evidence["execution_units"]
    if not isinstance(inv, list) or not isinstance(units, list) or not units:
        return _u("inventory or execution units missing")
    if digest(sorted(inv)) != evidence["base_inventory_digest"] or len(inv) != evidence["inventory_count"]:
        return _b("base inventory digest/count mismatch")
    if "base_inventory_digest" in request and evidence["base_inventory_digest"] != request["base_inventory_digest"]:
        return _b("inventory differs from the locked base inventory")
    seen_units, seen_nodes = set(), []
    for u in units:
        if not isinstance(u, dict) or any(f not in u for f in UNIT_FIELDS):
            return _u("execution unit record incomplete")
        if u["unit_id"] in seen_units:
            return _b(f"duplicate unit_id {u['unit_id']}")
        seen_units.add(u["unit_id"])
        if u["granularity"] not in GRANULARITY or not isinstance(u["requested_nodes"], list):
            return _u("unit granularity/nodes malformed")
        if u["granularity"] == "test_node" and len(u["requested_nodes"]) != 1:
            return _b("test_node unit must carry exactly one node")
        seen_nodes += u["requested_nodes"]
    if len(seen_nodes) != len(set(seen_nodes)) or set(seen_nodes) != set(inv):
        return _b("plan is not an exact partition of the base inventory")
    plan = [{"unit_id": u["unit_id"], "granularity": u["granularity"], "requested_nodes": u["requested_nodes"]}
            for u in units]
    if digest(plan) != evidence["plan_digest"]:
        return _b("plan_digest does not match the execution units")
    for u in units:
        bad = _unit_lifecycle(u)
        if bad:
            return bad
    try:
        if nonce_ledger is not None and not nonce_ledger.consume(str(evidence["nonce"])):
            return _b("nonce already consumed (replay)")
        if production and nonce_ledger is not None and \
                not nonce_ledger.consume("ra-" + evidence["runner_attestation"]["statement"]["nonce"]):
            return _b("runner attestation statement already used (replay)")
    except LedgerError as exc:
        return Verdict(exc.status, (str(exc),))
    except OSError as exc:
        return _u(f"nonce ledger I/O error: {exc}")
    except Exception as exc:  # noqa: BLE001 - G4: a backend fault is UNKNOWN, never an escaping exception
        return _u(f"nonce ledger backend error: {type(exc).__name__}")
    return Verdict(ATTESTED, ("execution facts verified; this is not a test PASS",))
