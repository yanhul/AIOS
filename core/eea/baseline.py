"""Verifier-owned baseline (R3).

The production verifier computes every expected digest itself, from git objects of the locked base
commit in a repository it controls plus its own code constants. Nothing comes from the request or
from the evidence. Evidence fields are compared with these values:

* missing or unusable baseline           -> UNKNOWN
* evidence disagrees with the baseline   -> BLOCKED

The launcher *binary* digest cannot be recomputed by the verifier (the build depends on the host
toolchain); it is established by the infrastructure statement (runner_attestation.launcher_sha256),
which the verifier checks against ``init_digest``.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from . import gitread, toolchain
from .canonical import digest, sha256_hex

LAUNCHER_PATH = "core/eea/native/eea_launch.c"
RESOURCE_POLICY_PATH = "eea/resource_policy.json"
RUNTIME_LOCK_PATH = "eea/requirements.lock"
BUNDLE_PREFIXES = ("tests/",)
BUNDLE_FILES = ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini", "conftest.py")


class BaselineError(RuntimeError):
    pass


def bundle_digest(git_dir: str, base: str) -> str:
    entries = gitread.tree_entries(git_dir, base)
    return digest(sorted((p, oid) for p, _m, oid in entries
                         if p.startswith(BUNDLE_PREFIXES) or p.rsplit("/", 1)[-1] in BUNDLE_FILES))


def supervisor_code_digest(git_dir: str, base: str, self_paths) -> str:
    digests = {}
    for rel in self_paths:
        blob = gitread.blob(git_dir, base, rel)
        digests[rel] = sha256_hex(blob) if blob is not None else None
    return digest(digests)


def sandbox_policy_digest(*, launcher_source_digest, resource_policy_digest, controllers, env, pytest_args) -> str:
    """Only values fixed by base code: computable by the Supervisor and the verifier alike."""
    return digest({"launcher_source": launcher_source_digest, "resource_policy": resource_policy_digest,
                   "controllers": sorted(controllers), "env": dict(env), "pytest_args": list(pytest_args)})


def runtime_digest(lock_digest: str, interpreter_sha256: str) -> str:
    return digest({"lock": lock_digest, "interpreter": interpreter_sha256})


@dataclass(frozen=True)
class Baseline:
    base_commit: str
    test_bundle_digest: str
    resource_policy_digest: str
    trust_anchors_digest: str
    runtime_lock_digest: str
    interpreter_pins: frozenset
    toolchain_pins: tuple          # tuple of frozensets of (component, sha256)
    launcher_source_digest: str
    sandbox_policy_digest: str
    supervisor_code_digest: str


def compute(git_dir: str, base_commit: str, anchors) -> Baseline:
    """Raises BaselineError when any input is absent: the caller returns UNKNOWN."""
    from .cgroup import CONTROLLERS
    from .execute import ENV_ALLOW, PYTEST_ARGS
    from .supervisor import SELF_PATHS
    if not gitread.is_sha(base_commit):
        raise BaselineError("base commit must be a full SHA")
    if getattr(anchors, "status", "x") is not None or not getattr(anchors, "digest", None):
        raise BaselineError("trust anchors not usable")
    blobs = {p: gitread.blob(git_dir, base_commit, p)
             for p in (LAUNCHER_PATH, RESOURCE_POLICY_PATH, RUNTIME_LOCK_PATH, toolchain.PIN_PATH)}
    missing = [p for p, b in blobs.items() if b is None]
    if missing:
        raise BaselineError(f"base commit lacks {missing}")
    try:
        pin = toolchain.load_pin(blobs[toolchain.PIN_PATH])
        tc = tuple(frozenset((k, e["components"][k]["sha256"]) for k in toolchain.COMPONENTS)
                   for e in pin["toolchains"])
        interp = frozenset(str(e["sha256"]) for e in pin.get("interpreters", []))
    except (toolchain.ToolchainError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"toolchain pin unusable: {exc}") from None
    rp = sha256_hex(blobs[RESOURCE_POLICY_PATH])
    src = sha256_hex(blobs[LAUNCHER_PATH])
    return Baseline(
        base_commit=base_commit, test_bundle_digest=bundle_digest(git_dir, base_commit), resource_policy_digest=rp,
        trust_anchors_digest=anchors.digest, runtime_lock_digest=sha256_hex(blobs[RUNTIME_LOCK_PATH]),
        interpreter_pins=interp, toolchain_pins=tc, launcher_source_digest=src,
        sandbox_policy_digest=sandbox_policy_digest(launcher_source_digest=src, resource_policy_digest=rp,
                                                    controllers=CONTROLLERS, env=ENV_ALLOW, pytest_args=PYTEST_ARGS),
        supervisor_code_digest=supervisor_code_digest(git_dir, base_commit, SELF_PATHS))


def locked_digest(b: Baseline) -> str:
    """Single digest over the whole verifier-owned baseline. The infrastructure runner statement binds
    it (``baseline_digest``); the verifier recomputes it from the base commit, never from evidence."""
    return digest({"base_commit": b.base_commit, "test_bundle_digest": b.test_bundle_digest,
                   "resource_policy_digest": b.resource_policy_digest, "trust_anchors_digest": b.trust_anchors_digest,
                   "runtime_lock_digest": b.runtime_lock_digest, "interpreter_pins": sorted(b.interpreter_pins),
                   "toolchain_pins": sorted(sorted(map(list, t)) for t in b.toolchain_pins),
                   "launcher_source_digest": b.launcher_source_digest,
                   "sandbox_policy_digest": b.sandbox_policy_digest,
                   "supervisor_code_digest": b.supervisor_code_digest})


def compare(evidence: dict, b: Baseline) -> list:
    """Mismatches between signed evidence and the verifier-owned baseline (each one is BLOCKED)."""
    out = []
    for f in ("test_bundle_digest", "resource_policy_digest", "trust_anchors_digest", "launcher_source_digest",
              "sandbox_policy_digest"):
        if evidence.get(f) != getattr(b, f):
            out.append(f"{f} differs from the verifier baseline")
    if evidence.get("base_commit") != b.base_commit:
        out.append("base_commit differs from the verifier baseline")
    ident = evidence.get("supervisor_identity") or {}
    if ident.get("code_digest") != b.supervisor_code_digest:
        out.append("supervisor code digest differs from the base-commit Supervisor")
    interp = evidence.get("interpreter_sha256")
    if interp not in b.interpreter_pins:
        out.append("interpreter is not a pinned interpreter")
    elif evidence.get("runtime_digest") != runtime_digest(b.runtime_lock_digest, interp):
        out.append("runtime_digest differs from the verifier baseline (lock + pinned interpreter)")
    tc = (evidence.get("toolchain") or {}).get("components")
    if not isinstance(tc, dict) or frozenset(tc.items()) not in b.toolchain_pins:
        out.append("launcher toolchain is not a pinned toolchain")
    return out
