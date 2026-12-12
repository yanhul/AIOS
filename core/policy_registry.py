"""Content-addressed governing-policy registry.

Policy digests are authority references only when the corresponding immutable
policy artifact exists in the local authority store and hashes to that digest.
A caller cannot self-authorize an arbitrary policy digest.
"""
import hashlib
import os

from .mutation import canonical_json, commit_batch, recover_pending
from .repo_paths import load_verified_json, resolve_contained_path

POLICIES_DIR = "policies"
POLICY_TYPE = "GOVERNING_POLICY"


def policy_digest(policy):
    if not isinstance(policy, dict):
        raise ValueError("policy must be a dict")
    return "sha256:" + hashlib.sha256(canonical_json(policy).encode("utf-8")).hexdigest()


def _policy_relpath(digest):
    """Map a canonical digest to a portable filename (no ':' on Windows)."""
    if (
        not isinstance(digest, str)
        or len(digest) != 71
        or not digest.startswith("sha256:")
        or any(char not in "0123456789abcdef" for char in digest[7:])
    ):
        raise ValueError("policy digest must be a canonical sha256 content digest")
    return os.path.join(POLICIES_DIR, digest[7:] + ".json")


def persist_policy(aios_dir, policy):
    """Persist an immutable policy artifact and return its content digest."""
    if not isinstance(policy, dict) or policy.get("policy_type") != POLICY_TYPE:
        raise ValueError("policy must be a governing policy artifact")
    digest = policy_digest(policy)
    relative_path = _policy_relpath(digest)
    recover_pending(aios_dir)
    path = resolve_contained_path(aios_dir, relative_path, reject_protected=False)
    record = dict(policy)
    record["policy_digest"] = digest
    if os.path.lexists(path):
        existing = load_verified_json(aios_dir, relative_path)
        if canonical_json(existing) != canonical_json(record):
            raise ValueError("existing policy identity has different content")
        return digest
    commit_batch(aios_dir, [(relative_path, record)])
    return digest


def resolve_policy(aios_dir, digest):
    """Resolve and re-hash an immutable policy artifact; fail closed."""
    relative_path = _policy_relpath(digest)
    try:
        policy = load_verified_json(aios_dir, relative_path)
    except (FileNotFoundError, OSError, ValueError) as exc:
        raise ValueError(f"governing policy artifact not found: {exc}") from exc
    if not isinstance(policy, dict) or policy.get("policy_digest") != digest:
        raise ValueError("stored governing policy digest mismatch")
    content = dict(policy)
    content.pop("policy_digest", None)
    if policy_digest(content) != digest:
        raise ValueError("governing policy content hash mismatch")
    return policy


__all__ = ["POLICY_TYPE", "policy_digest", "persist_policy", "resolve_policy"]
