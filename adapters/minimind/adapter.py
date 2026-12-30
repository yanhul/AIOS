#!/usr/bin/env python3
"""AIOS capability adapter for the external MiniMind model provider.

MiniMind is a reusable capability, not a workload. This adapter verifies that
an explicitly supplied checkout contains the model/runtime surfaces needed by
the capability and emits provenance. Source or artifact presence is never
runtime qualification. Upstream Agentic RL and OPD/GKD directions remain
unpromoted, and this check never fabricates model-quality evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

if not __package__:  # run as a script (check_minimind_capability.py): make the repository's core importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.process_env import child_process_environment  # noqa: E402

CAPABILITY = "minimind.model@1"
OWNER = "jingyaogong/minimind"
# Exact source layout at the reviewed upstream revision. Training artifacts
# are deliberately NOT required for source discovery.
REQUIRED_PATHS = (
    "README.md",
    "model/model_minimind.py",
    "model/tokenizer.json",
    "dataset/lm_dataset.py",
    "trainer/train_pretrain.py",
    "trainer/train_full_sft.py",
    "trainer/train_agent.py",
    "trainer/rollout_engine.py",
    "eval_llm.py",
)
TRAINING_DATA_PATHS = (
    "dataset/pretrain_t2t_mini.jsonl",
    "dataset/sft_t2t_mini.jsonl",
)
OPTIONAL_DATA_PATHS = (
    "dataset/agent_rl.jsonl",
    "dataset/agent_rl_math.jsonl",
    "dataset/rlaif.jsonl",
)
WEIGHT_PATHS = ("out/full_sft_768.pth", "out/agent_768.pth")
MAX_SOURCE_BYTES = 8 * 1024 * 1024
OPTIONAL_DIRECTION_PATHS = (
    "trainer/train_agentic_rl_async.py",
    "trainer/train_opd.py",
    "trainer/opd_utils.py",
)


def regular_file(root: Path, relative: str) -> bool:
    """Check observed path types without treating them as runtime custody."""
    path = root
    for part in Path(relative).parts:
        path = path / part
        if path.is_symlink():
            return False
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def git_environment() -> dict[str, str]:
    # A caller's GIT_DIR/GIT_WORK_TREE must not redirect observations.
    env = {key: value for key, value in child_process_environment().items()
           if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1")
    return env


def pinned_source_matches(root: Path, revision: str) -> bool:
    """Compare required working-tree bytes to tracked Git blobs, not filenames."""
    try:
        top = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            text=True, stderr=subprocess.DEVNULL, timeout=5, env=git_environment(),
        ).strip()
        if Path(top).resolve() != root:
            return False
        tree = subprocess.check_output(
            ["git", "-C", str(root), "ls-tree", "-r", "-z", revision, "--", *REQUIRED_PATHS],
            stderr=subprocess.DEVNULL, timeout=5, env=git_environment(),
        )
        entries = {}
        for entry in tree.split(b"\0"):
            if not entry:
                continue
            metadata, path = entry.split(b"\t", 1)
            mode, kind, digest = metadata.decode("ascii").split()
            if mode not in ("100644", "100755") or kind != "blob":
                return False
            entries[path.decode("utf-8")] = digest
        if set(entries) != set(REQUIRED_PATHS):
            return False
        for name, digest in entries.items():
            if not regular_file(root, name):
                return False
            # Bound the discovery read and compare raw bytes to the immutable
            # SHA-1 Git object. No upstream code is imported or executed.
            with (root / name).open("rb") as fh:
                data = fh.read(MAX_SOURCE_BYTES + 1)
            if len(data) > MAX_SOURCE_BYTES:
                return False
            blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
            if blob != digest:
                return False
        return git_head(root) == revision
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return False


def git_head(root: Path) -> str | None:
    try:
        value = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
            env=git_environment(),
        ).strip()
        return value or None
    except (OSError, subprocess.SubprocessError):
        return None


def emit(status: str, evidence: list[str], source: str, reason: str,
         *, data: str = "NOT_CHECKED", weights: str = "NOT_CHECKED") -> int:
    result = {
        "status": status,
        "evidence_refs": evidence,
        "verification_refs": ["artifact_lineage", "provenance"],
        "provenance": {"producer": OWNER, "adapter": CAPABILITY},
        "discovery": {
            "source": source,
            "training_data": data,
            "weights": weights,
            "runtime": "NOT_VERIFIED",
        },
        "reason": reason,
    }
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


def main() -> int:
    root_value = os.environ.get("MINIMIND_ROOT")
    if not root_value:
        return emit("BLOCKED", ["minimind:external_checkout_missing"],
                    "MISSING_OR_UNSAFE", "set MINIMIND_ROOT to a pinned MiniMind checkout")

    root = Path(root_value).resolve()
    if not root.is_dir():
        return emit("BLOCKED", ["minimind:checkout_not_found"],
                    "MISSING_OR_UNSAFE", "MINIMIND_ROOT is not a directory")

    missing = [name for name in REQUIRED_PATHS if not regular_file(root, name)]
    if missing:
        return emit("BLOCKED", [f"minimind:source_missing_or_unsafe={name}" for name in missing],
                    "MISSING_OR_UNSAFE", "required MiniMind source surface is incomplete")

    expected = os.environ.get("MINIMIND_EXPECTED_REV", "")
    if not re.fullmatch(r"[0-9a-f]{40}", expected):
        return emit("BLOCKED", ["minimind:immutable_revision_required"], "UNPINNED",
                    "source discovery requires a full pinned Git commit")
    head = git_head(root)
    if head != expected:
        return emit("BLOCKED", [f"minimind:git_head={head or 'unknown'}",
                                f"minimind:expected_rev={expected}"], "REVISION_MISMATCH",
                    "MiniMind checkout does not match the required immutable revision")
    if not pinned_source_matches(root, expected):
        return emit("BLOCKED", [f"minimind:source_content_mismatch={expected}"], "CONTENT_MISMATCH",
                    "required source bytes do not match the pinned Git objects")

    evidence = [
        f"minimind:git_head={head}",
        *[f"minimind:source_blob_matches={name}" for name in REQUIRED_PATHS],
    ]
    data_present = [name for name in TRAINING_DATA_PATHS if regular_file(root, name)]
    weight_present = [name for name in WEIGHT_PATHS if regular_file(root, name)]
    for name in TRAINING_DATA_PATHS + OPTIONAL_DATA_PATHS:
        evidence.append(f"minimind:training_data_presence={name}:"
                        f"{'present_unverified' if regular_file(root, name) else 'missing'}")
    for name in WEIGHT_PATHS:
        evidence.append(f"minimind:weight_presence={name}:"
                        f"{'present_unverified' if name in weight_present else 'missing'}")
    for name in OPTIONAL_DIRECTION_PATHS:
        evidence.append(f"minimind:direction_surface={name}:"
                        f"{'present_unverified' if regular_file(root, name) else 'absent'}")

    # Discovery is never a runtime qualification or a promotion decision.
    # Training data may be absent for an already-trained inference workload.
    return emit("INCONCLUSIVE", evidence, "PINNED_MATCH",
                "source discovery only; artifact lineage, independent evaluation, locked holdout "
                "and provider runtime are not verified",
                data="PRESENT_UNVERIFIED" if len(data_present) == len(TRAINING_DATA_PATHS)
                else ("PARTIAL" if data_present else "MISSING"),
                weights="PRESENT_UNVERIFIED" if weight_present else "MISSING")


if __name__ == "__main__":
    raise SystemExit(main())
