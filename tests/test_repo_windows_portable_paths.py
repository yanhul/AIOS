"""Every tracked path must be checkable-out on Windows.

A file named policies/sha256:<hex>.json on main broke the Windows checkout
(run 48564999368, "invalid path"). This guard stops such names coming back.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_INVALID_CHARS = re.compile(r'[<>:"|?*\x00-\x1f\\]')
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def _tracked_paths() -> list[str]:
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def windows_path_problems(path: str) -> list[str]:
    problems = []
    for part in path.split("/"):
        if _INVALID_CHARS.search(part):
            problems.append(f"invalid character in {part!r}")
        if part.endswith((".", " ")):
            problems.append(f"trailing dot or space in {part!r}")
        if part.split(".")[0].upper() in _RESERVED:
            problems.append(f"reserved device name {part!r}")
    return problems


def test_detector_flags_known_bad_names():
    assert windows_path_problems("policies/sha256:abc.json")
    assert windows_path_problems("a/CON.txt")
    assert windows_path_problems("a/b. ")
    assert not windows_path_problems("policies/0640840b.json")


def test_no_tracked_path_is_invalid_on_windows():
    bad = {p: windows_path_problems(p) for p in _tracked_paths()}
    bad = {p: v for p, v in bad.items() if v}
    assert not bad, f"paths that fail a Windows checkout: {bad}"
