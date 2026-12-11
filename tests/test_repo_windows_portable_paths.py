"""Every tracked path must check out on Windows.

A file named policies/sha256:<hex>.json on main broke the Windows checkout
(run 48564999368, "invalid path"). Rules follow Microsoft's "Naming Files, Paths,
and Namespaces" plus git's core.protectNTFS aliases for .git.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_INVALID_CHARS = re.compile(r'[<>:"|?*\x00-\x1f\\]')
_DEVICE = re.compile(r"(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|COM[0-9¹²³]|LPT[0-9¹²³])",
                     re.IGNORECASE)
_GIT_ALIAS = re.compile(r"(\.git|git~1)", re.IGNORECASE)


def windows_path_problems(path: str) -> list[str]:
    problems = []
    for part in path.split("/"):
        if _INVALID_CHARS.search(part):
            problems.append(f"invalid character in {part!r}")
        if part.endswith((".", " ")):
            problems.append(f"trailing dot or space in {part!r}")
        # A device name is reserved with any extension (CON.txt, nul.tar.gz) and with
        # trailing spaces before the extension (NUL .txt); case does not matter.
        stem = part.split(".", 1)[0].rstrip(" ")
        if _DEVICE.fullmatch(stem):
            problems.append(f"reserved device name {part!r}")
        if _GIT_ALIAS.fullmatch(part.rstrip(". ")) and part != ".git":
            problems.append(f"NTFS alias of .git {part!r}")
    return problems


def tracked_paths(repo: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def invalid_tracked_paths(repo: Path) -> dict[str, list[str]]:
    return {p: v for p in tracked_paths(repo) if (v := windows_path_problems(p))}


BAD = [
    "policies/sha256:0640840b.json", "a/CON", "a/con.txt", "a/Nul.tar.gz", "a/NUL .txt", "a/aux",
    "a/prn.log", "b/COM0", "b/com9.cfg", "b/COM¹", "b/com².txt", "b/Lpt³.x", "b/LPT1",
    "c/CONIN$", "c/conout$.log", "c/CLOCK$", "d/trail.", "d/space ", "e/x?y", "e/a<b", "e/q\"t",
    "e/p|q", "e/s*t", "e/back\\slash", "e/tab\tname", "f/GIT~1/x", "f/.GIT./x", "deep/sub/dir/COM3.json",
]
GOOD = ["policies/0640840b.json", "a/console.txt", "a/CONx", "b/COM10", "b/COM", "c/lpt", "c/conin",
        "d/null.txt", "e/.github/x", "f/git~2", "f/.gitignore", "a/CON_notes.md", "z/com⁴.txt"]


@pytest.mark.parametrize("path", BAD)
def test_detector_flags_invalid_names(path):
    assert windows_path_problems(path), path


@pytest.mark.parametrize("path", GOOD)
def test_detector_accepts_valid_names(path):
    assert windows_path_problems(path) == [], path


def test_scan_finds_invalid_paths_in_a_real_git_index(tmp_path):
    """The same git ls-files scan used on this repository detects every bad path staged in a real index."""
    repo = tmp_path / "r"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    blob = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input=b"x",
                          check=True, capture_output=True).stdout.decode().strip()
    for path in BAD + GOOD:
        subprocess.run(["git", "-c", "core.protectNTFS=false", "-c", "core.protectHFS=false", "-C", str(repo),
                        "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}"], check=True)
    found = invalid_tracked_paths(repo)
    assert set(found) == set(BAD), (sorted(set(BAD) - set(found)), sorted(set(found) - set(BAD)))


def test_no_tracked_path_is_invalid_on_windows():
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    assert len(tracked_paths(ROOT)) > 100
    assert invalid_tracked_paths(ROOT) == {}
