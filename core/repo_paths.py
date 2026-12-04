"""Single canonical guard for repository-relative patch paths (L2 boundary).

Every component that writes a proposed (untrusted) file into a repository
checkout must call :func:`canonical_patch_parts` *before* touching disk.
Checks run on the split components, never on raw string prefixes, so
spellings such as ``./.git/config``, ``a//.git/config`` or ``.GIT/config``
cannot bypass the deny rules.
"""
from __future__ import annotations

from pathlib import Path

PROTECTED_DIRS = frozenset({".git", ".aios", "tests", "test"})
PROTECTED_TOP = frozenset({".github", "secrets"})
PROTECTED_FILES = frozenset({
    ".env", ".env.local", ".env.production", "credentials.json",
    "conftest.py", "pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg",
    "noxfile.py", "sitecustomize.py", "usercustomize.py", "pytest_plugins.py",
    ".coveragerc", ".gitmodules", ".gitattributes",
})


class UnsafePatchPath(ValueError):
    """Raised for any path that is not a canonical, unprotected relative path."""


def canonical_patch_parts(raw: object, *, protected: bool = True) -> tuple[str, ...]:
    """Return the components of a canonical, writable relative path or raise.

    ``protected=False`` keeps the structural checks and the ``.git`` ban but
    skips policy denials (tests/, config files); used where policy is enforced
    later by evidence classification, e.g. the sandboxed trusted-test tree.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise UnsafePatchPath("patch path must be a non-empty string")
    if "\x00" in raw or "\\" in raw:
        raise UnsafePatchPath(f"patch path contains NUL or backslash: {raw!r}")
    if raw.startswith("/"):
        raise UnsafePatchPath(f"patch path escapes repository: {raw!r}")
    parts = tuple(raw.split("/"))
    if any(p in ("", ".", "..") for p in parts):
        raise UnsafePatchPath(f"patch path is not canonical: {raw!r}")
    if any(":" in p or p != p.strip() for p in parts):
        raise UnsafePatchPath(f"patch path has drive/stream or padded component: {raw!r}")
    folded = tuple(p.casefold() for p in parts)
    name = folded[-1]
    if ".git" in folded:
        raise UnsafePatchPath(f"patch path is protected: {raw!r}")
    if not protected:
        return parts
    if (any(p in PROTECTED_DIRS for p in folded)
            or folded[0] in PROTECTED_TOP
            or name in PROTECTED_FILES
            or name.startswith("test_") or name.endswith("_test.py")):
        raise UnsafePatchPath(f"patch path is protected: {raw!r}")
    return parts


def safe_patch_target(root: Path, raw: object) -> Path:
    """Resolve a guarded path under ``root``; refuse symlinked or non-dir components."""
    parts = canonical_patch_parts(raw)
    root = Path(root).resolve()
    cur = root
    for i, part in enumerate(parts):
        cur = cur / part
        if cur.is_symlink():
            raise UnsafePatchPath(f"patch path traverses symlink: {raw!r}")
        if i < len(parts) - 1 and cur.exists() and not cur.is_dir():
            raise UnsafePatchPath(f"non-directory path component: {raw!r}")
    if cur.is_dir():
        raise UnsafePatchPath(f"patch target is a directory: {raw!r}")
    try:
        cur.resolve().relative_to(root)
    except ValueError as exc:
        raise UnsafePatchPath(f"patch path escapes repository: {raw!r}") from exc
    return cur


__all__ = ["UnsafePatchPath", "canonical_patch_parts", "safe_patch_target",
           "PROTECTED_DIRS", "PROTECTED_TOP", "PROTECTED_FILES"]
