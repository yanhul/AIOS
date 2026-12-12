"""Canonical path containment, symlink-escape prevention, and descriptor-verified loading.

Shared P1 security helper for AIOS loaders, repository patch adapters, repair
workers, and trusted CI scripts. Fails closed on malformed inputs, symlinks,
path traversal, protected destinations, and filesystem errors.
"""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any

_SINGLE_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")

PROTECTED_DIRS = frozenset({".git", ".github", ".aios", "secrets", "tests", "test"})
PROTECTED_FILES = frozenset({
    ".env",
    ".env.local",
    ".env.production",
    ".coveragerc",
    "credentials.json",
    "conftest.py",
    "pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
    "noxfile.py",
    "sitecustomize.py",
    "usercustomize.py",
    "pytest_plugins.py",
})


def _opened_file_path(fd: int) -> str | None:
    """Resolve the real path of an open file descriptor when supported by the OS."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt

        handle = msvcrt.get_osfhandle(fd)
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, len(buf), 0)
        if n <= 0 or n >= len(buf):
            return None
        path = buf.value
        if path.startswith("\\\\?\\UNC\\"):
            path = "\\\\" + path[8:]
        elif path.startswith("\\\\?\\"):
            path = path[4:]
        return path
    proc_fd = f"/proc/self/fd/{fd}"
    if os.path.exists(proc_fd):
        return os.readlink(proc_fd)
    return None


def validate_single_component_id(value: Any, *, label: str = "identifier") -> str:
    """Validate an identifier used as a single filename stem (no slashes, '..', or NUL)."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if "\x00" in value or "/" in value or "\\" in value:
        raise ValueError(f"invalid {label}: {value!r}")
    if value in {".", ".."} or ".." in value:
        raise ValueError(f"invalid {label}: {value!r}")
    if not _SINGLE_COMPONENT_RE.fullmatch(value):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def _normalize_relative_parts(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError(f"invalid path: {raw!r}")
    if raw.startswith("/") or raw.startswith("\\"):
        raise ValueError(f"absolute path rejected: {raw!r}")
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        raise ValueError(f"drive-qualified path rejected: {raw!r}")
    posix = raw.replace("\\", "/")
    pure = PurePosixPath(posix)
    if pure.is_absolute():
        raise ValueError(f"absolute path rejected: {raw!r}")
    parts: list[str] = []
    for part in posix.split("/"):
        if not part or part == ".":
            raise ValueError(f"invalid path component in {raw!r}")
        if part == "..":
            raise ValueError(f"path traversal rejected: {raw!r}")
        parts.append(part)
    if not parts:
        raise ValueError(f"empty path: {raw!r}")
    return tuple(parts)


def is_protected_relative_path(parts: tuple[str, ...]) -> bool:
    """Return True if normalized relative path components target a protected destination."""
    lowered = tuple(p.lower() for p in parts)
    if any(p in PROTECTED_DIRS for p in lowered):
        return True
    name = lowered[-1]
    if name in PROTECTED_FILES or name.startswith(".env."):
        return True
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    # Reject hidden dotfiles/dotdirs at any level unless explicitly safe?
    # Note: .git, .github, .aios, .env, .coveragerc are already covered;
    # reject other sensitive dotfiles/dotdirs (e.g., .ssh, .aws, .bashrc, .gitignore).
    if any(p.startswith(".") for p in lowered):
        return True
    return False


def _assert_no_symlinks(root_real: Path, parts: tuple[str, ...]) -> None:
    """Walk every path component from root_real down and reject any symlink."""
    if root_real.is_symlink():
        raise ValueError(f"root is a symlink: {root_real}")
    current = root_real
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"symlink component rejected: {current}")


def resolve_contained_path(
    root: str | os.PathLike[str],
    raw: str,
    *,
    reject_protected: bool = True,
) -> Path:
    """Resolve raw relative path inside root, rejecting traversal, symlinks, and escapes."""
    try:
        root_path = Path(root)
        root_real = Path(os.path.realpath(root_path))
    except OSError as exc:
        raise ValueError(f"invalid root directory: {root!r}") from exc

    parts = _normalize_relative_parts(raw)
    if reject_protected and is_protected_relative_path(parts):
        raise ValueError(f"path is protected: {raw!r}")

    _assert_no_symlinks(root_real, parts)

    candidate = root_real.joinpath(*parts)
    try:
        candidate_real = Path(os.path.realpath(candidate))
        common = os.path.commonpath([str(root_real), str(candidate_real)])
    except (OSError, ValueError) as exc:
        raise ValueError(f"path containment check failed for {raw!r}") from exc

    if common != str(root_real) or candidate_real == root_real:
        raise ValueError(f"path escapes root: {raw!r}")
    return candidate_real


def open_verified_readonly(
    trusted_root: str | os.PathLike[str],
    target_path: str | os.PathLike[str],
) -> int:
    """Open target_path read-only with O_NOFOLLOW, fstat, and realpath/commonpath checks."""
    try:
        root_real = os.path.realpath(trusted_root)
    except OSError as exc:
        raise ValueError("invalid trusted root") from exc

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    elif os.name != "nt":
        raise ValueError("O_NOFOLLOW is required for safe descriptor loading on POSIX")

    fd = os.open(os.fspath(target_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("target is not a regular file")
        opened = _opened_file_path(fd)
        if opened is not None:
            opened_real = os.path.realpath(opened)
            if os.path.commonpath([root_real, opened_real]) != root_real or opened_real == root_real:
                raise ValueError("opened descriptor escapes trusted root")
        return fd
    except Exception:
        os.close(fd)
        raise


def load_verified_json(
    trusted_root: str | os.PathLike[str],
    rel_path: str,
) -> Any:
    """Resolve rel_path within trusted_root (allowing internal .aios paths) and load JSON."""
    target = resolve_contained_path(trusted_root, rel_path, reject_protected=False)
    fd = open_verified_readonly(trusted_root, target)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        return json.load(fh)


__all__ = [
    "PROTECTED_DIRS",
    "PROTECTED_FILES",
    "is_protected_relative_path",
    "load_verified_json",
    "open_verified_readonly",
    "resolve_contained_path",
    "validate_single_component_id",
]
