"""Canonical path containment, symlink-escape prevention, and descriptor-verified I/O.

Shared P1 security helper for AIOS loaders, repository patch adapters, repair
workers, and trusted CI scripts. Fails closed on malformed inputs, symlinks,
path traversal, protected destinations, missing descriptor verification, and
filesystem errors.
"""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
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


def _require_posix_dirfd_primitives() -> None:
    """Fail closed if descriptor-relative POSIX containment primitives are unavailable."""
    if os.name == "nt":
        return
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("O_DIRECTORY and O_NOFOLLOW are required for safe descriptor containment")
    for fn in (os.open, os.mkdir, os.rename, os.unlink, os.stat):
        if fn not in os.supports_dir_fd:
            raise ValueError(f"dir_fd is required on {fn.__name__} for safe descriptor containment")


def _opened_file_path(fd: int) -> str:
    """Resolve the real path of an open file descriptor; fail closed if unavailable."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt

        try:
            handle = msvcrt.get_osfhandle(fd)
            buf = ctypes.create_unicode_buffer(32768)
            n = ctypes.windll.kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, len(buf), 0)
        except OSError as exc:
            raise ValueError("cannot verify opened descriptor path; refusing access") from exc
        if n <= 0 or n >= len(buf):
            raise ValueError("cannot verify opened descriptor path; refusing access")
        path = buf.value
        if path.startswith("\\\\?\\UNC\\"):
            path = "\\\\" + path[8:]
        elif path.startswith("\\\\?\\"):
            path = path[4:]
        if not path:
            raise ValueError("cannot verify opened descriptor path; refusing access")
        return path

    proc_fd = f"/proc/self/fd/{fd}"
    try:
        resolved = os.readlink(proc_fd)
    except OSError as exc:
        raise ValueError("cannot verify opened descriptor path; refusing access") from exc
    if not resolved:
        raise ValueError("cannot verify opened descriptor path; refusing access")
    return resolved


def _verify_fd_contained(fd: int, root_real: str, *, allow_root: bool = False) -> str:
    """Verify an already-open descriptor resolves inside root_real; fail closed."""
    opened = _opened_file_path(fd)
    try:
        opened_real = os.path.realpath(opened)
        common = os.path.commonpath([root_real, opened_real])
    except (OSError, ValueError) as exc:
        raise ValueError("cannot verify opened descriptor containment") from exc
    if os.path.normcase(common) != os.path.normcase(root_real):
        raise ValueError("opened descriptor escapes trusted root")
    if not allow_root and os.path.normcase(opened_real) == os.path.normcase(root_real):
        raise ValueError("opened descriptor escapes trusted root")
    return opened_real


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


def _relative_parts_for_target(
    trusted_root: str | os.PathLike[str],
    target_path: str | os.PathLike[str],
) -> tuple[str, ...]:
    """Convert a relative or in-root target_path to normalized relative parts lexically."""
    raw = os.fspath(target_path)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError(f"invalid path: {raw!r}")
    if not os.path.isabs(raw) and not (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()):
        return _normalize_relative_parts(raw)

    root_abs = os.path.abspath(os.fspath(trusted_root))
    root_real = os.path.realpath(root_abs)
    target_abs = os.path.abspath(raw)
    for base in (root_real, root_abs):
        try:
            common = os.path.commonpath([base, target_abs])
        except ValueError:
            continue
        if os.path.normcase(common) == os.path.normcase(base):
            rel = os.path.relpath(target_abs, base)
            if rel in {".", ""}:
                raise ValueError(f"path escapes root: {raw!r}")
            return _normalize_relative_parts(rel)
    raise ValueError(f"path escapes root: {raw!r}")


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
    # Hidden paths are not inherently sensitive. Protect known control/state
    # directories and credential/config files explicitly above while allowing
    # ordinary repository dotfiles such as .editorconfig and .gitignore.
    return False


def _open_root_fd(trusted_root: str | os.PathLike[str]) -> tuple[int, str]:
    """Open and verify the trusted root directory descriptor once."""
    _require_posix_dirfd_primitives()
    try:
        root_real = os.path.realpath(trusted_root)
    except OSError as exc:
        raise ValueError("invalid trusted root") from exc

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if os.name != "nt":
        flags |= os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_fd = os.open(root_real, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"symlink component rejected: {root_real}") from exc
        raise ValueError("invalid trusted root") from exc

    try:
        st = os.fstat(root_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("trusted root is not a directory")
        opened_real = _verify_fd_contained(root_fd, root_real, allow_root=True)
        if os.path.normcase(opened_real) != os.path.normcase(root_real):
            raise ValueError("trusted root verification mismatch")
        return root_fd, root_real
    except Exception:
        os.close(root_fd)
        raise


def _traverse_dir_fds(
    root_fd: int,
    root_real: str,
    dir_parts: tuple[str, ...],
    *,
    create: bool = False,
) -> int:
    """Traverse intermediate directories using dir_fd, O_DIRECTORY, O_NOFOLLOW, and fstat."""
    cur_fd = os.dup(root_fd)
    try:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        for part in dir_parts:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o777, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError(f"symlink component rejected: {part!r}") from exc
                    raise
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError(f"symlink component rejected: {part!r}") from exc
                    if exc.errno == errno.ENOTDIR:
                        raise ValueError(f"symlink or non-directory intermediate component rejected: {part!r}") from exc
                    raise
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"symlink component rejected: {part!r}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise ValueError(f"symlink or non-directory intermediate component rejected: {part!r}") from exc
                raise

            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"intermediate path is not a directory: {part!r}")
            _verify_fd_contained(cur_fd, root_real, allow_root=False)
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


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
    """Open target_path read-only via descriptor-relative traversal and fstat verification."""
    _require_posix_dirfd_primitives()
    parts = _relative_parts_for_target(trusted_root, target_path)

    if os.name == "nt":
        try:
            root_real = os.path.realpath(trusted_root)
        except OSError as exc:
            raise ValueError("invalid trusted root") from exc
        # Reject symlink components before opening the target. Descriptor
        # containment below remains mandatory to catch escapes after open.
        _assert_no_symlinks(Path(root_real), parts)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(os.path.join(root_real, *parts), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("target is not a regular file")
            _verify_fd_contained(fd, root_real, allow_root=False)
            return fd
        except Exception:
            os.close(fd)
            raise

    root_fd, root_real = _open_root_fd(trusted_root)
    try:
        parent_fd = _traverse_dir_fds(root_fd, root_real, parts[:-1], create=False)
        try:
            final_name = parts[-1]
            flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_NOCTTY", 0)
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                fd = os.open(final_name, flags, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"symlink component rejected: {final_name!r}") from exc
                raise

            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("target is not a regular file")
                _verify_fd_contained(fd, root_real, allow_root=False)
                return fd
            except Exception:
                os.close(fd)
                raise
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def load_verified_json(
    trusted_root: str | os.PathLike[str],
    rel_path: str,
) -> Any:
    """Open rel_path within trusted_root via descriptor-relative traversal and load JSON."""
    _normalize_relative_parts(rel_path)
    fd = open_verified_readonly(trusted_root, rel_path)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        return json.load(fh)


def path_exists_contained(
    trusted_root: str | os.PathLike[str],
    rel_path: str,
    *,
    reject_protected: bool = False,
) -> bool:
    """Check whether rel_path exists within trusted_root using descriptor-relative traversal."""
    _require_posix_dirfd_primitives()
    parts = _normalize_relative_parts(rel_path)
    if reject_protected and is_protected_relative_path(parts):
        raise ValueError(f"path is protected: {rel_path!r}")

    if os.name == "nt":
        target = resolve_contained_path(trusted_root, rel_path, reject_protected=reject_protected)
        return os.path.lexists(target)

    root_fd, root_real = _open_root_fd(trusted_root)
    try:
        try:
            parent_fd = _traverse_dir_fds(root_fd, root_real, parts[:-1], create=False)
        except FileNotFoundError:
            return False
        try:
            try:
                st = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"symlink component rejected: {parts[-1]!r}")
            return True
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def write_verified_text(
    trusted_root: str | os.PathLike[str],
    rel_path: str,
    content: str,
    *,
    reject_protected: bool = True,
) -> Path:
    """Write UTF-8 text atomically within trusted_root using verified parent descriptors."""
    _require_posix_dirfd_primitives()
    if not isinstance(content, str):
        raise ValueError("content must be text")
    parts = _normalize_relative_parts(rel_path)
    if reject_protected and is_protected_relative_path(parts):
        raise ValueError(f"path is protected: {rel_path!r}")

    if os.name == "nt":
        raise ValueError("descriptor-relative atomic write is not supported on Windows")

    root_fd, root_real = _open_root_fd(trusted_root)
    try:
        parent_fd = _traverse_dir_fds(root_fd, root_real, parts[:-1], create=True)
        try:
            final_name = parts[-1]
            try:
                existing_st = os.stat(final_name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                existing_st = None
            if existing_st is not None:
                if stat.S_ISLNK(existing_st.st_mode):
                    raise ValueError(f"symlink component rejected: {final_name!r}")
                if not stat.S_ISREG(existing_st.st_mode):
                    raise ValueError(f"target is not a regular file: {final_name!r}")

            tmp_name = f".{final_name}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
            tmp_flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=parent_fd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("temporary file is not a regular file")
                _verify_fd_contained(fd, root_real, allow_root=False)
                with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                    fd = -1
                    fh.write(content)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, final_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                os.fsync(parent_fd)
            except Exception:
                if fd >= 0:
                    os.close(fd)
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
                raise
            return Path(root_real).joinpath(*parts)
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


__all__ = [
    "PROTECTED_DIRS",
    "PROTECTED_FILES",
    "is_protected_relative_path",
    "load_verified_json",
    "open_verified_readonly",
    "path_exists_contained",
    "resolve_contained_path",
    "validate_single_component_id",
    "write_verified_text",
]
