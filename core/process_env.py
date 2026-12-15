"""Strict environment policy for subprocess boundaries.

Child processes receive a minimal allowlist, never a copy of the deployment
environment. This is intentionally conservative: callers must add required
non-sensitive configuration through an explicit, reviewed code change rather
than inheriting arbitrary parent variables.
"""
from __future__ import annotations

import os
from collections.abc import Mapping

from .parent_hardening import ensure_parent_environ_confidential

# Locale categories by exact name only: an ``LC_`` prefix match would forward
# opaque application variables (e.g. ``LC_DATABASE_URL``) to every child.
_LOCALE_NAMES = frozenset({
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_MONETARY",
    "LC_NUMERIC", "LC_TIME", "LC_ADDRESS", "LC_IDENTIFICATION", "LC_MEASUREMENT",
    "LC_NAME", "LC_PAPER", "LC_TELEPHONE",
})

_BASE_ALLOWLIST = frozenset({
    "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "USER", "LOGNAME",
    "TERM", "TZ",
}) | _LOCALE_NAMES

_WINDOWS_ALLOWLIST = frozenset({
    "SYSTEMROOT", "COMSPEC", "WINDIR", "PATHEXT", "USERPROFILE",
    "LOCALAPPDATA", "APPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "PROGRAMDATA", "NUMBER_OF_PROCESSORS", "OS", "SYSTEMDRIVE",
    "HOMEDRIVE", "HOMEPATH",
})

_SENSITIVE_MARKERS = (
    "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL",
    "PRIVATE_KEY", "KEYRING", "SIGNING", "API_KEY", "ACCESS_KEY",
    "AUTH_KEY", "TRY_PROVIDER",
)

_RUNTIME_CONTROL_EXACT = frozenset({
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE",
    "PYTHONINSPECT", "PYTHONWARNINGS", "PYTHONEXECUTABLE",
    "VIRTUAL_ENV", "CONDA_PREFIX", "NODE_OPTIONS", "RUBYOPT",
    "PERL5OPT", "BASH_ENV", "ENV", "CDPATH", "IFS",
    "GIT_EXEC_PATH", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS",
    "SSH_ASKPASS", "GIT_TEMPLATE_DIR", "GIT_EXTERNAL_DIFF",
    "GIT_DIR", "GIT_WORK_TREE", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
})


def is_sensitive_env_key(key: str) -> bool:
    """Conservatively identify credential-bearing environment variable names."""
    if not isinstance(key, str) or not key:
        return True
    upper = key.upper()
    return any(marker in upper for marker in _SENSITIVE_MARKERS) or upper.endswith("_KEY")


def is_runtime_control_env_key(key: str) -> bool:
    """Identify interpreter, loader, shell-startup and Git execution controls."""
    if not isinstance(key, str) or not key:
        return True
    upper = key.upper()
    return (
        upper in _RUNTIME_CONTROL_EXACT
        or upper.startswith(("LD_", "DYLD_", "GIT_CONFIG_"))
    )


def child_process_environment(
    env: Mapping[str, str] | None = None,
    *,
    profile: str = "untrusted",
    platform_name: str | None = None,
) -> dict[str, str]:
    """Return a fresh minimal environment, withholding credentials and runtime hooks.

    The same filtering applies to implicit parent environments and caller-supplied
    mappings. The internal_test profile adds only the non-sensitive test probe
    path. On Windows environment names are matched case-insensitively.
    """
    if env is not None and not isinstance(env, Mapping):
        raise ValueError("env must be a mapping or None")
    if profile not in {"untrusted", "internal_test"}:
        raise ValueError(f"unknown child environment profile: {profile!r}")
    platform = os.name if platform_name is None else platform_name
    if platform not in ("nt", "posix"):
        raise ValueError(f"unsupported platform name: {platform!r}")

    allowed = set(_BASE_ALLOWLIST)
    if profile == "internal_test":
        # Non-sensitive test probe path; never enabled for ordinary workloads.
        allowed.add("AIOS_TEST_ENV_DUMP")
    if platform == "nt":
        allowed.update(_WINDOWS_ALLOWLIST)
        allowed_upper = frozenset(name.upper() for name in allowed)
    else:
        allowed_upper = frozenset()

    # F1: every spawn site builds its env here; refuse to prepare a child env
    # if the parent's own environment cannot be hidden from it (Linux).
    ensure_parent_environ_confidential()
    source = os.environ if env is None else env
    result: dict[str, str] = {}
    for key, value in source.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        upper = key.upper()
        if is_sensitive_env_key(key) or is_runtime_control_env_key(key):
            continue
        if key in allowed or (platform == "nt" and upper in allowed_upper):
            result[key] = value
    return result


__all__ = [
    "child_process_environment",
    "is_runtime_control_env_key",
    "is_sensitive_env_key",
]
