"""Environment policy for subprocess boundaries.

Deployment-held authority, signing, keyring, and credential secrets must never
be inherited by child processes. Callers may pass an explicit environment; this
helper constructs a fresh allowlisted copy and scrubs any sensitive keys
without mutating the parent mapping.
"""
from __future__ import annotations

import os
from typing import Mapping

_ENV_ALLOW_EXACT = frozenset({
    # POSIX / Python / Git operational variables
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "TZ",
    "PWD",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "PYTHONPATH",
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_TERMINAL_PROMPT",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    # Windows operational variables
    "SystemRoot",
    "SYSTEMROOT",
    "ComSpec",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "ProgramData",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "SystemDrive",
    "HOMEDRIVE",
    "HOMEPATH",
    # AIOS / CI / workload non-secret operational variables
    "MINIMIND_ROOT",
    "AIOS_TEST_ENV_DUMP",
    # Public verification material is safe to distribute to a verifier child.
    "AIOS_POLICY_DIGEST",
    "AIOS_CONTRACT_ID",
    "AIOS_EXECUTION_ID",
    "AIOS_CAPABILITY",
    "AIOS_PROBLEM",
    "HARNESS_GATEWAY_CLI",
    "CI",
    "GITHUB_WORKSPACE",
    "GITHUB_RUN_ID",
    "GITHUB_REPOSITORY",
    "JAVA_HOME",
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "GRADLE_HOME",
})
_ENV_ALLOW_EXACT_UPPER = frozenset(name.upper() for name in _ENV_ALLOW_EXACT)

_ENV_ALLOW_PREFIX = (
    "LC_",
    "XDG_",
    "AIOS_ABSORPTION_",
)

_SENSITIVE_EXACT = frozenset({
    "AIOS_AUTHORITY_ATTESTATION_SECRET",
    "AIOS_EVIDENCE_SIGNING_SECRET",
    "AIOS_AUTHORITY_SIGNING_KEY",
    "AIOS_AUTHORITY_SIGNING_KEY_FILE",
    "AIOS_AUTHORITY_TRUSTED_KEYS",
    "AIOS_PROVIDER_SIGNING_KEYS",
    "AIOS_PROVIDER_KEYRING",
    "AIOS_RETRY_ISSUER_KEYRING",
    "AIOS_PROVIDER_ED25519_KEYRING",
    "AIOS_TRY_OPERATION_KEYRING",
    "AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE",
    "AIOS_GATEWAY_RETRY_PUBLIC_KEYS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "TRY_PROVIDER_TOKEN",
})
_SENSITIVE_EXACT_UPPER = frozenset(name.upper() for name in _SENSITIVE_EXACT)

_SENSITIVE_SUBSTRINGS = (
    "SECRET",
    "TOKEN",
    "PASSW",
    "CREDENTIAL",
    "KEYRING",
    "SIGNING",
    "PRIVATE_KEY",
    "API_KEY",
    "TRY_PROVIDER",
    "AUTH_KEY",
)

_SENSITIVE_PREFIXES = (
    "AWS_",
    "GOOGLE_",
    "AZURE_",
    "GCP_",
    "GH_",
)


def is_sensitive_env_key(key: str) -> bool:
    """Return True if ``key`` names a secret, credential, key, or token."""
    upper = key.upper()
    if upper in _SENSITIVE_EXACT_UPPER:
        return True
    if any(upper.startswith(prefix) for prefix in _SENSITIVE_PREFIXES):
        return True
    if any(sub in upper for sub in _SENSITIVE_SUBSTRINGS):
        return True
    return False


def _is_allowed_env_key(key: str) -> bool:
    if is_sensitive_env_key(key):
        return False
    if key in _ENV_ALLOW_EXACT:
        return True
    if os.name == "nt" and key.upper() in _ENV_ALLOW_EXACT_UPPER:
        return True
    if key.startswith(_ENV_ALLOW_PREFIX):
        return True
    return False


def child_process_environment(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an allowlisted, secret-scrubbed child environment."""
    source = os.environ if env is None else env
    return {
        key: value
        for key, value in source.items()
        if isinstance(key, str) and isinstance(value, str) and _is_allowed_env_key(key)
    }


__all__ = ["child_process_environment", "is_sensitive_env_key"]
