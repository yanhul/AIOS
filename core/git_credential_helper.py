"""F5 Git credential helper: hand a one-shot pipe token to Git, nothing else.

Invoked only by core.git_safe.push_to_github as ``credential.helper``. Runs with
``python -I`` (no site/PYTHONPATH). Answers ``get`` only for
``protocol=https`` and the exact host and repository path the pusher bound
(push_to_github always binds ``github.com``); ``store``/``erase`` are ignored. On Linux it makes itself
non-dumpable before reading the token and emits nothing if that fails.
"""
import os
import sys


def _nondumpable() -> bool:
    if not sys.platform.startswith("linux"):
        return True
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0
    except Exception:
        return False


def main(argv) -> int:
    if len(argv) < 2 or argv[1] != "get":
        return 0
    request = {}
    for line in sys.stdin:
        line = line.rstrip("\n")
        if not line:
            break
        key, _, value = line.partition("=")
        request[key] = value
    expected_path = os.environ.get("AIOS_GIT_CREDENTIAL_PATH", "")
    expected_host = os.environ.get("AIOS_GIT_CREDENTIAL_HOST", "")
    if (request.get("protocol") != "https" or not expected_host
            or request.get("host") != expected_host
            or not expected_path or request.get("path") != expected_path):
        return 0
    raw = os.environ.get("AIOS_GIT_CREDENTIAL_FD", "")
    if not raw.isdigit() or not _nondumpable():
        return 0
    try:
        chunks = []
        while True:
            chunk = os.read(int(raw), 4096)
            if not chunk:
                break
            chunks.append(chunk)
        os.close(int(raw))
    except OSError:
        return 0
    token = b"".join(chunks).decode("utf-8", "strict")
    if not token or any(c in token for c in "\r\n\0"):
        return 0
    sys.stdout.write(f"username=x-access-token\npassword={token}\n\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
