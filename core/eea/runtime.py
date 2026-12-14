"""Runtime built from the pinned lock, then verified (design 6.2).

Lock format: ``name==version --hash=sha256:<64 hex> [--hash=sha256:<64 hex>...]`` per line (one hash
per platform/interpreter wheel), comments allowed, nothing else.
Wheels are fetched with --require-hashes --no-deps --only-binary=:all: into a Supervisor-owned
cache, installed with --no-index from that cache into a fresh venv, and the installed set is
checked against the lock and each RECORD. Any failure before candidate code: UNKNOWN.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import os
import re
import subprocess
import sys

from .canonical import digest, sha256_hex
from .sandbox import file_digest, tree_digest

_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9.+!-]+)((?: --hash=sha256:[0-9a-f]{64})+)$")


class RuntimeLockError(ValueError):
    pass


class RuntimeBuildError(RuntimeError):
    pass


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(text: str) -> dict:
    out = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            raise RuntimeLockError(f"malformed lock line: {line[:80]}")
        name = norm(m.group(1))
        if name in out:
            raise RuntimeLockError(f"duplicate lock entry {name}")
        hashes = frozenset(h.split(":", 1)[1] for h in m.group(3).split())
        out[name] = (m.group(2), hashes)
    if "pytest" not in out:
        raise RuntimeLockError("lock does not pin pytest")
    return out


def _env():
    return {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent", "PIP_CONFIG_FILE": os.devnull,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONNOUSERSITE": "1"}


def _run(cmd, timeout=600):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=_env(), check=False)
    if p.returncode != 0:
        raise RuntimeBuildError(f"{cmd[2:5]} failed: {p.stderr.decode('utf-8', 'replace')[-1500:]}")
    return p.stdout


def fetch_wheels(lock_path: str, cache: str, interpreter: str = sys.executable) -> None:
    _run([interpreter, "-I", "-m", "pip", "download", "--require-hashes", "--no-deps", "--only-binary=:all:",
          "-d", cache, "-r", lock_path])


def verify_cache(lock: dict, cache: str) -> dict:
    """Every wheel in the cache is in the lock with the locked hash; every locked dist has a wheel."""
    seen = {}
    for name in sorted(os.listdir(cache)):
        if not name.endswith(".whl"):
            raise RuntimeBuildError(f"unexpected file in wheel cache: {name}")
        dist, ver = name.split("-")[:2]
        h = file_digest(os.path.join(cache, name))
        if norm(dist) not in lock or lock[norm(dist)][0] != ver or h not in lock[norm(dist)][1]:
            raise RuntimeBuildError(f"wheel {name} not in lock or hash mismatch")
        seen.setdefault(norm(dist), []).append(name)
    if set(seen) != set(lock):
        raise RuntimeBuildError(f"wheel cache incomplete: missing {sorted(set(lock) - set(seen))}")
    return seen


def _site_packages(venv):
    lib = os.path.join(venv, "lib")
    pys = [d for d in os.listdir(lib) if d.startswith("python")]
    if len(pys) != 1:
        raise RuntimeBuildError("venv layout unexpected")
    return os.path.join(lib, pys[0], "site-packages")


def inventory(venv: str, lock: dict) -> dict:
    sp = _site_packages(venv)
    found, recorded = {}, set()
    for entry in sorted(os.listdir(sp)):
        if not entry.endswith(".dist-info"):
            continue
        meta = {}
        with open(os.path.join(sp, entry, "METADATA"), encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    break
                k, _, v = line.partition(":")
                meta.setdefault(k.strip(), v.strip())
        name, ver = norm(meta.get("Name", "")), meta.get("Version")
        found[name] = ver
        with open(os.path.join(sp, entry, "RECORD"), encoding="utf-8", newline="") as fh:
            for row in csv.reader(fh):
                path, h = row[0], row[1] if len(row) > 1 else ""
                full = os.path.normpath(os.path.join(sp, path))
                if not full.startswith(venv + os.sep):
                    raise RuntimeBuildError(f"RECORD path escapes venv: {path}")
                recorded.add(full)
                if not h:
                    continue
                algo, _, b64 = h.partition("=")
                with open(full, "rb") as f2:
                    got = base64.urlsafe_b64encode(hashlib.new(algo, f2.read()).digest()).rstrip(b"=").decode()
                if got != b64:
                    raise RuntimeBuildError(f"RECORD hash mismatch: {path}")
    want = {k: v for k, (v, _h) in lock.items()}
    if found != want:
        raise RuntimeBuildError(f"installed set {found} != lock {want}")
    for dirpath, _dirs, files in os.walk(sp):
        for f in files:
            p = os.path.join(dirpath, f)
            if p not in recorded:
                raise RuntimeBuildError(f"file not covered by any RECORD: {os.path.relpath(p, sp)}")
    return {"distributions": found, "inventory_digest": digest(sorted(found.items()))}


def top_level_names(venv: str) -> frozenset[str]:
    """Import names the runtime provides at the top level of site-packages (from what is installed,
    not from distribution names: PyYAML provides ``yaml`` and ``_yaml``; pytest provides ``py``)."""
    names = set()
    for entry in os.listdir(_site_packages(venv)):
        if entry.endswith((".dist-info", ".pth")) or entry == "__pycache__":
            continue
        names.add(entry.split(".", 1)[0])
    return frozenset(names)


def build(lock_bytes: bytes, cache: str, dest: str, interpreter: str | None = None) -> dict:
    lock = parse_lock(lock_bytes.decode("utf-8"))
    interp = os.path.realpath(interpreter or sys.executable)
    verify_cache(lock, cache)
    if os.path.exists(dest):
        raise RuntimeBuildError("runtime destination exists")
    _run([interp, "-I", "-m", "venv", "--without-pip", dest])
    lock_path = dest + ".lock"
    with open(lock_path, "wb") as fh:
        fh.write(lock_bytes)
    _run([interp, "-I", "-m", "pip", "--python", os.path.join(dest, "bin", "python"), "install", "--require-hashes",
          "--no-deps", "--only-binary=:all:", "--no-index", "--find-links", cache, "--no-compile", "-r", lock_path])
    os.unlink(lock_path)
    inv = inventory(dest, lock)
    for dirpath, dirs, files in os.walk(dest):
        for n in dirs:
            os.chmod(os.path.join(dirpath, n), 0o755)
        for n in files:
            p = os.path.join(dirpath, n)
            if not os.path.islink(p):
                os.chmod(p, 0o755 if os.access(p, os.X_OK) else 0o644)
    os.chmod(dest, 0o755)
    return {"venv": dest, "interpreter": interp, "interpreter_digest": file_digest(interp),
            "lock_digest": sha256_hex(lock_bytes), "runtime_inventory_digest": inv["inventory_digest"],
            "distributions": inv["distributions"], "runtime_tree_digest": tree_digest(dest)}
