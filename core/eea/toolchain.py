"""Trusted toolchain for building the launcher (R2) and pinned interpreter digests (R3).

No PATH lookup: the compiler driver is an absolute path from the base-commit pin
``eea/toolchain.json``. Every component the driver uses to build the static launcher (driver, cc1,
assembler, linker, libc.a) is resolved by the driver with an empty environment and must match a
pinned sha256. Every directory on each component's path must be root-owned and not group/world
writable. The version line must match. There is no fallback compiler.

Measurement completeness note (P1-4):
``COMPONENTS`` pins ``driver``, ``cc1``, ``as``, ``ld``, and ``libc.a``. Startup objects
(``crt1.o``, ``crti.o``, ``crtn.o``), ``libgcc.a``, system C headers, and Python shared
libraries/stdlib are NOT yet pinned in ``eea/toolchain.json``; ``measure_extended()`` inventories
the additional compiler/interpreter artifacts and records ``measurement_scope`` explicitly so
partial measurements are never presented as complete closure.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import sysconfig

PIN_PATH = "eea/toolchain.json"
SCHEMA = "aios.eea.toolchain/v1"
COMPONENTS = ("driver", "cc1", "as", "ld", "libc.a")
EXTENDED_FILES = ("libgcc.a", "crt1.o", "crti.o", "crtn.o")
MEASUREMENT_SCOPE = "partial_compiler_and_interpreter_binary"
_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}


class ToolchainError(RuntimeError):
    pass


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _root_controlled(path):
    """realpath and every parent directory: owner root, no group/world write."""
    real = os.path.realpath(path)
    p = real
    while True:
        st = os.stat(p)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise ToolchainError(f"{p} is not root-owned and write-protected")
        if p == "/":
            return real
        p = os.path.dirname(p)


def _ask(driver, arg):
    p = subprocess.run([driver, arg], capture_output=True, timeout=30, env=_ENV, check=False)
    out = p.stdout.decode("utf-8", "replace").strip()
    if p.returncode == 0 and out and "/" not in out:  # driver falls back to its PATH, which is fixed here
        out = shutil.which(out, path=_ENV["PATH"]) or ""
    if p.returncode != 0 or not out or not os.path.isabs(out):
        raise ToolchainError(f"{driver} {arg} did not resolve to an absolute path")
    return out


def _ask_optional(driver, arg) -> str | None:
    try:
        return _ask(driver, arg)
    except ToolchainError:
        return None


def measure(driver: str) -> dict:
    """Identity of the toolchain behind ``driver`` (absolute path, no PATH search)."""
    if not os.path.isabs(driver):
        raise ToolchainError("compiler driver must be an absolute path")
    ver = subprocess.run([driver, "--version"], capture_output=True, timeout=30, env=_ENV, check=False)
    version = ver.stdout.decode("utf-8", "replace").splitlines()[0].strip() if ver.returncode == 0 else ""
    paths = {"driver": driver, "cc1": _ask(driver, "-print-prog-name=cc1"),
             "as": _ask(driver, "-print-prog-name=as"), "ld": _ask(driver, "-print-prog-name=ld"),
             "libc.a": _ask(driver, "-print-file-name=libc.a")}
    comps = {}
    for name, path in paths.items():
        real = _root_controlled(path)
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode):
            raise ToolchainError(f"{name} is not a regular file")
        comps[name] = {"path": real, "sha256": _sha256(real)}
    return {"driver_path": driver, "version": version, "components": comps,
            "measurement_scope": MEASUREMENT_SCOPE}


def measure_extended(driver: str, interpreter: str | None = None) -> dict:
    """Measure pinned components plus unpinned runtime/startup objects and interpreter shared libs."""
    base = measure(driver)
    extra_objects = {}
    for name in EXTENDED_FILES:
        p = _ask_optional(driver, f"-print-file-name={name}")
        if p and os.path.isfile(p):
            real = os.path.realpath(p)
            extra_objects[name] = {"path": real, "sha256": _sha256(real)}
    interp_path = os.path.realpath(interpreter or sys.executable)
    libpython_dir = sysconfig.get_config_var("LIBDIR")
    ldlibrary = sysconfig.get_config_var("LDLIBRARY")
    libpython = None
    if libpython_dir and ldlibrary:
        cand = os.path.join(libpython_dir, ldlibrary)
        if os.path.isfile(cand):
            real_lp = os.path.realpath(cand)
            libpython = {"path": real_lp, "sha256": _sha256(real_lp)}
    return {
        "toolchain": base,
        "extended_objects": extra_objects,
        "interpreter": {"path": interp_path, "sha256": _sha256(interp_path),
                        "stdlib": sysconfig.get_path("stdlib"), "libpython": libpython},
        "unpinned_dependencies": ["system_headers", "python_stdlib_tree", "dynamic_shared_libraries"],
    }


def load_pin(raw: bytes | None) -> dict:
    if raw is None:
        raise ToolchainError(f"{PIN_PATH} absent at base commit")
    doc = json.loads(raw)
    if doc.get("schema") != SCHEMA or not isinstance(doc.get("toolchains"), list):
        raise ToolchainError("toolchain pin malformed")
    return doc


def select(pin: dict) -> tuple[dict, dict]:
    """Return (pinned entry, measured identity) for the first pinned driver present on this host whose
    measured identity equals the pin exactly. No match: ToolchainError (no fallback)."""
    reasons = []
    for entry in pin["toolchains"]:
        drv = entry.get("driver_path")
        if not isinstance(drv, str) or not os.path.exists(drv):
            continue
        try:
            got = measure(drv)
        except (OSError, ToolchainError) as exc:
            reasons.append(f"{drv}: {exc}")
            continue
        want = {k: entry["components"][k]["sha256"] for k in COMPONENTS}
        have = {k: got["components"][k]["sha256"] for k in COMPONENTS}
        if got["version"] == entry.get("version") and have == want:
            return entry, got
        reasons.append(f"{drv}: measured identity differs from the pin")
    raise ToolchainError("no pinned compiler matches this host: " + ("; ".join(reasons) or "none present"))


def interpreter_pinned(pin: dict, interpreter_sha256: str) -> bool:
    return interpreter_sha256 in {e.get("sha256") for e in pin.get("interpreters", [])}


if __name__ == "__main__":  # measurement helper (prints facts; never writes a pin)
    print(json.dumps(measure_extended(sys.argv[1] if len(sys.argv) > 1 else "/usr/bin/gcc"),
                     indent=1, sort_keys=True))
