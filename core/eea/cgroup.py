"""cgroup v2 delegation and per-unit leaf cgroups (design 5.2). No fallback placement exists."""
from __future__ import annotations

import os

CGROUP2_MAGIC = 0x63677270
CONTROLLERS = ("cpu", "memory", "pids")


class CgroupError(RuntimeError):
    """Delegation, controller or read-back failure: the candidate is not run (UNKNOWN)."""


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _write(path, value):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(value)


def _is_cgroup2(path) -> bool:
    try:
        with open("/proc/self/mountinfo", encoding="utf-8") as fh:
            best = None
            real = os.path.realpath(path)
            for line in fh:
                left, _, right = line.partition(" - ")
                mp = left.split(" ")[4]
                if real == mp or real.startswith(mp.rstrip("/") + "/"):
                    if best is None or len(mp) > len(best[0]):
                        best = (mp, right.split(" ", 1)[0])
            return bool(best and best[1] == "cgroup2")
    except OSError:
        return False


def _kv(path):
    out = {}
    for line in _read(path).splitlines():
        k, _, v = line.partition(" ")
        if v.strip().lstrip("-").isdigit():
            out[k] = int(v)
    return out


class Delegation:
    def __init__(self, root: str):
        self.root = os.path.realpath(root)
        if not _is_cgroup2(self.root):
            raise CgroupError(f"{root} is not a cgroup2 directory")
        own = _read("/proc/self/cgroup")
        mount = self._mount_point()
        for line in own.splitlines():
            if line.startswith("0::"):
                mine = os.path.realpath(mount + line[3:])
                if mine == self.root or mine.startswith(self.root + "/"):
                    raise CgroupError("Supervisor runs inside the delegated cgroup")
        self.units = os.path.join(self.root, "eea", "units")

    def _mount_point(self):
        with open("/proc/self/mountinfo", encoding="utf-8") as fh:
            for line in fh:
                left, _, right = line.partition(" - ")
                if right.split(" ", 1)[0] == "cgroup2":
                    return left.split(" ")[4]
        raise CgroupError("no cgroup2 mount")

    def relative(self, path):
        return "/" + os.path.relpath(os.path.realpath(path), self._mount_point())

    def setup(self) -> dict:
        avail = set(_read(os.path.join(self.root, "cgroup.controllers")).split())
        if not set(CONTROLLERS) <= avail:
            raise CgroupError(f"controllers missing at delegated root: {sorted(set(CONTROLLERS) - avail)}")
        node = self.root
        for child in ("eea", "units"):
            if _read(os.path.join(node, "cgroup.procs")).strip():
                raise CgroupError(f"internal node {node} has processes")
            _write(os.path.join(node, "cgroup.subtree_control"), " ".join("+" + c for c in CONTROLLERS))
            enabled = set(_read(os.path.join(node, "cgroup.subtree_control")).split())
            if not set(CONTROLLERS) <= enabled:
                raise CgroupError(f"controllers not enabled in {node}")
            node = os.path.join(node, child)
            os.makedirs(node, exist_ok=True)
        if _read(os.path.join(node, "cgroup.procs")).strip():
            raise CgroupError("units node has processes")
        _write(os.path.join(node, "cgroup.subtree_control"), " ".join("+" + c for c in CONTROLLERS))
        return {"root": self.relative(self.root), "units": self.relative(node),
                "controllers": sorted(set(_read(os.path.join(node, "cgroup.subtree_control")).split()))}

    def create_leaf(self, unit_id: str, limits: dict) -> tuple[str, dict]:
        leaf = os.path.join(self.units, unit_id)
        os.mkdir(leaf, 0o755)
        values = {"pids.max": str(limits["pids_max"]), "memory.max": str(limits["memory_max"]),
                  "memory.swap.max": str(limits["memory_swap_max"]),
                  "memory.oom.group": str(limits["memory_oom_group"]), "cpu.max": limits["cpu_max"]}
        readback = {}
        try:
            for name, value in values.items():
                _write(os.path.join(leaf, name), value)
                got = _read(os.path.join(leaf, name)).strip()
                readback[name] = got
                if got != value:
                    raise CgroupError(f"{name} read back {got!r}, wrote {value!r}")
            if set(_read(os.path.join(leaf, "cgroup.controllers")).split()) < set(CONTROLLERS):
                raise CgroupError("leaf lacks effective controllers")
        except (OSError, CgroupError):
            self.remove_leaf(leaf)
            raise
        return leaf, readback

    @staticmethod
    def events(leaf) -> dict:
        pe, me, cs = _kv(os.path.join(leaf, "pids.events")), _kv(os.path.join(leaf, "memory.events")), \
            _kv(os.path.join(leaf, "cpu.stat"))
        return {"pids_max": pe.get("max", 0), "memory_max": me.get("max", 0), "oom": me.get("oom", 0),
                "oom_kill": me.get("oom_kill", 0), "cpu_usage_usec": cs.get("usage_usec", 0)}

    @staticmethod
    def populated(leaf) -> bool:
        return _kv(os.path.join(leaf, "cgroup.events")).get("populated", 1) != 0 or \
            bool(_read(os.path.join(leaf, "cgroup.procs")).strip())

    @staticmethod
    def emergency_kill(leaf):
        _write(os.path.join(leaf, "cgroup.kill"), "1")

    @staticmethod
    def remove_leaf(leaf):
        try:
            os.rmdir(leaf)
        except OSError:
            pass
