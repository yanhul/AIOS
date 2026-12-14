"""Python side of the EEA sandbox: build the trusted launcher, run one execution unit, verify the probe.

The launcher (native/eea_launch.c) creates user/mount/PID/net/IPC/UTS/cgroup namespaces with
clone3, optionally CLONE_INTO_CGROUP, maps two dedicated host ID pairs, builds a tmpfs root,
pivot_roots, runs a trusted probe as the candidate UID and starts the unit command only after an
explicit GO from here. A unit without a leaf cgroup is never eligible for evidence (Supervisor
refuses it); it exists only for the launcher's own selftests on runners without cgroup v2.
"""
from __future__ import annotations

import hashlib
import os
import selectors
import subprocess
import time
from dataclasses import dataclass, field

from . import BLOCKED, UNKNOWN
from .canonical import digest, sha256_hex
from .output_drain import _Stream

LAUNCHER_SOURCE = os.path.join(os.path.dirname(__file__), "native", "eea_launch.c")
# Must equal CAND_NS_ID in eea_launch.c and must not be the kernel overflow id (see the C comment).
CAND_NS_ID = 1000


def overflow_ids() -> tuple[int, int]:
    out = []
    for name in ("overflowuid", "overflowgid"):
        with open(f"/proc/sys/kernel/{name}", encoding="ascii") as fh:
            out.append(int(fh.read().strip()))
    return out[0], out[1]
CC_FLAGS = ("-O2", "-Wall", "-Wextra", "-Werror", "-static")


class LauncherBuildError(RuntimeError):
    pass


def trusted_toolchain(pin_bytes: bytes | None):
    """Select the pinned compiler for this host (R2). Raises LauncherBuildError; never falls back."""
    from . import toolchain
    try:
        return toolchain.select(toolchain.load_pin(pin_bytes))
    except (toolchain.ToolchainError, ValueError, KeyError, TypeError) as exc:
        raise LauncherBuildError(f"no trusted compiler: {exc}") from None


def build_launcher(source: bytes, out_dir: str, tool) -> dict:
    """Compile the launcher from source bytes read from the locked base commit with the pinned
    compiler ``tool`` = (pin entry, measured identity) from trusted_toolchain(). No PATH lookup."""
    if not (isinstance(tool, tuple) and len(tool) == 2 and isinstance(tool[1], dict)):
        raise LauncherBuildError("no trusted compiler selected")
    measured = tool[1]
    os.makedirs(out_dir, mode=0o755, exist_ok=True)
    src = os.path.join(out_dir, "eea_launch.c")
    with open(src, "wb") as fh:
        fh.write(source)
    exe = os.path.join(out_dir, "eea-launch")
    cc = measured["components"]["driver"]["path"]
    p = subprocess.run([cc, *CC_FLAGS, "-o", exe, src], capture_output=True, timeout=120,
                       env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, check=False)
    if p.returncode != 0:
        raise LauncherBuildError(p.stderr.decode("utf-8", "replace")[-2000:])
    os.chmod(exe, 0o755)
    with open(exe, "rb") as fh:
        binary = fh.read()
    ident = {"version": measured["version"],
             "components": {k: v["sha256"] for k, v in sorted(measured["components"].items())}}
    return {"path": exe, "source_digest": sha256_hex(source), "init_digest": sha256_hex(binary),
            "toolchain": ident, "toolchain_digest": digest(ident)}


@dataclass
class UnitSpec:
    unit_id: str
    newroot: str
    cmd: list
    ids: tuple  # (uid_init, gid_init, uid_cand, gid_cand) host ids
    binds: list = field(default_factory=list)      # (src, dst, "ro"|"rw")
    tmpfs: list = field(default_factory=list)      # (dst, bytes, mode, "init"|"cand")
    symlinks: list = field(default_factory=list)   # (target, link)
    env: dict = field(default_factory=dict)
    rlimits: dict = field(default_factory=dict)
    chdir: str = "/"
    forbid: list = field(default_factory=list)     # host paths that must not be visible
    cgroup_leaf: str | None = None
    cgroup_rel: str | None = None
    timeout_s: float = 60.0
    output_cap: int = 16 * 2**20
    probe_inside: str = "/eea/eea-launch"
    map_helper: str | None = None                  # "newuidmap" for the rootless feasibility path


def host_identities(paths) -> dict:
    ids = {}
    for p in paths:
        try:
            st = os.stat(p)
            ids[f"{st.st_dev}:{st.st_ino}"] = p
        except OSError:
            continue
    return ids


def _ns_inode(pid, name):
    try:
        return os.stat(f"/proc/{pid}/ns/{name}").st_ino
    except OSError:
        return None


def expected_mounts(spec: UnitSpec) -> set:
    m = {("/", "tmpfs", True), ("/dev", "tmpfs", False), ("/proc", "proc", False)}
    m |= {(f"/dev/{d}", None, False) for d in ("null", "zero", "urandom")}
    m |= {(dst, None, mode == "ro") for _src, dst, mode in spec.binds}
    m |= {(dst, "tmpfs", False) for dst, *_ in spec.tmpfs}
    return m


def parse_mountinfo(text: str) -> list:
    rows = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            raise ValueError("unparseable mountinfo")
        f = left.split(" ")
        opts = set(f[5].split(","))
        rows.append((f[4].replace("\\040", " "), right.split(" ")[0], "ro" in opts))
    return rows


def verify_probe(text: str, status: int, spec: UnitSpec, host_ids: dict, host_ns: dict) -> tuple:
    """Return (problem_status or None, reasons, facts)."""
    reasons, blocked, facts = [], [], {}
    if status != 0:
        return UNKNOWN, [f"probe exit status {status}"], facts
    try:
        head, _, rest = text.partition("mountinfo-begin\n")
        mountinfo, _, _ = rest.partition("mountinfo-end\n")
        kv = {}
        for line in head.splitlines():
            k, _, v = line.partition(" ")
            kv.setdefault(k, []).append(v)
        mounts = parse_mountinfo(mountinfo)
    except ValueError:
        return UNKNOWN, ["probe report malformed"], facts
    facts["mount_table_digest"] = digest(sorted([list(m) for m in mounts]))
    one = lambda k: (kv.get(k) or [None])[0]  # noqa: E731
    try:
        if CAND_NS_ID in overflow_ids():
            reasons.append(f"candidate namespace id {CAND_NS_ID} equals the kernel overflow id")
    except (OSError, ValueError):
        reasons.append("kernel overflow ids unreadable")
    if one("ids") != " ".join([str(CAND_NS_ID)] * 6) + " groups 0 dumpable_ok 1":
        reasons.append(f"probe identity wrong: {one('ids')}")
    if one("no_new_privs") != "1":
        reasons.append("no_new_privs not set")
    for k in ("pidns", "netns", "mntns", "userns"):
        facts[k] = one(k)
        if one(k) is None or (host_ns.get(k) is not None and one(k) == str(host_ns[k])):
            blocked.append(f"probe shares the host {k}")
    root = one("root")
    if root is None:
        reasons.append("probe could not stat /")
    elif root.replace(" ", ":") in host_ids:
        blocked.append("host root identity visible as sandbox /")
    if one("pid1_exe") == "READABLE" or one("pid1_mem") == "OPENED" or one("kill_pid1") == "SENT":
        blocked.append("trusted init reachable by candidate UID")
    if (one("fds") or "").split() != ["0", "1", "2"]:
        reasons.append(f"unexpected descriptors: {one('fds')}")
    procs = (one("procs") or "").split()
    if "1" not in procs or len(procs) != 2:
        reasons.append(f"unexpected processes in namespace: {procs}")
    netifs = kv.get("netif", [])
    if netifs != ["lo 0"]:
        reasons.append(f"network not isolated to a down loopback: {netifs}")
    for v in kv.get("forbid_visible", []):
        dev, ino, path = v.split(" ", 2)
        if f"{dev}:{ino}" in host_ids:
            blocked.append(f"host object {host_ids[f'{dev}:{ino}']} reachable as {path}")
    want = expected_mounts(spec)
    got = set(mounts)
    by_mp = {}
    for mp, fs, ro in mounts:
        by_mp.setdefault(mp, []).append((fs, ro))
    for mp, fs, ro in want:
        seen = by_mp.get(mp)
        if not seen or not any((fs is None or f == fs) and r == ro for f, r in seen):
            reasons.append(f"expected mount missing or wrong: {mp} {fs} ro={ro}")
    extra = {mp for mp, _f, _r in got} - {mp for mp, _f, _r in want}
    if extra:
        reasons.append(f"unexpected mounts visible: {sorted(extra)}")
    if blocked:
        return BLOCKED, blocked + reasons, facts
    return (UNKNOWN if reasons else None), reasons, facts


class _Lines:
    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += data


def run_unit(spec: UnitSpec, launcher: str, *, events=None, host_id_paths=(), clock=time.monotonic) -> dict:
    """Run one unit. Returns a record with ``status`` None (complete) / UNKNOWN / BLOCKED."""
    rec = {"unit_id": spec.unit_id, "status": UNKNOWN, "reasons": [], "candidate_started": False}
    os.makedirs(spec.newroot, mode=0o755, exist_ok=True)
    if os.listdir(spec.newroot):
        rec["reasons"].append("newroot not empty")
        return rec
    host_ids = host_identities(["/", *host_id_paths])
    host_ns = {"pidns": _ns_inode("self", "pid"), "netns": _ns_inode("self", "net"),
               "mntns": _ns_inode("self", "mnt"), "userns": _ns_inode("self", "user")}
    r_out, w_out = os.pipe()
    r_err, w_err = os.pipe()
    args = [launcher, "--newroot", spec.newroot, "--ids", ":".join(str(i) for i in spec.ids),
            "--probe-exe", spec.probe_inside, "--chdir", spec.chdir, "--out-fd", str(w_out), "--err-fd", str(w_err)]
    if spec.cgroup_leaf:
        args += ["--cgroup", spec.cgroup_leaf]
    if spec.map_helper:
        args += ["--map-helper", spec.map_helper]
    for src, dst, mode in [(os.path.dirname(launcher), os.path.dirname(spec.probe_inside), "ro"), *spec.binds]:
        args += ["--bind", f"{src}:{dst}:{mode}"]
    for dst, size, mode, owner in spec.tmpfs:
        args += ["--tmpfs", f"{dst}:{size}:{mode}:{owner}"]
    for tgt, link in spec.symlinks:
        args += ["--symlink", f"{tgt}:{link}"]
    for k, v in spec.rlimits.items():
        args += ["--rlimit", f"{k}={v}"]
    for k, v in sorted(spec.env.items()):
        args += ["--env", f"{k}={v}"]
    for p in spec.forbid:
        args += ["--forbid", p]
    args += ["--", *spec.cmd]
    spec_bind = (os.path.dirname(launcher), os.path.dirname(spec.probe_inside), "ro")
    probe_spec = UnitSpec(**{**spec.__dict__, "binds": [spec_bind, *spec.binds]})
    rec["launch_args_digest"] = digest([str(a) for a in args])
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            pass_fds=(w_out, w_err), env={"PATH": "/usr/bin:/bin"})
    os.close(w_out)
    os.close(w_err)
    out, err = _Stream(spec.output_cap), _Stream(spec.output_cap)
    ctl = b""
    sel = selectors.DefaultSelector()
    sel.register(r_out, selectors.EVENT_READ, "out")
    sel.register(r_err, selectors.EVENT_READ, "err")
    sel.register(proc.stdout, selectors.EVENT_READ, "ctl")
    open_streams = {"out", "err", "ctl"}
    state, deadline, stop_sent, stop_reason = "clone", clock() + 30, False, None
    ev0 = None
    started_at = None
    probe_status, probe_len = -1, 0

    def send(line):
        try:
            proc.stdin.write(line.encode() + b"\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass

    def fail(status, reason):
        rec["status"] = status
        rec["reasons"].append(reason)

    try:
        while open_streams:
            now = clock()
            if now > deadline:
                if state == "running" and not stop_sent:
                    send("STOP")
                    stop_sent, stop_reason = True, "timeout"
                    deadline = now + 10
                else:
                    fail(UNKNOWN, f"launcher did not progress (state {state})")
                    break
            if state == "running" and spec.cgroup_leaf and events and not stop_sent:
                ev = events(spec.cgroup_leaf)
                if ev["pids_max"] > ev0["pids_max"] or ev["oom_kill"] > ev0["oom_kill"]:
                    send("STOP")
                    stop_sent = True
                    stop_reason = "pids_max" if ev["pids_max"] > ev0["pids_max"] else "oom_kill"
                    deadline = clock() + 10
            for key, _ in sel.select(0.05):
                fd = key.fileobj if isinstance(key.fileobj, int) else key.fileobj.fileno()
                data = os.read(fd, 65536)
                if not data:
                    sel.unregister(key.fileobj)
                    open_streams.discard(key.data)
                    continue
                if key.data == "out":
                    out.feed(data)
                elif key.data == "err":
                    err.feed(data)
                else:
                    ctl += data
            # protocol
            while True:
                if state == "probe_body":
                    if len(ctl) < probe_len:
                        break
                    body, ctl = ctl[:probe_len], ctl[probe_len:]
                    problem, reasons, facts = verify_probe(body.decode("utf-8", "replace"), probe_status,
                                                           probe_spec, host_ids, host_ns)
                    rec["probe"] = {"digest": sha256_hex(body), **facts, "reasons": reasons}
                    if problem:
                        fail(problem, "probe: " + "; ".join(reasons))
                        send("NO")
                        state = "refused"
                        deadline = clock() + 10
                        continue
                    if spec.cgroup_leaf and events:
                        ev0 = events(spec.cgroup_leaf)
                    send("GO")
                    state, deadline = "running", clock() + spec.timeout_s
                    started_at = time.monotonic_ns()
                    continue
                if b"\n" not in ctl:
                    break
                line, ctl = ctl.split(b"\n", 1)
                word, _, rest = line.decode("utf-8", "replace").partition(" ")
                rec.setdefault("protocol", []).append(word)
                if word == "ERR":
                    fail(UNKNOWN, f"launcher stage failed: {rest}")
                elif word == "CLONED":
                    pid, into = rest.split()
                    rec["host_init_pid"], rec["clone_into_cgroup"] = int(pid), into == "1"
                    rec["init_ns"] = {k: _ns_inode(pid, k) for k in ("pid", "net", "mnt", "user")}
                    if any(rec["init_ns"][k] in (None, host_ns[k + "ns"]) for k in rec["init_ns"]):
                        fail(UNKNOWN, "init namespaces not distinct from the Supervisor")
                elif word in ("GIDMAP", "UIDMAP"):
                    rec.setdefault("maps", {}).setdefault(word, []).append(rest.split())
                elif word == "SETGROUPS":
                    rec["setgroups"] = rest.strip()
                elif word == "CGROUP":
                    pass  # read independently below from /proc/<pid>/cgroup
                elif word == "MAPS_WRITTEN":
                    ui, gi, uc, gc = spec.ids
                    want = {"UIDMAP": [["0", str(ui), "1"], [str(CAND_NS_ID), str(uc), "1"]],
                            "GIDMAP": [["0", str(gi), "1"], [str(CAND_NS_ID), str(gc), "1"]]}
                    got = {k: rec.get("maps", {}).get(k, []) for k in want}
                    # first map line arrives on the header line, the second as its own line
                    ok = got == want
                    try:
                        with open(f"/proc/{rec['host_init_pid']}/cgroup", encoding="utf-8") as fh:
                            rec["init_cgroup"] = next((ln.strip() for ln in fh if ln.startswith("0::")), None)
                    except (OSError, KeyError):
                        rec["init_cgroup"] = None
                    cg_ok = (not spec.cgroup_leaf) or rec.get("init_cgroup") == f"0::{spec.cgroup_rel}"
                    if rec["status"] == UNKNOWN and not rec["reasons"] and ok and cg_ok and rec.get("clone_into_cgroup") == bool(spec.cgroup_leaf):
                        send("GATE")
                        state = "gated"
                    else:
                        fail(UNKNOWN, f"id maps or cgroup placement not verified: maps={got} cgroup={rec.get('init_cgroup')}")
                        send("NO")
                        state = "refused"
                elif word == "ROOT_READY":
                    state = "root_ready"
                elif word == "PROBE":
                    probe_status, probe_len = (int(x) for x in rest.split())
                    state = "probe_body"
                elif word == "STARTED":
                    rec["candidate_started"] = True
                    rec["process_identity"] = {"ns_pid": int(rest), "host_init_pid": rec.get("host_init_pid")}
                elif word == "END":
                    es, sg, surv, reaped, stopped = rest.split()
                    rec["init_report"] = {"exit_status": None if es == "-" else int(es),
                                          "signal": None if sg == "-" else int(sg),
                                          "survivors_killed": int(surv), "reaped": int(reaped)}
                    rec["init_stopped"] = stopped == "1"
                    rec["wall_ns"] = time.monotonic_ns() - (started_at or time.monotonic_ns())
                elif word == "INIT_EXIT":
                    rec["init_exit"] = rest
                else:
                    # maps are printed as "UIDMAP <line1>\n<line2>" -> continuation line
                    parts = line.decode("utf-8", "replace").split()
                    last = rec.get("maps", {})
                    if len(parts) == 3 and last:
                        key = "UIDMAP" if "UIDMAP" in last else "GIDMAP"
                        last[key].append(parts)
    finally:
        sel.close()
        for fd in (r_out, r_err):
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            fail(UNKNOWN, "launcher did not exit")
        rec["launcher_stderr"] = proc.stderr.read().decode("utf-8", "replace")[-2000:]
        proc.stderr.close()
    if spec.cgroup_leaf and events:
        from .cgroup import Delegation
        if Delegation.populated(spec.cgroup_leaf):
            Delegation.emergency_kill(spec.cgroup_leaf)
            fail(UNKNOWN, "processes left in unit cgroup after init exit; emergency cgroup.kill used")
        ev1 = events(spec.cgroup_leaf)
        base = ev0 or ev1
        rec["cgroup_events"] = {k: ev1[k] - base[k] for k in ("pids_max", "memory_max", "oom_kill")}
        rec["cpu_usage_usec"] = ev1["cpu_usage_usec"] - base["cpu_usage_usec"]
    o, e = out.result(), err.result()
    rec["stdout"], rec["stderr"] = o, e
    if rec["status"] == UNKNOWN and not rec["reasons"]:
        ir = rec.get("init_report")
        if not rec["candidate_started"] or ir is None or not str(rec.get("init_exit", "")).startswith("exit 0"):
            fail(UNKNOWN, "execution evidence incomplete (no init report)")
        else:
            rec["status"] = None
            rec["timed_out"] = stop_reason == "timeout"
            rec["stop_reason"] = stop_reason
    return rec


def termination_outcome(rec) -> str:
    ev, ir = rec.get("cgroup_events") or {}, rec["init_report"]
    if rec.get("stop_reason") == "timeout":
        return "timeout"
    if ev.get("oom_kill", 0) > 0:
        return "oom_kill"
    if ev.get("pids_max", 0) > 0:
        return "pids_max"
    return "signaled" if ir["signal"] is not None else "exited"


def file_digest(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root) -> str:
    rows = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]):
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                rows.append([rel, "link:" + os.readlink(p)])
            elif os.path.isfile(p):
                rows.append([rel, file_digest(p)])
    return digest(rows)
