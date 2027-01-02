#!/usr/bin/env python3
"""Qualify real cgroup-v2 scope observation, not provider acceptance."""
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LANG":"C.UTF-8",
       "PYTHONDONTWRITEBYTECODE":"1"}


def ci_only():
    if (sys.platform != "linux" or os.environ.get("GITHUB_ACTIONS") != "true"
            or not re.fullmatch("[0-9]+", os.environ.get("GITHUB_RUN_ID", ""))):
        raise SystemExit("BLOCKED: disposable GitHub Linux CI required")


def child(mission):
    ci_only()
    if os.geteuid() == 0:
        raise SystemExit("BLOCKED: child must run as non-root")
    from core.vnext_authority import Denied
    from scripts.dr_reset_timon_backend_support import capture_scope
    fact = capture_scope(mission)
    wrong = str(uuid.uuid4())
    while wrong[:8] == mission[:8]:
        wrong = str(uuid.uuid4())
    try:
        capture_scope(wrong)
    except Denied:
        pass
    else:
        raise RuntimeError("wrong mission captured actual scope")
    print(json.dumps({"pid":os.getpid(), "uid":os.getuid(), "fact":fact}), flush=True)
    if sys.stdin.read(1) != "x":
        raise RuntimeError("scope probe not released")


def main():
    ci_only()
    if os.geteuid() != 0 or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise SystemExit("BLOCKED: root on actual disposable systemd runner required")
    from core.vnext_authority import Denied
    from scripts.dr_reset_timon_backend_support import (
        ScopeObserver, capture_scope, require_cgroup2, scope_empty,
    )
    require_cgroup2(Path("/sys/fs/cgroup"))
    uid = int(os.environ.get("SUDO_UID", "0"))
    gid = int(os.environ.get("SUDO_GID", "0"))
    if uid <= 0 or gid <= 0:
        raise SystemExit("BLOCKED: original non-root runner identity required")
    mission = str(uuid.uuid4())
    unit = f"aios-ci-mission-{mission[:8]}-{uuid.uuid4().hex[:8]}.scope"
    operation = uuid.uuid4().hex * 2
    env = {**ENV, "GITHUB_ACTIONS":"true", "GITHUB_RUN_ID":os.environ["GITHUB_RUN_ID"]}
    with tempfile.TemporaryDirectory(prefix="aios-native-scope-") as temp:
        db_path = Path(temp) / "scope.db"
        observer = ScopeObserver(db_path, operation, Path(temp), "scope-probe")
        process = None
        try:
            process = subprocess.Popen(
                ["/usr/bin/systemd-run", "--scope", "--quiet", "--unit", unit,
                 "--property=RuntimeMaxSec=30s",
                 "/usr/bin/setpriv", f"--reuid={uid}", f"--regid={gid}",
                 "--clear-groups", "--no-new-privs",
                 sys.executable, "-m", "scripts.dr_reset_cgroup_scope_e2e", "child", mission],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, env=env,
                cwd=Path(__file__).resolve().parents[1],
            )
            if not select.select([process.stdout], [], [], 12)[0]:
                raise RuntimeError("scope process did not publish membership")
            response = json.loads(process.stdout.readline(4097))
            if response["uid"] != uid or response["pid"] <= 1:
                raise RuntimeError("unexpected scope identity")
            pid = response["pid"]
            fact = capture_scope(mission, proc=Path(f"/proc/{pid}/cgroup"), pid=pid)
            if (fact != response["fact"] or Path(fact["path"]).name != unit
                    or Path(f"/proc/{pid}").stat().st_uid != uid
                    or scope_empty(fact) is not None):
                raise RuntimeError("real populated scope identity did not match")
            altered = {**fact, "scope_ino":fact["scope_ino"] + 1}
            try:
                scope_empty(altered)
            except Denied:
                pass
            else:
                raise RuntimeError("wrong cgroup inode accepted")
            with sqlite3.connect(db_path) as db:
                db.execute("CREATE TABLE public_timon_backend_attempts(operation TEXT PRIMARY KEY, scope TEXT)")
                db.execute("INSERT INTO public_timon_backend_attempts VALUES(?,?)",
                           (operation, json.dumps(fact)))
            observer.refresh()
            if observer.empty or observer.fact != fact or observer.fd is None:
                raise RuntimeError("observer failed to retain a populated scope")
            # Only release the harmless child after the real observer owns its kernel FD.
            process.stdin.write(b"x")
            process.stdin.flush()
            process.stdin.close()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                observer.refresh()
                if observer.empty:
                    break
                time.sleep(.025)
            if not observer.empty or observer.error is not None:
                raise RuntimeError("kernel populated zero not independently observed")
            if process.wait(timeout=5) != 0:
                raise RuntimeError("harmless scoped process failed")
            print(json.dumps({
                "status":"PASS_ACTUAL_CGROUP_SCOPE_REFERENCE",
                "authority":"NONE", "production":"HOLD", "provider_requests":0,
                "scope":"disposable CI; non-root child; actual systemd scope and retained kernel fd",
                "actual_child_uid":uid, "actual_scope":unit,
                "observed_populated_one":True, "observed_populated_zero":True,
                "wrong_mission_denied":True, "wrong_inode_denied":True,
                "native_provider_launcher":"NOT_RUN", "timon_result":"NOT_RUN",
                "remote_acceptance":"NOT_VERIFIED",
            }, sort_keys=True))
        finally:
            observer.close()
            if process is not None and process.poll() is None:
                # Only this freshly named transient unit, never an existing service.
                subprocess.run(["/usr/bin/systemctl", "stop", unit],
                               env=ENV, timeout=10, check=False)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "child":
        child(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("BLOCKED: invalid probe invocation")
