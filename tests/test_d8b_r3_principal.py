# AIOS-CONTRACT: D8b round 3 P0-2: anchor principal isolation with real, distinct UIDs
# AIOS-REGRESSION: the anchor ran under the runtime UID, so its key and state were writable by the runtime
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: proves the OS boundary inside this container only; production provisioning is not done here
# AIOS-BASELINE: D8b round-2 review finding (same-UID anchor) at 309ae6f
"""Runs the reference anchor service as UID 52001 and the AIOS runtime as UID
52002 (member of the socket group 52100), using setpriv. Needs root to
switch UIDs; skipped otherwise. This is real kernel-enforced separation, not
a same-UID process, but it is a test container, not provisioned deployment
infrastructure (key custody, host hardening and service supervision are not
covered)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SVC, RT, OTHER, CLIENTS = 52001, 52002, 52003, 52100

pytestmark = pytest.mark.skipif(
    os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0 or shutil.which("setpriv") is None,
    reason="needs root and setpriv to run the anchor and the runtime as distinct UIDs")


def _as(uid, gid, groups=None):
    cmd = ["setpriv", "--reuid", str(uid), "--regid", str(gid)]
    cmd += ["--groups", ",".join(map(str, groups))] if groups else ["--clear-groups"]
    return cmd


def _env(**extra):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT),
           "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/nonexistent"}
    env.update(extra)
    return env


def _py(who, code, *args, env=None, timeout=60):
    return subprocess.run(who + [sys.executable, "-c", textwrap.dedent(code), *map(str, args)], cwd=str(ROOT),
                          env=env or _env(), capture_output=True, text=True, timeout=timeout)


@pytest.fixture(scope="module")
def isolated():
    base = Path(tempfile.mkdtemp(prefix="aios-iso-"))
    os.chmod(base, 0o711)
    svc_home, sock_dir, rt_home = base / "svc", base / "sock", base / "rt"
    for d, uid, gid, mode in ((svc_home, SVC, SVC, 0o700), (sock_dir, SVC, CLIENTS, 0o2750), (rt_home, RT, RT, 0o700)):
        d.mkdir()
        os.chown(d, uid, gid)
        os.chmod(d, mode)
    state = svc_home / "state"
    init = subprocess.run(_as(SVC, SVC) + [sys.executable, "-m", "core.anchor_service", "init", "--state", str(state)],
                          cwd=str(ROOT), env=_env(), capture_output=True, text=True, timeout=60)
    assert init.returncode == 0, init.stderr
    public = init.stdout.strip()
    sock = sock_dir / "anchor.sock"
    proc = subprocess.Popen(_as(SVC, SVC) + [sys.executable, "-m", "core.anchor_service", "serve", "--state", str(state),
                                             "--socket", str(sock), "--runtime-uid", str(RT),
                                             "--socket-group", str(CLIENTS)],
                            cwd=str(ROOT), env=_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "ready", proc.stderr.read()
    yield {"base": base, "state": state, "sock": sock, "public": public, "rt_home": rt_home}
    proc.terminate()
    proc.wait(timeout=10)
    shutil.rmtree(base, ignore_errors=True)


def test_deployed_permission_model_is_what_the_contract_says(isolated):
    st = isolated["state"]
    for path, uid, mode in ((st, SVC, 0o700), (st / "anchor.key", SVC, 0o600),
                            (st / "anchor-state.json", SVC, 0o600), (isolated["sock"].parent, SVC, 0o2750)):
        info = os.lstat(path)
        assert (info.st_uid, info.st_mode & 0o7777) == (uid, mode), path
    sock = os.lstat(isolated["sock"])
    assert (sock.st_uid, sock.st_gid, sock.st_mode & 0o777) == (SVC, CLIENTS, 0o660)


PROBE = """
import errno, os, sys
results = {}
def attempt(name, fn):
    try:
        fn()
        results[name] = "ALLOWED"
    except PermissionError:
        results[name] = "DENIED"
    except OSError as exc:
        results[name] = f"OSERROR:{errno.errorcode.get(exc.errno)}"
state, sock = sys.argv[1], sys.argv[2]
attempt("read_key", lambda: open(os.path.join(state, "anchor.key"), "rb").read())
attempt("write_state", lambda: open(os.path.join(state, "anchor-state.json"), "ab"))
attempt("list_state", lambda: os.listdir(state))
attempt("unlink_socket", lambda: os.unlink(sock))
attempt("rename_socket", lambda: os.rename(sock, sock + ".x"))
attempt("plant_in_socket_dir", lambda: open(os.path.join(os.path.dirname(sock), "evil.sock"), "wb"))
attempt("chmod_socket", lambda: os.chmod(sock, 0o666))
import json; print(json.dumps(results))
"""


def test_runtime_uid_cannot_read_the_key_touch_state_or_replace_the_socket(isolated):
    out = _py(_as(RT, RT, [CLIENTS]), PROBE, isolated["state"], isolated["sock"])
    assert out.returncode == 0, out.stderr
    results = json.loads(out.stdout)
    assert set(results.values()) == {"DENIED"}, results
    assert isolated["sock"].exists()


CALL = """
import json, sys
from core.anchor import AnchorClient, AnchorError
client = AnchorClient(sys.argv[1], sys.argv[2], "iso-ns")
try:
    body = client.call("read", store_id="AS-" + "0" * 32, execution_id="EX-" + "0" * 64)
    print(json.dumps({"ok": True, "enrolled": body["enrolled_store_id"]}))
except AnchorError as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
"""


def test_runtime_uid_can_only_call_the_signed_api(isolated):
    out = _py(_as(RT, RT, [CLIENTS]), CALL, isolated["sock"], isolated["public"])
    assert json.loads(out.stdout) == {"ok": True, "enrolled": None}, out.stderr


def test_other_uid_in_the_socket_group_gets_no_answer(isolated):
    out = _py(_as(OTHER, OTHER, [CLIENTS]), CALL, isolated["sock"], isolated["public"])
    result = json.loads(out.stdout)
    # The service closes the connection without answering (SO_PEERCRED filter):
    # the client sees an empty answer or a reset, never a signed record.
    assert result["ok"] is False and any(
        m in result["error"] for m in ("malformed", "not valid JSON", "unreachable")), result


def test_uid_outside_the_socket_group_cannot_connect(isolated):
    out = _py(_as(OTHER, OTHER), CALL, isolated["sock"], isolated["public"])
    result = json.loads(out.stdout)
    assert result["ok"] is False and "unreachable" in result["error"], result


RUN = """
import json, os, sys
from tests.helpers.multiproc import install_trust_anchors
install_trust_anchors()
os.environ.update({"AIOS_ANCHOR_SOCKET": sys.argv[2], "AIOS_ANCHOR_PUBLIC_KEY": sys.argv[3],
                   "AIOS_ANCHOR_NAMESPACE": "iso-ns", "AIOS_ANCHOR_SERVICE_UID": sys.argv[4]})
from core.authority_store import load_store_identity
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world
home = sys.argv[1]
world = make_world(os.path.join(home, "aios"))
result = governed(world, Adapter(), WalStateStore(os.path.join(home, "s.json")))
print(json.dumps({"status": result["status"], "reason": result.get("block_reason"),
                  "store_id": load_store_identity(world["aios"], create=True)}))
"""


def _run_as_runtime(isolated):
    out = _py(_as(RT, RT, [CLIENTS]), RUN, isolated["rt_home"], isolated["sock"], isolated["public"], SVC,
              timeout=120)
    assert out.returncode == 0, out.stderr[-3000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_governed_run_across_the_uid_boundary_needs_operator_enrollment_then_is_anchored(isolated):
    first = _run_as_runtime(isolated)
    assert first["status"] == "BLOCKED" and "not enrolled" in first["reason"], first
    enroll = subprocess.run(_as(SVC, SVC) + [sys.executable, "-m", "core.anchor_service", "enroll", "--state",
                                             str(isolated["state"]), "--namespace", "iso-ns",
                                             "--store-id", first["store_id"]],
                            cwd=str(ROOT), env=_env(), capture_output=True, text=True, timeout=60)
    assert enroll.returncode == 0, enroll.stderr
    second = _run_as_runtime(isolated)
    assert second["status"] == "PASS", second
    # The runtime owns its WAL and may truncate it; the anchor (another UID) still detects it.
    wal = isolated["rt_home"] / "s.json.wal.jsonl"
    lines = wal.read_bytes().splitlines(keepends=True)
    subprocess.run(_as(RT, RT) + [sys.executable, "-c",
                                  f"open({str(wal)!r}, 'wb').write({b''.join(lines[:1])!r})"],
                   check=True, env=_env(), timeout=60)
    third = _run_as_runtime(isolated)
    assert third["status"] == "BLOCKED" and "rollback, truncation or loss" in third["reason"], third


def test_service_refuses_state_owned_by_the_runtime_uid(isolated):
    bad = isolated["base"] / "bad"
    bad.mkdir()
    os.chown(bad, RT, RT)
    os.chmod(bad, 0o700)
    init = subprocess.run(_as(RT, RT) + [sys.executable, "-m", "core.anchor_service", "init", "--state",
                                         str(bad / "state")], cwd=str(ROOT), env=_env(), capture_output=True,
                          text=True, timeout=60)
    assert init.returncode == 0, init.stderr
    serve = subprocess.run(_as(SVC, SVC) + [sys.executable, "-m", "core.anchor_service", "serve", "--state",
                                            str(bad / "state"), "--socket", str(isolated["base"] / "x.sock"),
                                            "--runtime-uid", str(RT)],
                           cwd=str(ROOT), env=_env(), capture_output=True, text=True, timeout=60)
    assert serve.returncode == 3 and "refused" in serve.stderr, serve.stderr


def test_service_refuses_a_socket_directory_the_runtime_can_write(isolated):
    loose = isolated["base"] / "loose"
    loose.mkdir()
    os.chown(loose, SVC, CLIENTS)
    os.chmod(loose, 0o770)
    serve = subprocess.run(_as(SVC, SVC) + [sys.executable, "-m", "core.anchor_service", "serve", "--state",
                                            str(isolated["state"]), "--socket", str(loose / "a.sock"),
                                            "--runtime-uid", str(RT), "--socket-group", str(CLIENTS)],
                           cwd=str(ROOT), env=_env(), capture_output=True, text=True, timeout=60)
    assert serve.returncode == 3, serve.stderr
