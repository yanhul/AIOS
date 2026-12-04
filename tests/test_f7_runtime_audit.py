# AIOS-CONTRACT: F7 runtime audit (F7-RT-03..06). Static inventory fails closed on every construct pytest collects
#                differently; replace refs cannot substitute the base commit; identity dedication
#                covers every uid/gid credential slot; a leaked sandbox cgroup blocks further runs.
# AIOS-REGRESSION: F7-RT-03 dynamic /
#                  conftest-hook / inherited-unittest tests escaped the inventory; F7-RT-04 refs/replace
#                  substituted the base tree; F7-RT-05 euid/gid holders passed the dedication check;
#                  F7-RT-06 supervisor SIGKILL leaked its cgroup without blocking the next run.
# AIOS-OWNER: security/F7 runtime audit of PR #184 @ 0cb0e35
# AIOS-BASELINE: every test below fails on 0cb0e35 (see docs/evidence/f7-runtime/adversarial_results.json).
# AIOS-COVERAGE-GAP: identity and sandbox tests need root (or passwordless sudo) and cgroups; they skip
#                    (UNKNOWN, never PASS) otherwise.
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from core import blackbox_contract as bc
from core import independent_oracle as io
from core import run_cleanup as rc
from core import sandbox_identity as sid
from core import sandbox_supervisor as ss
from core import worker_sandbox as ws
from tests.f7_audit_support import CONTRACT, Repo, sandbox_available

ROOT = Path(__file__).resolve().parent.parent


# --- F7-RT-03 -----------------------------------------------------------------------------------

DYNAMIC = {
    "conditional-def": "if True:\n    def test_hidden():\n        assert False\n",
    "try-def": "try:\n    def test_hidden():\n        assert False\nexcept Exception:\n    pass\n",
    "assigned-test": "def _mk():\n    def t():\n        assert False\n    return t\ntest_generated = _mk()\n",
    "globals-write": "for i in range(2):\n    globals()[f'test_g{i}'] = lambda: None\n",
    "setattr-module": "import sys\nsetattr(sys.modules[__name__], 'test_x', lambda: None)\n",
    "imported-test": "from tests.helpers import test_shared\n",
    "generate-hook": "def pytest_generate_tests(metafunc):\n    pass\ndef test_ok():\n    pass\n",
    "class-conditional": "class TestA:\n    if True:\n        def test_hidden(self):\n            pass\n",
    "unresolved-base": "from somewhere import Base\nclass Checks(Base):\n    def test_x(self):\n        pass\n",
}


@pytest.mark.parametrize("name", sorted(DYNAMIC))
def test_static_inventory_fails_closed_on_dynamic_collection(name):
    with pytest.raises(bc.ContractError, match="UNKNOWN|cannot resolve"):
        bc.static_test_ids("tests/test_dyn.py", DYNAMIC[name].encode())


def test_unittest_subclass_through_local_alias_is_inventoried():
    src = ("import unittest as u\nfrom unittest import TestCase as TC\nclass Base(u.TestCase):\n    pass\n"
           "class Checks(Base):\n    def test_x(self):\n        pass\nclass More(TC):\n    def test_y(self):\n        pass\n")
    assert bc.static_test_ids("tests/test_u.py", src.encode()) == ["tests/test_u.py::Checks::test_x",
                                                                   "tests/test_u.py::More::test_y"]


def test_main_guard_and_plain_tests_still_inventoried():
    src = "def test_a():\n    pass\nclass TestB:\n    def test_c(self):\n        pass\nif __name__ == '__main__':\n    def test_never():\n        pass\n"
    assert bc.static_test_ids("tests/test_p.py", src.encode()) == ["tests/test_p.py::test_a",
                                                                   "tests/test_p.py::TestB::test_c"]


@pytest.mark.parametrize("path,content", [
    ("tests/conftest.py", "def pytest_collection_modifyitems(config, items):\n    items[:] = []\n"),
    ("conftest.py", "pytest_plugins = ['evil_plugin']\n"),
    ("tests/conftest.py", "collect_ignore = ['test_sec.py']\n"),
    ("pytest.ini", "[pytest]\npython_functions = check_*\n"),
    ("pyproject.toml", "[tool.pytest.ini_options]\naddopts = '-p evil'\n"),
    ("setup.cfg", "[tool:pytest]\ntestpaths = other\n"),
])
def test_collection_changing_configuration_makes_inventory_unknown(path, content):
    r = Repo(extra={"tests/test_sec.py": "def test_sec_guard():\n    assert True\n"})
    try:
        r.commit({path: content})
        with pytest.raises(bc.ContractError, match="UNKNOWN"):
            bc.load_from_git(str(r.repo), r.base)
    finally:
        r.cleanup()


def test_benign_conftest_fixture_is_accepted():
    r = Repo(extra={"tests/conftest.py": "import pytest\n@pytest.fixture\ndef thing():\n    return 1\n"})
    try:
        assert bc.load_from_git(str(r.repo), r.base)["inventory"]["count"] >= 0
    finally:
        r.cleanup()


def test_runtime_collection_matches_inventory_base_ids():
    """Every runtime node maps to an inventory entry and vice versa (parametrization expands one entry)."""
    inv = {e["id"] for e in json.loads((ROOT / bc.INVENTORY_PATH).read_text())["tests"]}
    p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                       cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert p.returncode == 0, p.stdout[-2000:]
    import re
    runtime = {re.sub(r"\[.*\]$", "", line.strip()) for line in p.stdout.splitlines() if "::" in line}
    live = {t for t in inv if "[SHADOWED@" not in t}
    assert runtime - inv == set()
    assert live - runtime == set()


# --- F7-RT-04 -----------------------------------------------------------------------------------

def test_replace_ref_cannot_substitute_the_base_commit():
    from core.attestation_signer import recompute_base
    r = Repo()
    try:
        a = r.base
        true_tree = r.git("rev-parse", a + "^{tree}")
        c2 = json.loads(json.dumps(CONTRACT))
        c2["cases"][0]["expect"] = {"returns": -1}
        true_calc = r.files["calc.py"]
        b = r.commit({"tests/contracts/calc.json": json.dumps(c2), "calc.py": "def add(a, b):\n    return -1\n"},
                     remanifest=True)
        r.git("replace", a, b)
        assert r.git("rev-parse", a + "^{tree}") != true_tree  # plain git honours the replacement
        loaded = bc.load_from_git(str(r.repo), a)
        assert loaded["base_tree"] == true_tree
        assert [c["expect"] for c in loaded["cases"] if c["case_id"].endswith("::add")] == [{"returns": 5}]
        assert recompute_base(str(r.repo), a)[0] == true_tree
        work = Path(tempfile.mkdtemp(prefix="aios-rt-trees-"))
        try:
            base_dir, _ = io.prepare_trees(str(r.repo), a, {}, work)
            assert not (base_dir / "tests" / "contracts").exists()
            assert (base_dir / "calc.py").read_text() == true_calc
        finally:
            subprocess.run(["rm", "-rf", str(work)], check=False)
    finally:
        r.cleanup()


# --- F7-RT-05 -----------------------------------------------------------------------------------

needs_root = pytest.mark.skipif(not sys.platform.startswith("linux") or os.geteuid() != 0,
                                reason="needs root to create foreign-credential processes: UNKNOWN")


def _hold(ruid, euid, gid):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(ruid, euid, euid)
        os.write(w, b"x")
        time.sleep(30)
        os._exit(0)
    os.close(w)
    os.read(r, 1)
    os.close(r)
    return pid


@needs_root
@pytest.mark.parametrize("ruid,euid,gid", [(4242, 61902, 4242), (4243, 4243, 61900), (61901, 61901, 4244)])
def test_identity_dedication_covers_every_credential_slot(ruid, euid, gid):
    ids = sid.Identities(oracle_uid=61900, signer_uid=61902, worker_uid=61901)
    pid = _hold(ruid, euid, gid)
    try:
        with pytest.raises(sid.IdentityRefusal, match="already in use"):
            sid.validate_identities(ids, orchestrator_uid=0)
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    assert sid.validate_identities(ids, orchestrator_uid=0) == ids


# --- F7-RT-06 -----------------------------------------------------------------------------------

def _blockers():
    d = tempfile.mkdtemp(prefix="aios-rt-blk-")
    os.chmod(d, 0o700)
    return d


def test_leaked_cgroups_detects_v1_and_v2_layouts(tmp_path):
    tok = "a1b2c3d4e5f6"
    (tmp_path / "memory" / f"aios-sandbox-{tok}").mkdir(parents=True)
    (tmp_path / "memory" / f"aios-sandbox-{tok}" / "cgroup.procs").write_text("123\n")
    (tmp_path / f"aios-sandbox-{tok}").mkdir()
    (tmp_path / f"aios-sandbox-{tok}" / "cgroup.procs").write_text("")
    (tmp_path / "pids" / "aios-sandbox-other").mkdir(parents=True)
    got = sorted(ws.leaked_cgroups(tok, root=str(tmp_path)), key=lambda x: x["path"])
    assert [g["members"] for g in got] == [[], [123]]
    assert ws.leaked_cgroups("ffffffffffff", root=str(tmp_path)) == []


def test_external_residue_blocks_the_next_run():
    blk = _blockers()
    w = rc.RunWorkspace(blocker_dir=blk)
    stage = tempfile.mkdtemp(prefix="stage-", dir=w.path)
    assert rc.record_residue(stage, {"kind": "sandbox_cgroup", "cgroups": [{"path": "/x", "members": []}]})
    rep = w.cleanup()
    assert rep["clean"] is False and rep["external_residue"]
    with pytest.raises(rc.CleanupBlocked):
        rc.RunWorkspace(blocker_dir=blk)
    assert rc.record_residue("/nonexistent/elsewhere", {"kind": "x"}) is False


def test_clean_run_does_not_block():
    blk = _blockers()
    w = rc.RunWorkspace(blocker_dir=blk)
    assert w.cleanup()["clean"] is True
    rc.RunWorkspace(blocker_dir=blk).cleanup()


@pytest.mark.skipif(not sandbox_available() or os.geteuid() != 0, reason="needs root + cgroups: UNKNOWN")
def test_supervisor_sigkill_leaks_cgroup_which_is_reported_and_blocks():
    blk = _blockers()
    w = rc.RunWorkspace(blocker_dir=blk)
    stub = Path(tempfile.mkdtemp(prefix="aios-rt-stub-"))
    (stub / "probe.py").write_text("import time\nwhile True:\n    time.sleep(0.1)\n")
    os.chmod(stub, 0o755)
    os.chmod(stub / "probe.py", 0o644)
    stage = tempfile.mkdtemp(prefix="stage-", dir=w.path)
    token = ws.new_run_token()
    cfg = ws.build_config(run_token=token, **__import__("tests.f7_audit_support", fromlist=["leased_kw"]).leased_kw(), stage_dir=stage, binds=[[str(stub), ws.STUB_MOUNT]],
                          argv_tail=[ws.STUB_MOUNT + "/probe.py"], timeout=30)
    cmd = ws.supervisor_command(cfg)
    # Wrapper kills the supervisor 1.5 s after start, as a crash/OOM-kill would.
    wrapper = [sys.executable, "-c", "import subprocess,sys,time,os,signal\n"
               "p=subprocess.Popen(sys.argv[1:])\ntime.sleep(1.5)\nos.kill(p.pid,signal.SIGKILL)\np.wait()\n"
               "sys.exit(p.returncode)", *cmd]
    try:
        r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=1024, command=wrapper)
        assert r["isolated"] is False
        assert any("cgroup leaked" in x for x in r["isolation_reasons"])
        rep = w.cleanup()
        assert rep["clean"] is False
        with pytest.raises(rc.CleanupBlocked):
            rc.RunWorkspace(blocker_dir=blk)
    finally:
        time.sleep(0.3)
        for leaked in ws.leaked_cgroups(token):
            try:
                os.rmdir(leaked["path"])
            except OSError:
                pass
        subprocess.run(["rm", "-rf", str(stub)], check=False)


@pytest.mark.skipif(not sandbox_available() or os.geteuid() != 0, reason="needs root + cgroups: UNKNOWN")
def test_worker_memory_exhaustion_cannot_oom_kill_the_supervisor():
    """0cb0e35: the supervisor stayed in the run cgroup; under a tight memory limit the OOM killer chose
    the supervisor (12/12 runs), leaking the cgroup and skipping the survivor proof."""
    stub = Path(tempfile.mkdtemp(prefix="aios-rt-stub-"))
    (stub / "probe.py").write_text("x = []\nwhile True:\n    x.append(bytearray(1024 * 1024))\n")
    os.chmod(stub, 0o755)
    os.chmod(stub / "probe.py", 0o644)
    stage = Path(tempfile.mkdtemp(prefix="aios-rt-stage-"))
    try:
        for _ in range(3):
            token = ws.new_run_token()
            cfg = ws.build_config(run_token=token, **__import__("tests.f7_audit_support", fromlist=["leased_kw"]).leased_kw(), stage_dir=str(stage),
                                  binds=[[str(stub), ws.STUB_MOUNT]], argv_tail=[ws.STUB_MOUNT + "/probe.py"],
                                  timeout=10, limits={"memory_bytes": 8 * 1024 * 1024,
                                                      "address_space_bytes": 4 * 1024 ** 3})
            r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=1024)
            assert r["status"].get("schema") == ws.STATUS_SCHEMA, r["isolation_reasons"]  # supervisor survived
            assert r["status"]["cgroup_removed"] is True and r["status"]["descendants_survived"] is False
            assert ws.leaked_cgroups(token) == []
            assert r["exit_signal"] == signal.SIGKILL and r["limits_hit"].get("memory") is True
    finally:
        subprocess.run(["rm", "-rf", str(stub), str(stage)], check=False)


@needs_root
def test_identity_dedication_ignores_dead_tasks_but_not_live_ones():
    """A zombie (exited, not yet reaped -- e.g. a sandbox PID 1 the supervisor has not waited for yet) can
    run no code and is detached from its cgroup; it must not make concurrent runs BLOCKED."""
    ids = sid.Identities(oracle_uid=61910, signer_uid=61912, worker_uid=61911)
    pid = os.fork()
    if pid == 0:
        os.setgroups([])
        os.setresgid(61911, 61911, 61911)
        os.setresuid(61911, 61911, 61911)
        os._exit(0)
    try:
        for _ in range(100):
            if open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] == "Z":
                break
            time.sleep(0.01)
        assert sid.validate_identities(ids, orchestrator_uid=0) == ids
    finally:
        os.waitpid(pid, 0)
    live = _hold(61911, 61911, 61911)
    try:
        with pytest.raises(sid.IdentityRefusal, match="already in use"):
            sid.validate_identities(ids, orchestrator_uid=0)
    finally:
        os.kill(live, signal.SIGKILL)
        os.waitpid(live, 0)



# --- worker interpreter/runtime handoff ----------------------------------------------------------

def test_runtime_binds_include_venv_config_and_site_packages(monkeypatch, tmp_path):
    # Exercise the supervisor's actual pyvenv.cfg reader for standard and
    # legacy files; the test must not need root or weaken trusted-path checks.
    prefix = tmp_path / "venv"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "lib" / "python3.13" / "site-packages").mkdir(parents=True)
    exe = prefix / "bin" / "python"
    exe.write_text("#!/bin/sh\\n")
    pyvenv = prefix / "pyvenv.cfg"
    pyvenv.write_text("version = 3.13.5\\n")
    monkeypatch.setattr(ss, "_trusted_path", lambda _path, _kind: type("TrustedStat", (), {"st_mode": 0o755})())
    monkeypatch.setattr(ss, "_trusted_tree", lambda _path: None)
    monkeypatch.setattr(ss, "_has_ro_bind", lambda _cfg, _path: True)
    runtime_cfg = {"argv": [str(exe)], "ro_binds": []}
    ss._validate_worker_runtime(runtime_cfg)
    pyvenv.write_text("version_info = 3.13.5\\n")
    ss._validate_worker_runtime(runtime_cfg)
    pyvenv.write_text("version = 3.x\\n")
    with pytest.raises(ss.SandboxError, match="version is missing or malformed"):
        ss._validate_worker_runtime(runtime_cfg)
    pyvenv.write_text("version = 3.13.5\\n")
    monkeypatch.setattr(ws.sys, "executable", str(exe))
    monkeypatch.setattr(ws.sys, "prefix", str(prefix))
    monkeypatch.setattr(ws.sysconfig, "get_paths", lambda: {
        "stdlib": "/usr/lib/python3.13",
        "purelib": str(prefix / "lib" / "python3.13" / "site-packages"),
    })
    monkeypatch.setattr(ws, "_ldd_paths", lambda _exe: ([], []))
    binds = ws.runtime_binds(str(exe))
    assert [str(pyvenv), str(pyvenv)] in binds
    site = str(prefix / "lib" / "python3.13" / "site-packages")
    assert [site, site] in binds

    # The selected interpreter must reach the sandbox config, not fall back to
    # the controller's interpreter.
        seen = {}
        def fake_sandbox_run(**kwargs):
            seen.update(kwargs)
            return {"channel": b""}
        monkeypatch.setattr(io, "sandbox_run", fake_sandbox_run)
        io.run_worker("/trusted/venv/bin/python", str(tmp_path / "worker"), "/candidate",
                      str(tmp_path), ["tests/test_x.py"], 10, worker_uid=65534,
                      lease_token="a" * 32)
        assert seen["python"] == "/trusted/venv/bin/python"
    

