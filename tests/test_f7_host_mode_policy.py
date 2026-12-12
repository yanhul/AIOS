# AIOS-CONTRACT: Round 4 host-mode finding. The privileged supervisor's host mode (host filesystem, no
#                pivot_root) runs ONLY the attestation signer of a root-owned operator policy
#                (/etc/aios/signer-host-policy.json): fixed interpreter, fixed signer entry, fixed signer
#                UID/GID, fixed env and cwd, no binds, no lease. The SUPERVISOR enforces it (callers are not
#                trusted); any mismatch or a missing/untrusted policy is refused before anything is forked.
# AIOS-REGRESSION: Round 3: supervise() rejected host mode only when lease_token was non-null; any argv ran
#                  under any configured UID/GID with that UID's host-readable files.
# AIOS-OWNER: security/F7 Round 4 remediation (wip/f7-round4-from-c82561e)
# AIOS-BASELINE: at c82561e a direct supervisor call with rootfs=host, lease_token=null and argv
#                [/bin/sh, -c, touch M] creates M (reproduced here by the TEST-ONLY vulnerable copy control).
# AIOS-COVERAGE-GAP: root/passwordless sudo + Linux namespaces required (skipped otherwise: NOT a pass). The
#                    signer program itself is trusted code; what it does with a caller's stdin is covered by
#                    the signer tests, not here. Kernel exploits are out of scope.
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))
import sandbox_supervisor as S  # noqa: E402  (stdlib-only; the code that runs as root)

from core import independent_oracle as io  # noqa: E402
from core import sandbox_identity as sid  # noqa: E402
from core import worker_sandbox as ws  # noqa: E402

IS_ROOT = os.geteuid() == 0
supervised = pytest.mark.skipif(not sys.platform.startswith("linux") or not (IS_ROOT or subprocess.run(
    ["sudo", "-n", "true"], capture_output=True).returncode == 0), reason="supervisor needs root/passwordless sudo")
root_only = pytest.mark.skipif(not IS_ROOT, reason="creates root-owned policy fixtures in-process")
needs_policy = pytest.mark.usefixtures("_policy_present")


@pytest.fixture
def _policy_present():
    if not os.path.exists(S.SIGNER_POLICY_PATH):  # checked at run time (conftest installs a test policy)
        pytest.skip("no signer host policy installed (host mode disabled)")


# ----------------------------------------------------------------- policy loader (in-process, root)

@pytest.fixture
def base(monkeypatch):
    """A root-owned, 0755 directory whose ancestors are root-owned and not writable by others. Its ``code``
    tree stands in for the supervisor's own tree (R4-H4: the only code root a policy may name)."""
    os.makedirs("/var/lib/aios", exist_ok=True)
    d = tempfile.mkdtemp(prefix="policy-test-", dir="/var/lib/aios")
    os.chmod(d, 0o755)
    monkeypatch.setattr(S, "SUPERVISOR_CODE_ROOT", str(Path(d) / "code"))
    try:
        yield Path(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _code_root(base):
    cr = base / "code"
    (cr / "core").mkdir(parents=True)
    (cr / "core" / "attestation_signer.py").write_text("def signer_main():\n    return 0\n")
    for p in (cr, cr / "core"):
        os.chmod(p, 0o755)
    os.chmod(cr / "core" / "attestation_signer.py", 0o644)
    return cr


def _venv(base):
    """A root-owned venv layout (pyvenv.cfg + site-packages); the loader never runs the interpreter."""
    v = base / "venv"
    (v / "bin").mkdir(parents=True)
    site = v / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"
    site.mkdir(parents=True)
    (site / "dep.py").write_text("")
    (v / "pyvenv.cfg").write_text(f"home = /usr/bin\nversion = {sys.version_info[0]}.{sys.version_info[1]}.0\n")
    py = v / "bin" / "python"
    shutil.copy(os.path.realpath(sys.executable), py)
    for d in (v, v / "bin", v / "lib", site.parent, site):
        os.chmod(d, 0o755)
    for f in (site / "dep.py", v / "pyvenv.cfg"):
        os.chmod(f, 0o644)
    os.chmod(py, 0o755)
    return str(py), str(site)


def _policy(base, **over):
    py = _venv(base)[0] if not (base / "venv").exists() else str(base / "venv" / "bin" / "python")
    doc = {"schema": S.SIGNER_POLICY_SCHEMA, "signer_uid": 61002, "signer_gid": 61002,
           "python": py, "code_root": str(_code_root(base))}
    doc.update(over)
    p = base / "policy.json"
    p.write_text(json.dumps(doc))
    os.chmod(p, 0o644)
    return p


@root_only
def test_valid_policy_loads_and_defines_the_only_host_command(base):
    py, site = _venv(base)
    pol = S.load_signer_policy(str(_policy(base)))
    assert pol["site_packages"] == site  # the verified venv site-packages, derived from pyvenv.cfg
    exp = S.expected_signer_config(pol)
    assert exp["argv"][:5] == [py, "-I", "-S", "-B", "-c"]
    assert "from core.attestation_signer import signer_main" in exp["argv"][5] and len(exp["argv"]) == 6
    assert repr(site) in exp["argv"][5] and repr(pol["code_root"]) in exp["argv"][5]
    assert (exp["worker_uid"], exp["worker_gid"], exp["cwd"], exp["ro_binds"], exp["lease_token"]) == \
        (61002, 61002, "/", [], None)


@root_only
@pytest.mark.parametrize("case", ["missing", "not-json", "schema", "extra-key", "uid-root", "uid-bool",
                                  "uid-leased-range", "gid-negative", "python-relative", "python-symlink",
                                  "python-writable", "code-writable", "code-symlink", "policy-writable",
                                  "policy-symlink", "policy-not-root", "oversized", "python-not-venv",
                                  "site-writable", "site-symlink", "site-not-root", "venv-cfg-writable",
                                  "code-root-other-tree"])
def test_malformed_or_untrusted_policy_disables_host_mode(base, case):
    if case == "missing":
        path = base / "absent.json"
    elif case == "not-json":
        path = base / "p.json"
        path.write_text("{nope")
        os.chmod(path, 0o644)
    else:
        over = {"schema": {"schema": "aios.signer-host-policy/v0"}, "uid-root": {"signer_uid": 0},
                "uid-bool": {"signer_uid": True}, "uid-leased-range": {"signer_uid": S.LEASE_ID_RANGE[0] + 5},
                "gid-negative": {"signer_gid": -1}, "python-relative": {"python": "python3"}}.get(case, {})
        if case == "python-symlink":
            link = base / "py"
            link.symlink_to(os.path.realpath(sys.executable))
            over = {"python": str(link)}
        if case == "python-not-venv":
            plain = base / "plain" / "bin" / "python"
            plain.parent.mkdir(parents=True)
            shutil.copy(os.path.realpath(sys.executable), plain)
            for d in (plain.parent.parent, plain.parent):
                os.chmod(d, 0o755)
            os.chmod(plain, 0o755)
            over = {"python": str(plain)}
        if case == "python-writable":
            fake = base / "fakepy"
            shutil.copy(os.path.realpath(sys.executable), fake)
            os.chmod(fake, 0o777)
            over = {"python": str(fake)}
        if case == "code-root-other-tree":  # R4-H4: a valid, root-owned, older checkout is still refused
            other = base / "older"
            other.mkdir()
            os.chmod(other, 0o755)
            over = {"code_root": str(_code_root(other))}
        path = _policy(base, **over)
        doc = json.loads(path.read_text())
        if case == "extra-key":
            doc["argv"] = ["/bin/sh"]
            path.write_text(json.dumps(doc))
        if case == "code-writable":
            os.chmod(Path(doc["code_root"]) / "core" / "attestation_signer.py", 0o666)
        if case == "code-symlink":
            (Path(doc["code_root"]) / "core" / "evil.py").symlink_to("/etc/hostname")
        if case == "policy-writable":
            os.chmod(path, 0o666)
        site = base / "venv" / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"
        if case == "site-writable":
            os.chmod(site / "dep.py", 0o666)
        if case == "site-symlink":
            (site / "evil.pth").symlink_to("/etc/hostname")
        if case == "site-not-root":
            os.chown(site / "dep.py", 65534, 65534)
        if case == "venv-cfg-writable":
            os.chmod(base / "venv" / "pyvenv.cfg", 0o666)
        if case == "policy-symlink":
            real = path
            path = base / "link.json"
            path.symlink_to(real)
        if case == "policy-not-root":
            os.chown(path, 65534, 65534)
        if case == "oversized":
            path.write_text(json.dumps({**doc, "pad": "x" * 5000}))
    with pytest.raises(S.SandboxError):
        S.load_signer_policy(str(path))
    cfg = {"rootfs": "host"}
    with pytest.raises(S.SandboxError):
        S.enforce_host_policy(cfg, policy_path=str(path))


def test_sandbox_mode_is_not_subject_to_the_signer_policy():
    S.enforce_host_policy({"rootfs": "sandbox"}, policy_path="/nonexistent/policy.json")


# ----------------------------------------------------------------- caller side: no generic host launcher

def test_caller_cannot_build_a_generic_host_config():
    with pytest.raises(ws.SandboxUnavailable, match="reserved for the policy signer"):
        ws.build_config(run_token="a" * 16, uid=61002, stage_dir="/", binds=[], argv_tail=["-c", "1"], timeout=5,
                        rootfs="host")


def test_sandbox_run_refuses_host_mode(tmp_path):
    with pytest.raises(sid.IdentityRefusal, match="host mode is reserved for the signer"):
        io.sandbox_run(parent=str(tmp_path), uid=61002, binds=[], argv_tail=["-c", "print(1)"], stdin_bytes=b"",
                       max_stdout=10, timeout=5, rootfs="host")


@supervised
@needs_policy
def test_spawn_signer_refuses_an_identity_other_than_the_policy_signer(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(ws, "run_sandboxed", lambda *a, **k: started.append(1))
    ids = sid.Identities(oracle_uid=61001, signer_uid=61003, worker_uid=65534)
    out = io.spawn_signer(str(tmp_path), ids, {"x": 1}, timeout=10)
    assert "not the policy signer identity" in out["refused"] and not started


# ----------------------------------------------------------------- the supervisor itself (direct invocation)

def _signer_cfg(tmp):
    return ws.build_signer_config(run_token=ws.new_run_token(), stage_dir=tempfile.mkdtemp(dir=tmp), timeout=20)


@pytest.fixture
def marker_dir():
    d = tempfile.mkdtemp(prefix="aios-hostmode-marker-")
    os.chmod(d, 0o1777)  # any UID could write here: absence of the marker is meaningful
    try:
        yield Path(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _run(cfg, command=None):
    return ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=4096,
                            command=None if command is None else command(cfg))


def _not_started(r):
    st = r["status"]
    assert not r["isolated"], r
    assert r["channel"] == b"" and st.get("exit_code") is None and st.get("exit_signal") is None, r
    assert st.get("verified") is False and st.get("stderr_bytes") == 0, r


@supervised
@needs_policy
def test_legitimate_signer_path_runs_as_the_policy_identity(tmp_path):
    """Positive control: the policy signer starts (empty stdin -> it replies with a refusal JSON)."""
    os.chmod(tmp_path, 0o755)
    cfg = _signer_cfg(str(tmp_path))
    pol = S.load_signer_policy()
    assert cfg["worker_uid"] == pol["signer_uid"] and cfg["argv"][0] == pol["python"]
    r = _run(cfg)
    assert r["isolated"], r
    assert "refused" in json.loads(r["channel"]), r


PAYLOADS = {
    "arbitrary-executable": lambda c, m: c.update(argv=["/bin/sh", "-c", f"touch {m}"]),
    "modified-argv": lambda c, m: c.update(argv=c["argv"][:5] + [f"open({str(m)!r}, 'w').close()"]),
    "extra-argv": lambda c, m: c.update(argv=c["argv"][:5] + [f"open({str(m)!r}, 'w').close()", "x"]),
}


@supervised
@needs_policy
@pytest.mark.parametrize("case", ["arbitrary-executable", "extra-argv", "modified-argv"])
def test_direct_supervisor_refuses_a_foreign_host_command_and_it_never_runs(tmp_path, marker_dir, case):
    os.chmod(tmp_path, 0o755)
    marker = marker_dir / "RAN"
    cfg = _signer_cfg(str(tmp_path))
    PAYLOADS[case](cfg, marker)
    r = _run(cfg)
    _not_started(r)
    assert any(x.startswith("policy: ") and "argv" in x for x in r["isolation_reasons"]), r
    assert not marker.exists()
    # Control: the SAME config through the pre-Round-4 (TEST-ONLY vulnerable) supervisor does run it, so the
    # absent marker above proves refusal, not a broken payload.
    from tests.f7_audit_support import vulnerable_supervisor_copy
    vuln = vulnerable_supervisor_copy(tmp_path)
    cfg["run_token"] = ws.new_run_token()
    rc = _run(cfg, lambda c: ws.priv_prefix() + [sys.executable, "-I", str(vuln), json.dumps(c)])
    assert marker.exists(), rc


FIELD_CASES = {
    "alternate-uid": ("worker_uid", lambda c: c.update(worker_uid=c["worker_uid"] + 1)),
    "alternate-gid": ("worker_gid", lambda c: c.update(worker_gid=c["worker_gid"] + 1)),
    "uid-65534": ("worker_uid", lambda c: c.update(worker_uid=65534, worker_gid=65534)),
    "extra-env": ("env", lambda c: c["env"].update(PYTHONPATH="/tmp")),
    "ld-preload": ("env", lambda c: c["env"].update(LD_PRELOAD="/tmp/x.so")),
    "missing-env": ("env", lambda c: c["env"].pop("PATH")),
    "wrong-cwd": ("cwd", lambda c: c.update(cwd="/tmp")),
    "worker-lease": ("lease_token", lambda c: c.update(lease_token="ab" * 16)),
    "other-code-root": ("argv", lambda c: c["argv"].__setitem__(
        5, S.SIGNER_ENTRY.format(root="/tmp", site=S.load_signer_policy()["site_packages"]))),
    "other-site-packages": ("argv", lambda c: c["argv"].__setitem__(
        5, S.SIGNER_ENTRY.format(root=S.load_signer_policy()["code_root"], site="/tmp"))),
    "other-interpreter": ("argv", lambda c: c["argv"].__setitem__(0, "/bin/sh")),
}


@supervised
@needs_policy
@pytest.mark.parametrize("case", ["alternate-gid", "alternate-uid", "extra-env", "ld-preload", "missing-env",
                                  "other-code-root", "other-interpreter", "other-site-packages", "uid-65534",
                                  "worker-lease", "wrong-cwd"])
def test_direct_supervisor_refuses_any_deviation_from_the_signer_policy(tmp_path, case):
    assert set(FIELD_CASES) == {"alternate-gid", "alternate-uid", "extra-env", "ld-preload", "missing-env",
                                "other-code-root", "other-interpreter", "other-site-packages", "uid-65534",
                                "worker-lease", "wrong-cwd"}
    os.chmod(tmp_path, 0o755)
    field, mutate = FIELD_CASES[case]
    cfg = _signer_cfg(str(tmp_path))
    mutate(cfg)
    r = _run(cfg)
    _not_started(r)  # the signer would have printed a refusal JSON on stdout had it started
    assert any(x.startswith("policy: ") and field in x for x in r["isolation_reasons"]), r


@supervised
@needs_policy
def test_host_mode_with_binds_is_refused_before_supervision(tmp_path):
    os.chmod(tmp_path, 0o755)
    cfg = _signer_cfg(str(tmp_path))
    cfg["ro_binds"] = [["/etc", "/x"]]
    r = _run(cfg)
    assert not r["isolated"] and r["channel"] == b"" and r["status"].get("exit_code") is None, r


@supervised
@root_only
@needs_policy
def test_direct_supervisor_without_a_policy_runs_nothing(tmp_path, marker_dir):
    """Missing policy at the supervisor: host mode disabled, even for the exact signer config."""
    os.chmod(tmp_path, 0o755)
    cfg = _signer_cfg(str(tmp_path))
    hidden = S.SIGNER_POLICY_PATH + ".hidden-by-test"
    os.rename(S.SIGNER_POLICY_PATH, hidden)
    try:
        r = _run(cfg)
    finally:
        os.rename(hidden, S.SIGNER_POLICY_PATH)
    _not_started(r)
    assert any(x.startswith("policy: ") and "inaccessible" in x for x in r["isolation_reasons"]), r


@supervised
def test_sandbox_mode_without_a_valid_lease_never_runs(tmp_path, marker_dir):
    os.chmod(tmp_path, 0o755)
    marker = marker_dir / "RAN"
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=S.LEASE_ID_RANGE[0] + 77,
                          stage_dir=tempfile.mkdtemp(dir=str(tmp_path)), binds=[[str(marker_dir), "/m"]],
                          argv_tail=["-c", "open('/m/RAN', 'w').close()"], timeout=10, lease_token=None)
    r = _run(cfg)
    _not_started(r)
    assert any(x.startswith("lease: ") for x in r["isolation_reasons"]), r
    assert not marker.exists()


@supervised
def test_a_sandboxed_worker_cannot_reach_the_privileged_launcher(tmp_path):
    """Candidate code runs in the sandbox: no sudo, no supervisor, no policy file in its view."""
    from tests.f7_audit_support import lease_run
    os.chmod(tmp_path, 0o755)
    (uid,), token = lease_run(1)
    code = ("import os, json; print(json.dumps([os.path.exists(p) for p in "
            f"('/usr/bin/sudo', '/bin/sudo', {ws.SUPERVISOR_PATH!r}, {S.SIGNER_POLICY_PATH!r})]))")
    r = io.sandbox_run(parent=str(tmp_path), uid=uid, binds=[], argv_tail=["-c", code], stdin_bytes=b"",
                       max_stdout=4096, timeout=20, lease_token=token)
    assert r["isolated"], r
    assert json.loads(r["channel"]) == [False, False, False, False]
