#!/usr/bin/env python3
"""Run candidate tests in an OS sandbox with an independent completion oracle.

PASS is emitted only when (a) the candidate ran under a different UID than
the runner, (b) the out-of-process completion oracle verified a complete run
of the trusted base inventory, and (c) the runner signed an Ed25519
attestation with a key the sandboxed UID cannot read. Otherwise UNKNOWN.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

from core import run_isolation
from core import trusted_test_evidence as tte
from core.repair_reconcile import patch_digest, compute_test_evidence_digest
from core.repo_paths import UnsafePatchPath, canonical_patch_parts


def _trusted_test_env(*, test_root: Path, home: Path, tmp: Path,
                      run_id: int, repository: str, source_env=None) -> dict[str, str]:
    """Construct an allowlisted environment; never inherit the runner environment."""
    source = os.environ if source_env is None else source_env
    env = {
        "PATH": source.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "TEMP": str(tmp),
        "TMP": str(tmp),
        "LANG": source.get("LANG", "C.UTF-8"),
        "LC_ALL": source.get("LC_ALL", "C.UTF-8"),
        "CI": "true",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(test_root),
        "GITHUB_WORKSPACE": str(test_root),
        "GITHUB_RUN_ID": str(run_id),
        "GITHUB_REPOSITORY": repository,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    }
    # These are toolchain locations, not authentication material.
    for name in ("JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "GRADLE_HOME"):
        if source.get(name):
            env[name] = source[name]
    return env


def main() -> int:
    run_id = int(os.environ["AIOS_REPAIR_RUN_ID"])
    base = os.environ["AIOS_REPAIR_SHA"]
    repository = os.environ["GITHUB_REPOSITORY"]
    apply_result = json.loads(Path("repair-apply-result.json").read_text(encoding="utf-8"))
    if apply_result.get("schema") != 1 or apply_result.get("status") != "PATCH_APPLIED_RECEIPTS_ACCEPTED":
        raise SystemExit("trusted tests require an AIOS-accepted patch result")
    if (apply_result.get("run_id") != run_id or apply_result.get("base_sha") != base
            or apply_result.get("repository") != repository):
        raise SystemExit("apply result repository/run/base binding mismatch")
    proposal_paths = [Path(x) for x in os.environ["AIOS_REPAIR_PROPOSALS"].split(",") if x]
    proposals = [json.loads(p.read_text(encoding="utf-8")) for p in proposal_paths]
    if [int(p.get("attempt", -1)) for p in proposals] != list(range(1, len(proposals) + 1)):
        raise SystemExit("trusted test proposals are not a contiguous attempt sequence")
    files = {}
    for proposal in proposals:
        if (proposal.get("schema") != 2 or proposal.get("run_id") != run_id
                or proposal.get("repository") != repository or proposal.get("base_sha") != base):
            raise SystemExit("proposal lineage mismatch before trusted tests")
        for item in proposal["files"]:
            files[item["path"]] = item["content"]
    expected_patch = patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])

    repo_root = Path.cwd().resolve()
    require_sandbox = os.environ.get("AIOS_REPAIR_REQUIRE_OS_SANDBOX") == "1"
    unknown_reasons: list[str] = []
    protected = sorted(path for path in files if tte.is_protected_test_path(path))
    if protected:
        # Immutable test inventory/configuration: a candidate may not edit tests.
        unknown_reasons.append(f"candidate patch modifies protected test paths: {protected}")
    signer = _load_runner_signer(unknown_reasons) if require_sandbox else None
    if not require_sandbox:
        unknown_reasons.append("OS sandbox not required: candidate shares the runner UID; no attestation")

    completion = {"status": "INCOMPLETE", "verdict": "UNKNOWN", "reasons": ["not run"]}
    run = {"returncode": None, "timed_out": False, "stdout": "", "stderr": "", "junit_xml": None}
    base_inventory: list[str] = []
    test_config = ""
    base_tree = ""
    with tempfile.TemporaryDirectory(prefix="aios-repair-tests-") as temp_dir:
        temp_root = Path(temp_dir)
        base_root = temp_root / "base"
        test_root = temp_root / "repo"
        home = temp_root / "home"
        tmp = temp_root / "tmp"
        inv_home = temp_root / "home-inventory"
        inv_tmp = temp_root / "tmp-inventory"
        oracle_dir = temp_root / "oracle"
        for d in (base_root, test_root, home, tmp, inv_home, inv_tmp):
            d.mkdir()
        # F7-02: traverse-only root; every execution's directories are 0700 and owned by its own UID.
        os.chmod(temp_root, 0o711)
        tte.install_oracle_plugin(oracle_dir)

        # Export only the trusted base tree, not a Git worktree. The test process
        # therefore has no .git pointer into the secret-bearing apply checkout.
        archive_path = temp_root / "base.tar"
        git_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
        }
        base_tree = subprocess.run(["git", "rev-parse", f"{base}^{{tree}}"], cwd=repo_root, env=git_env,
                                   text=True, capture_output=True, check=True).stdout.strip()
        with archive_path.open("wb") as archive_file:
            subprocess.run(["git", "archive", "--format=tar", base], cwd=repo_root,
                           env=git_env, stdout=archive_file, check=True)
        for target_root in (base_root, test_root):
            with tarfile.open(archive_path, "r:") as archive:
                archive.extractall(target_root, filter="data")
        test_config = _test_config_digest(base_root)

        for path, content in files.items():
            try:
                canonical_patch_parts(path, protected=False)
            except UnsafePatchPath as exc:
                raise SystemExit(f"unsafe trusted-test patch path: {path} ({exc})") from exc
            relative = Path(path)
            target = test_root / relative
            cursor = test_root
            for part in relative.parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise SystemExit(f"trusted-test patch path traverses symlink: {path}")
            resolved = target.resolve()
            try:
                resolved.relative_to(test_root.resolve())
            except ValueError as exc:
                raise SystemExit(f"trusted-test patch path escapes source tree: {path}") from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        inv_uid = test_uid = os.getuid()
        inv_token = test_token = None
        if require_sandbox:
            # F7-02: each execution gets a dedicated, otherwise unused UID/GID (never the shared 65534)
            # and write access only to its own trees, HOME and TMPDIR. The oracle plugin directory
            # stays runner-owned and is mounted read-only.
            # F7-02: crash recovery first; anything not provably clean blocks new sandboxes (fail closed).
            blocked = _sweep_problem()
            if not blocked:
                inv_token, test_token = secrets.token_hex(16), secrets.token_hex(16)
                inv_uid, test_uid = _lease_ids([inv_token, test_token])
                for d in (base_root, test_root, home, tmp, inv_home, inv_tmp):
                    os.chmod(d, 0o700)
                for uid, dirs in ((inv_uid, (base_root, inv_home, inv_tmp)), (test_uid, (test_root, home, tmp))):
                    subprocess.run(["sudo", "-n", "chown", "-R", f"{uid}:{uid}", *map(str, dirs)],
                                   check=True, capture_output=True, text=True)
        else:
            blocked = None
        hide = _runner_paths(repo_root)
        try:
            if blocked:
                raise _SandboxBlocked(blocked)  # no candidate code runs; the result is UNKNOWN
            base_env = _trusted_test_env(test_root=base_root, home=inv_home, tmp=inv_tmp,
                                         run_id=run_id, repository=repository)
            inv_run = tte.run_pytest_with_oracle(
                _launch_prefix(require_sandbox, base_env, uid=inv_uid, cwd=base_root, hide=hide, timeout=300,
                               token=inv_token,
                               binds=[(base_root, True), (inv_home, True), (inv_tmp, True), (oracle_dir, False)]),
                python=sys.executable, cwd=base_root,
                env=base_env, oracle_dir=oracle_dir, extra_args=["--collect-only"], timeout=300)
            try:
                base_inventory = tte.collect_inventory(inv_run)
            except tte.TestEvidenceUnknown as exc:
                unknown_reasons.append(str(exc))
            test_env = _trusted_test_env(test_root=test_root, home=home, tmp=tmp,
                                         run_id=run_id, repository=repository)
            run = tte.run_pytest_with_oracle(
                _launch_prefix(require_sandbox, test_env, uid=test_uid, cwd=test_root, hide=hide, timeout=900,
                               token=test_token,
                               binds=[(test_root, True), (home, True), (tmp, True), (oracle_dir, False)]),
                python=sys.executable, cwd=test_root,
                env=test_env, oracle_dir=oracle_dir, junit_path=tmp / "junit.xml", timeout=900)
            for r_ in (inv_run, run):
                if r_.get("output_truncated"):
                    unknown_reasons.append("candidate output exceeded the bound and was truncated: UNKNOWN")
            completion = tte.evaluate_completion(
                records=run["records"], base_inventory=base_inventory, returncode=run["returncode"],
                timed_out=run["timed_out"], junit_xml=run["junit_xml"])
        except _SandboxBlocked as exc:
            unknown_reasons.append(f"sandbox not started: {exc}")
        finally:
            if require_sandbox:
                for token in _CGROUP_TOKENS:
                    _remove_cgroup(token, unknown_reasons)
                _CGROUP_TOKENS.clear()
                # Restore ownership so TemporaryDirectory can securely remove the tree.
                owner = f"{os.getuid()}:{os.getgid()}"
                subprocess.run(["sudo", "-n", "chown", "-R", owner, str(base_root),
                                str(test_root), str(home), str(tmp), str(inv_home), str(inv_tmp)],
                               check=True, capture_output=True, text=True)

    isolation = {
        "environment": "ALLOWLIST_ONLY",
        "source_checkout_git_metadata": "NOT_EXPOSED",
        "os_sandbox": "REQUIRED_AND_USED" if require_sandbox else "NOT_REQUIRED_FOR_LOCAL_TEST",
        "network": "DENIED" if require_sandbox else "NOT_ISOLATED",
        "uid": test_uid,
        "uid_allocation": "UNIQUE_PER_EXECUTION" if require_sandbox else "RUNNER_UID",
        "pid_namespace": "ISOLATED" if require_sandbox else "NOT_ISOLATED",
        "filesystem": ("PRIVATE_TMP_RUNNER_PATHS_HIDDEN_HOST_READ_ONLY" if require_sandbox
                       else "NOT_ISOLATED"),
        "kernel_keyrings": "SECCOMP_DENIED" if require_sandbox else "NOT_ISOLATED",
        "namespaces": list(run_isolation.NAMESPACES) if require_sandbox else [],
        "uid_lease": "ATOMIC_NEVER_REUSED" if require_sandbox else "NONE",
        "resource_limits": ({k: run_isolation.DEFAULT_LIMITS[k] for k in ("pids", "memory_bytes", "fsize_bytes")}
                            if require_sandbox else "NONE"),
        "runner_death": "CANDIDATE_TREE_KILLED" if require_sandbox else "NOT_ENFORCED",
        # F7: the completion oracle shares the candidate interpreter; never claim otherwise.
        "oracle_isolation": tte.ORACLE_ISOLATION_THIS_RUNNER,
    }
    if isolation["oracle_isolation"] != tte.ORACLE_ISOLATION_REQUIRED:
        unknown_reasons.append("completion oracle runs inside the candidate interpreter (F7): candidate "
                               "code can rewrite its records, so PASS cannot be attested")
    stdout, stderr = run["stdout"], run["stderr"]
    attestation = None
    status = "UNKNOWN"
    if not unknown_reasons and signer is not None and completion.get("status") == "COMPLETE":
        statement = tte.build_statement(
            repository=repository, run_id=run_id, base_sha=base, base_tree=base_tree,
            patch_digest=expected_patch, test_config_digest=test_config, base_inventory=base_inventory,
            environment={"runner": "aios-ci-trusted-test-runner/2", "python": sys.version.split()[0],
                         "platform": sys.platform, **isolation},
            completion=completion, stdout=stdout, stderr=stderr, junit_xml=run["junit_xml"],
            verdict_provenance=tte.VERDICT_PROVENANCE_CANDIDATE)
        attestation = signer.sign(statement)
        status = statement["status"]
    completion = dict(completion)
    completion["unknown_reasons"] = list(unknown_reasons)

    result = {
        "status": status, "run_id": run_id,
        "repository": repository, "base_sha": base,
        "patch_digest": expected_patch,
        "completion": completion,
        "isolation": isolation,
        "attestation": attestation,
        "evidence_refs": [f"test:0:{run['returncode']}"],
        "results": [{
            "command": list(tte.TRUSTED_TEST_COMMAND), "returncode": run["returncode"],
            "timed_out": run["timed_out"],
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            "stdout_tail": stdout[-4000:], "stderr_tail": stderr[-4000:],
        }],
    }
    result["digest"] = compute_test_evidence_digest(result)
    Path("repair-test-result.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps({"status": result["status"], "returncode": run["returncode"],
                      "completion": completion.get("status"), "patch_digest": expected_patch,
                      "isolation": result["isolation"]}))
    return 0


def _runner_paths(repo_root: Path) -> list[str]:
    """Runner-owned locations the candidate must not see (checkout, workspace, runner temp)."""
    out = []
    for p in (str(repo_root), os.environ.get("GITHUB_WORKSPACE"), os.environ.get("RUNNER_TEMP")):
        if p and os.path.isdir(p) and os.path.realpath(p) != "/" and os.path.realpath(p) not in out:
            out.append(os.path.realpath(p))
    return out


_CGROUP_TOKENS: list[str] = []


def _privileged_isolation(*args: str) -> subprocess.CompletedProcess:
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    return subprocess.run(prefix + [sys.executable, "-I", run_isolation.__file__, *args],
                          capture_output=True, text=True)


class _SandboxBlocked(SystemExit):
    pass


def _lease_ids(tokens: list[str]) -> list[int]:
    """One fresh, never-reused UID per execution token (root-owned registry, atomic). The helper of that
    execution consumes it at launch; a lease cannot be used by another execution or twice."""
    ids = []
    for token in tokens:
        p = _privileged_isolation("--lease", "1", token)
        if p.returncode != 0:
            raise SystemExit(f"cannot lease sandbox UIDs: {p.stderr.strip()[-300:]}")
        ids.extend(json.loads(p.stdout))
    if len(ids) != len(tokens) or len(set(ids)) != len(ids):
        raise SystemExit("UID lease returned an unexpected result")
    return ids


def _sweep_problem() -> str | None:
    """None only if every leftover run cgroup is provably clean or owned by a live run."""
    p = _privileged_isolation("--sweep-cgroups")
    try:
        res = json.loads(p.stdout)
        bad = {k: res[k] for k in ("leaked", "unreadable", "unverified") if res[k]}
    except (ValueError, KeyError, TypeError):
        return f"cgroup sweep produced no verifiable result (rc={p.returncode}): {p.stderr.strip()[-200:]}"
    if p.returncode != 0 or bad:
        return f"cgroup sweep is not clean (rc={p.returncode}): {bad}"
    return None


def _remove_cgroup(token: str, reasons: list[str]) -> None:
    p = _privileged_isolation("--remove-cgroup", token)
    if p.returncode != 0:
        reasons.append(f"sandbox cgroup {token} could not be removed: {p.stdout.strip()[-200:]}")


def _host_namespaces() -> dict[str, str]:
    return {ns: os.readlink(f"/proc/self/ns/{ns}") for ns in run_isolation.NAMESPACES}


def _launch_prefix(require_os_sandbox: bool, env: dict[str, str], *, uid: int = 0, cwd=None,
                   binds=(), hide=(), timeout: float = 900, limits=None, token: str | None = None) -> list[str]:
    if not require_os_sandbox:
        return []
    # The trusted-test process receives a dedicated UID, a PID, network and mount namespace with a
    # private /tmp, /var/tmp, /dev/shm and /run, only its own directories writable, the runner's
    # checkout and temp hidden, the rest of the host read-only and kernel keyrings denied
    # (core/run_isolation.py). Missing sudo/unshare/setpriv/namespace support is a hard failure.
    for b, _ in binds:
        for h in hide:
            if os.path.realpath(str(b)) == h or os.path.realpath(str(b)).startswith(h + "/"):
                raise SystemExit(f"sandbox directory {b} lies inside hidden runner path {h}")
    if not token:
        raise SystemExit("sandbox execution requires the token its UID was leased to")
    _CGROUP_TOKENS.append(token)
    cfg = {"cwd": str(cwd), "hide": list(hide), "uid": int(uid), "timeout": float(timeout),
           "cgroup_token": token, "host_namespaces": _host_namespaces(), "limits": dict(limits or {}),
           "binds": [{"path": os.path.realpath(str(b)), "writable": bool(w)} for b, w in binds]}
    # F7-02: every namespace (IPC and UTS included) is private; the helper stays PID 1, drops the
    # candidate to ``uid`` itself, verifies it from outside, enforces cgroup pid/memory limits and kills
    # the whole tree when the runner disappears (see core/run_isolation.py).
    return [
        "sudo", "-n", "env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"HOME={env['HOME']}",
        "unshare", "--mount", "--net", "--pid", "--ipc", "--uts", "--mount-proc", "--fork",
        sys.executable, "-I", run_isolation.__file__, json.dumps(cfg, sort_keys=True), "--",
    ]


def _load_runner_signer(reasons: list[str]):
    path = os.environ.get(tte.TEST_RUNNER_KEY_PATH_ENV)
    if not path:
        reasons.append("no trusted test-runner signing key configured; evidence cannot be attested")
        return None
    try:
        info = os.lstat(path)
    except OSError as exc:
        reasons.append(f"test-runner signing key unavailable: {exc}")
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid == 65534
            or info.st_uid != os.geteuid()):
        reasons.append("test-runner signing key must be a private file owned by the runner UID")
        return None
    try:
        return tte.TestRunnerSigner.from_pem_file(path)
    except (OSError, ValueError) as exc:
        reasons.append(f"test-runner signing key is unusable: {type(exc).__name__}")
        return None


def _test_config_digest(base_root: Path) -> str:
    entries = []
    for path in sorted(base_root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(base_root).as_posix()
            if tte.is_protected_test_path(rel):
                entries.append([rel, hashlib.sha256(path.read_bytes()).hexdigest()])
    body = {"files": entries, "command": list(tte.TRUSTED_TEST_COMMAND), "oracle": tte.PLUGIN_SHA256}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
