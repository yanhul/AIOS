"""Trusted bounded repair execution worker."""
from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from dataclasses import dataclass, replace
from pathlib import Path
from core.git_boundary import dirty_paths
from core.process_env import child_process_environment, run_git
from core.worker_containment import (ContainmentError, ContainmentLimits, ContainmentUnavailable,
                                     run_contained, sha256_bytes)
from typing import Mapping, Protocol, Sequence


class RepairWorkerError(RuntimeError):
    pass


class WorkerContainmentError(RepairWorkerError):
    """Test commands could not be contained, or their cleanup could not be verified."""


class WorkerCancelled(RepairWorkerError):
    """test() was cancelled; the process tree was terminated and cleanup verified."""


@dataclass(frozen=True)
class ProposedFile:
    path: str
    content: str


@dataclass(frozen=True)
class RepairProposal:
    root_cause: str
    proposed_fix: str
    files: tuple[ProposedFile, ...]
    regression_tests: tuple[str, ...] = ()


@dataclass(frozen=True)
class WorkerEvidence:
    action: str
    status: str
    evidence_refs: tuple[str, ...]
    details: Mapping[str, object]


class PatchAuthority(Protocol):
    def authorize_patch(self, *, base_sha: str, paths: tuple[str, ...]) -> str: ...


class RepairProposer(Protocol):
    def propose(self, *, failure: Mapping[str, object], repository_snapshot: str) -> RepairProposal: ...


class AgentRepairWorker:
    """Apply bounded proposals and run only pre-authorized tests.

    The model supplies data only. It never supplies shell commands, authority,
    control-plane files, or terminal PASS. After the first patch, subsequent
    patches may operate on the worker's own dirty working tree; unrelated dirty
    paths are rejected.
    """

    _DENIED_PREFIXES = (".git/", ".github/workflows/", ".aios/", "secrets/", "tests/", "test/")
    _DENIED_FILES = frozenset({
        ".env", ".env.local", ".env.production", "credentials.json",
        "conftest.py", "pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg",
        "noxfile.py", "sitecustomize.py", "usercustomize.py", "pytest_plugins.py", ".coveragerc",
    })

    def __init__(
        self,
        repository_root: str | os.PathLike[str],
        authority: PatchAuthority,
        *,
        allowed_test_commands: Sequence[Sequence[str]] = (),
        timeout_seconds: int = 900,
        aios_dir: str | os.PathLike[str] | None = None,
        contract_id: str | None = None,
        permit_id: str | None = None,
        actor: str | None = None,
        durable_runtime=None,
        provider_keyring=None,
        containment_limits: ContainmentLimits | None = None,
        allow_test_network: bool = False,
    ) -> None:
        self.root = Path(repository_root).resolve()
        self.authority = authority
        self.allowed_test_commands = tuple(tuple(c) for c in allowed_test_commands)
        self.timeout_seconds = timeout_seconds
        self.aios_dir = str(aios_dir) if aios_dir is not None else None
        self.contract_id = contract_id
        self.permit_id = permit_id
        self.actor = actor
        self.durable_runtime = durable_runtime
        self.provider_keyring = provider_keyring
        self._owned_dirty_paths: set[str] = set()
        self._cancel = threading.Event()
        self.allow_test_network = bool(allow_test_network)
        self.containment_limits = replace(containment_limits or ContainmentLimits(),
                                          wall_seconds=float(timeout_seconds)) if timeout_seconds > 0 else None
        if not self.root.is_dir():
            raise RepairWorkerError(f"repository root does not exist: {self.root}")
        if timeout_seconds <= 0:
            raise RepairWorkerError("timeout_seconds must be positive")

    @staticmethod
    def _sha256_text(content: str) -> str:
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def _safe_path(self, raw: str) -> Path:
        if not isinstance(raw, str) or not raw.strip():
            raise RepairWorkerError("patch path must be a non-empty string")
        if "\x00" in raw:
            raise RepairWorkerError("patch path contains NUL")
        path = raw.replace("\\", "/")
        normalized = Path(path)
        if path.startswith("/") or path.startswith("../") or "/../" in path:
            raise RepairWorkerError(f"patch path escapes repository: {raw!r}")
        if normalized.is_absolute() or ".." in normalized.parts:
            raise RepairWorkerError(f"patch path escapes repository: {raw!r}")
        parts = tuple(part.lower() for part in normalized.parts)
        name = normalized.name.lower()
        test_code = ("tests" in parts or "test" in parts or name.startswith("test_")
                     or name.endswith("_test.py"))
        if test_code or name in self._DENIED_FILES or any(
            path == prefix.rstrip("/") or path.startswith(prefix) for prefix in self._DENIED_PREFIXES
        ):
            raise RepairWorkerError(f"patch path is protected: {raw!r}")
        target = (self.root / normalized).resolve()
        try:
            target.relative_to(self.root)
        except ValueError as exc:
            raise RepairWorkerError(f"patch path escapes repository: {raw!r}") from exc
        if target.exists() and target.is_symlink():
            raise RepairWorkerError(f"refusing to overwrite symlink: {raw!r}")
        return target

    def _git(self, *args: str) -> str:
        proc = run_git(list(args), cwd=self.root, caller="core.agent_repair_worker.git", text=True,
                       capture_output=True, timeout=self.timeout_seconds, check=False)
        if proc.returncode:
            raise RepairWorkerError(f"git command failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout.strip()

    def _require_base(self, base_sha: str, *, allowed_dirty_paths: frozenset[str] = frozenset()) -> None:
        if not isinstance(base_sha, str) or len(base_sha) != 40:
            raise RepairWorkerError("base_sha must be a 40-character commit SHA")
        if self._git("rev-parse", "HEAD") != base_sha:
            raise RepairWorkerError("stale repair base")
        # Verified-object comparison with the base tree (GIT-INTERP-02): no candidate index flags,
        # ignore files, attributes or eol settings are trusted.
        dirty = set(dirty_paths(self.root, base_sha, caller="core.agent_repair_worker.git"))
        if dirty and not dirty.issubset(allowed_dirty_paths):
            unexpected = sorted(dirty - allowed_dirty_paths)
            raise RepairWorkerError(
                "repository contains unowned dirty paths: " + ", ".join(unexpected)
            )

    def _atomic_write(self, target: Path, content: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.repair-", dir=target.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, target)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def apply(
        self, *, base_sha: str, files: Sequence[ProposedFile],
        allowed_dirty_paths: frozenset[str] = frozenset(),
    ) -> WorkerEvidence:
        owned = frozenset(set(allowed_dirty_paths) | self._owned_dirty_paths)
        self._require_base(base_sha, allowed_dirty_paths=owned)
        if not files:
            raise RepairWorkerError("repair proposal contains no files")
        proposed = tuple(files)
        paths = tuple(item.path for item in proposed)
        if len(set(paths)) != len(paths):
            raise RepairWorkerError("repair proposal contains duplicate paths")
        targets = tuple(self._safe_path(path) for path in paths)
        permit_id = self.authority.authorize_patch(base_sha=base_sha, paths=paths)
        if not isinstance(permit_id, str) or not permit_id.strip():
            raise RepairWorkerError("authority returned no permit")
        changed = []
        for item, target in zip(proposed, targets):
            if not isinstance(item.content, str):
                raise RepairWorkerError(f"patch content must be text: {item.path!r}")
            self._atomic_write(target, item.content)
            changed.append({"path": item.path, "content_sha256": self._sha256_text(item.content)})
        return WorkerEvidence("APPLY_PATCH", "APPLIED",
                              (f"repair:base:{base_sha}", f"repair:permit:{permit_id}"),
                              {"paths": changed, "permit_id": permit_id})

    def apply_via_aios(
        self, *, base_sha: str, files: Sequence[ProposedFile],
        logical_operation_id: str, allowed_dirty_paths: frozenset[str] = frozenset(),
    ) -> Mapping[str, object]:
        """Perform one repository mutation through the AIOS runtime boundary."""
        if not all((self.aios_dir, self.contract_id, self.permit_id, self.actor)):
            raise RepairWorkerError("AIOS mutation context is not configured")
        owned = frozenset(set(allowed_dirty_paths) | self._owned_dirty_paths)
        self._require_base(base_sha, allowed_dirty_paths=owned)
        if not files:
            raise RepairWorkerError("repair proposal contains no files")
        proposed = tuple(files)
        paths = tuple(item.path for item in proposed)
        if len(set(paths)) != len(paths):
            raise RepairWorkerError("repair proposal contains duplicate paths")
        for item in proposed:
            self._safe_path(item.path)
            if not isinstance(item.content, str):
                raise RepairWorkerError(f"patch content must be text: {item.path!r}")

        from .repository_patch_adapter import apply_via_aios

        try:
            result = apply_via_aios(
                aios_dir=self.aios_dir,
                contract_id=self.contract_id,
                permit_id=self.permit_id,
                logical_operation_id=logical_operation_id,
                actor=self.actor,
                repository_root=self.root,
                files=proposed,
                base_sha=base_sha,
                durable_runtime=self.durable_runtime,
                allowed_dirty_paths=owned,
                provider_keyring=self.provider_keyring,
            )
        except Exception as exc:
            raise RepairWorkerError(
                f"AIOS mutation failed: {type(exc).__name__}: {exc}"
            ) from exc
        self._owned_dirty_paths.update(paths)
        return result

    def test(self, commands: Sequence[Sequence[str]] | None = None) -> WorkerEvidence:
        selected = tuple(tuple(c) for c in (commands or self.allowed_test_commands))
        if not selected:
            raise RepairWorkerError("no trusted test command configured")
        for command in selected:
            if not command or any(not isinstance(arg, str) for arg in command):
                raise RepairWorkerError("invalid trusted test command")
            if command not in self.allowed_test_commands:
                raise RepairWorkerError("test command is not in the trusted worker allowlist")
        # Environment allowlist: do not copy runner, authority, provider, SCM or
        # deployment credentials into repository-controlled test subprocesses.
        # Default-deny policy: toolchain locations are inherited by policy; Git hardening and
        # credential exclusion are applied by core.process_env (no caller can override them).
        # HOME/TMPDIR are replaced by the sandbox's bounded scratch tmpfs.
        placeholder = "/nonexistent/aios-worker-test-home-"
        test_env = child_process_environment({
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": placeholder,
            "TMPDIR": placeholder,
            "TEMP": placeholder,
            "TMP": placeholder,
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
            "CI": "true",
            "PYTHONDONTWRITEBYTECODE": "1",
        }, caller="core.agent_repair_worker.tests")
        # PROC-TREE-01: each command runs in its own user+PID+mount+net namespaces, a private
        # filesystem root and a mandatory memory/pids/cpu cgroup; test() returns only after the
        # whole tree is gone and cleanup is verified. Worktree writes are discarded.
        results = []
        try:
            return self._run_contained_tests(selected, test_env, results)
        finally:
            self._cancel.clear()

    def _run_contained_tests(self, selected, test_env, results) -> WorkerEvidence:
        for command in selected:
            try:
                run = run_contained(command, cwd=self.root, env=test_env, limits=self.containment_limits,
                                    cancel_event=self._cancel, allow_network=self.allow_test_network)
            except ContainmentUnavailable as exc:
                raise WorkerContainmentError(f"test sandbox unavailable; command not run: {exc}") from exc
            except ContainmentError as exc:
                raise WorkerContainmentError(f"test process cleanup not verified: {exc}") from exc
            stdout = run.stdout.decode("utf-8", "replace")
            stderr = run.stderr.decode("utf-8", "replace")
            outcome = ("cancelled" if run.cancelled else "timeout" if run.timed_out else
                       f"{run.output_limit}_limit" if run.output_limit else
                       "memory_limit_oom_kill" if run.oom_killed else str(run.returncode))
            results.append({"command": list(command), "returncode": run.returncode, "outcome": outcome,
                            "stdout_sha256": sha256_bytes(run.stdout),
                            "stderr_sha256": sha256_bytes(run.stderr),
                            "stdout_tail": stdout[-4000:], "stderr_tail": stderr[-4000:],
                            "output_truncated": run.output_limit is not None,
                            "containment": {k: run.report.get(k) for k in
                                            ("mechanism", "enforcement", "cgroup", "cgroup_limits_readback",
                                             "cgroup_stats", "workspace", "limits", "terminated_by",
                                             "cleanup", "elapsed_seconds")}})
            if run.cancelled:
                raise WorkerCancelled("test() cancelled; process tree terminated and cleanup verified")
            if run.terminated_early or run.returncode:
                return WorkerEvidence("TEST", "FAIL", tuple(f"test:{j}:{r['outcome']}" for j, r in enumerate(results)),
                                      {"results": results})
        return WorkerEvidence("TEST", "PASS", tuple(f"test:{j}:{r['returncode']}" for j, r in enumerate(results)),
                              {"results": results})

    def cancel(self) -> None:
        """Cancel a running test(): the sandboxed process tree is killed and cleanup verified."""
        self._cancel.set()

    def repair(self, *, base_sha: str, failure: Mapping[str, object],
               repository_snapshot: str, proposer: RepairProposer,
               test_commands: Sequence[Sequence[str]] | None = None):
        proposal = proposer.propose(failure=failure, repository_snapshot=repository_snapshot)
        if not proposal.root_cause or not proposal.proposed_fix:
            raise RepairWorkerError("proposal lacks diagnosis/fix")
        applied = self.apply(base_sha=base_sha, files=proposal.files)
        tested = self.test(test_commands)
        return proposal, applied, tested


__all__ = ["AgentRepairWorker", "PatchAuthority", "ProposedFile", "RepairProposal",
           "RepairWorkerError", "RepairProposer", "WorkerCancelled", "WorkerContainmentError",
           "WorkerEvidence"]
