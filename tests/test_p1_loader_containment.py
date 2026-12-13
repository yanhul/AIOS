"""Regression tests for P1 canonical path containment and loader hardening."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core import governed_memory, repo_paths
from core.policy_registry import persist_policy, resolve_policy


def test_repo_paths_rejects_traversal_absolute_and_protected(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "core").mkdir()
    (root / "core" / "ok.py").write_text("x = 1\n", encoding="utf-8")

    resolved = repo_paths.resolve_contained_path(root, "core/ok.py")
    assert resolved == (root / "core" / "ok.py").resolve()

    for bad in ("../outside.py", "core/../../outside.py", "/etc/passwd", "\\windows\\win.ini", "C:evil.py", "a\x00b"):
        with pytest.raises(ValueError):
            repo_paths.resolve_contained_path(root, bad)

    for protected in (
        ".git/config",
        ".github/workflows/ci.yml",
        ".aios/state.json",
        "secrets/key.pem",
        "tests/test_evil.py",
        "core/test_helper.py",
        "core/helper_test.py",
        "conftest.py",
        ".env",
        ".env.production",
        "pyproject.toml",
    ):
        with pytest.raises(ValueError, match="protected"):
            repo_paths.resolve_contained_path(root, protected, reject_protected=True)


def test_repo_paths_rejects_symlink_escape(tmp_path: Path):
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks unavailable")
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"ok": true}', encoding="utf-8")
    link = root / "escape.json"
    try:
        os.symlink(outside, link)
    except OSError:
        pytest.skip("symlink creation not permitted")

    with pytest.raises(ValueError, match="symlink"):
        repo_paths.resolve_contained_path(root, "escape.json", reject_protected=False)
    with pytest.raises(ValueError):
        repo_paths.load_verified_json(root, "escape.json")


def test_validate_single_component_id():
    assert repo_paths.validate_single_component_id("EF-123_abc.v1") == "EF-123_abc.v1"
    for bad in ("", ".", "..", "../x", "a/b", "a\\b", "a..b", "a\x00b", "bad id"):
        with pytest.raises(ValueError):
            repo_paths.validate_single_component_id(bad, label="id")


def test_policy_registry_rejects_symlink_and_allows_valid(tmp_path: Path):
    digest = persist_policy(str(tmp_path), {"policy_type": "GOVERNING_POLICY", "name": "p1-test"})
    resolved = resolve_policy(str(tmp_path), digest)
    assert resolved["name"] == "p1-test"

    if hasattr(os, "symlink"):
        outside = tmp_path / "outside_policy.json"
        outside.write_text('{"policy_type": "GOVERNING_POLICY"}', encoding="utf-8")
        bad_digest = "sha256:" + ("a" * 64)
        pol_dir = tmp_path / "policies"
        pol_dir.mkdir(exist_ok=True)
        try:
            os.symlink(outside, pol_dir / (("a" * 64) + ".json"))
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(Exception):
            resolve_policy(str(tmp_path), bad_digest)


def test_governed_memory_rejects_traversal_decision_id(tmp_path: Path):
    for bad in ("../evil", "sub/evil", "..", "a..b"):
        with pytest.raises(ValueError, match="decision_id"):
            governed_memory.validate_single_component_id(bad, label="decision_id")

    if hasattr(os, "symlink"):
        dec_dir = tmp_path / "decisions"
        dec_dir.mkdir(exist_ok=True)
        outside = tmp_path / "outside_decision.json"
        outside.write_text('{"entity_type": "DECISION"}', encoding="utf-8")
        try:
            os.symlink(outside, dec_dir / "DEC-1.json")
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(ValueError, match="symlink"):
            governed_memory.load_verified_json(str(tmp_path), os.path.join("decisions", "DEC-1.json"))


def test_agent_repair_worker_and_repository_patch_adapter_containment(tmp_path: Path):
    from core import agent_repair_worker, repository_patch_adapter

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "core").mkdir()
    (repo / "core" / "mod.py").write_text("x = 1\n", encoding="utf-8")

    worker = agent_repair_worker.AgentRepairWorker(repo, authority=object())
    assert worker._safe_path("core/mod.py") == (repo / "core" / "mod.py").resolve()
    assert repository_patch_adapter._safe_repo_path(repo, "core/mod.py") == (repo / "core" / "mod.py").resolve()

    for bad in ("../secret.txt", "/etc/passwd", ".github/workflows/x.yml", "tests/test_x.py", ".env"):
        with pytest.raises(agent_repair_worker.RepairWorkerError):
            worker._safe_path(bad)
        with pytest.raises(ValueError):
            repository_patch_adapter._safe_repo_path(repo, bad)


def test_ci_repair_run_trusted_tests_containment(tmp_path: Path):
    from scripts import ci_repair_run_trusted_tests as runner

    test_root = tmp_path / "trusted_repo"
    test_root.mkdir()
    (test_root / "core").mkdir()
    (test_root / "core" / "ok.py").write_text("x = 1\n", encoding="utf-8")

    assert runner.resolve_contained_path(test_root, "core/ok.py", reject_protected=True) == (test_root / "core" / "ok.py").resolve()
    for bad in ("../escape.py", ".github/workflows/ci.yml", "tests/test_x.py", ".env"):
        with pytest.raises(ValueError):
            runner.resolve_contained_path(test_root, bad, reject_protected=True)


def test_gateway_effect_adapter_rejects_traversal_and_symlink(tmp_path: Path):
    from core import gateway_effect_adapter as gea

    with pytest.raises(ValueError, match="effect_id"):
        gea._load_persisted_effect(str(tmp_path), "../secret")

    if hasattr(os, "symlink"):
        effects_dir = tmp_path / "effects"
        effects_dir.mkdir(exist_ok=True)
        outside = tmp_path / "outside_effect.json"
        outside.write_text(json.dumps({"effect_id": "EF-1"}), encoding="utf-8")
        try:
            os.symlink(outside, effects_dir / "EF-1.json")
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(ValueError, match="symlink"):
            gea._load_persisted_effect(str(tmp_path), "EF-1")


def test_repo_paths_rejects_intermediate_directory_static_symlink_escape(tmp_path: Path):
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks unavailable")
    root = tmp_path / "repo"
    root.mkdir()
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "secret.json").write_text('{"secret": true}', encoding="utf-8")
    try:
        os.symlink(outside_dir, root / "sub")
    except OSError:
        pytest.skip("symlink creation not permitted")

    with pytest.raises(ValueError, match="symlink"):
        repo_paths.load_verified_json(root, "sub/secret.json")
    with pytest.raises(ValueError, match="symlink"):
        repo_paths.write_verified_text(root, "sub/pwn.txt", "nope", reject_protected=False)
    assert not (outside_dir / "pwn.txt").exists()


def test_repo_paths_rejects_intermediate_directory_symlink_swap_race(tmp_path: Path, monkeypatch):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink race test requires POSIX")
    import shutil
    import threading

    root = tmp_path / "repo"
    root.mkdir()
    sub = root / "sub"
    sub.mkdir()
    (sub / "data.json").write_text('{"inside": true}', encoding="utf-8")

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "data.json").write_text('{"outside": true}', encoding="utf-8")

    root_opened = threading.Event()
    swap_done = threading.Event()
    real_traverse = repo_paths._traverse_dir_fds

    def sync_traverse(root_fd: int, root_real: str, dir_parts: tuple[str, ...], *, create: bool = False) -> int:
        root_opened.set()
        assert swap_done.wait(timeout=5.0), "race test attacker thread timed out"
        return real_traverse(root_fd, root_real, dir_parts, create=create)

    def attacker() -> None:
        assert root_opened.wait(timeout=5.0), "loader did not reach traversal sync point"
        shutil.rmtree(sub)
        os.symlink(outside_dir, sub)
        swap_done.set()

    monkeypatch.setattr(repo_paths, "_traverse_dir_fds", sync_traverse)
    t = threading.Thread(target=attacker, daemon=True)
    t.start()
    try:
        with pytest.raises(ValueError, match="symlink"):
            repo_paths.load_verified_json(root, "sub/data.json")
    finally:
        t.join(timeout=5.0)

    # Also verify write_verified_text fails closed under the same deterministic race
    shutil.rmtree(sub) if not sub.is_symlink() else sub.unlink()
    sub.mkdir()
    root_opened.clear()
    swap_done.clear()

    t2 = threading.Thread(target=attacker, daemon=True)
    t2.start()
    try:
        with pytest.raises(ValueError, match="symlink"):
            repo_paths.write_verified_text(root, "sub/out.txt", "attack", reject_protected=False)
    finally:
        t2.join(timeout=5.0)
    assert not (outside_dir / "out.txt").exists()


def test_repo_paths_rejects_fifo_and_directory_as_final_file(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    subdir = root / "adir.json"
    subdir.mkdir()

    with pytest.raises(ValueError, match="not a regular file"):
        fd = repo_paths.open_verified_readonly(root, "adir.json")
        os.close(fd)
    with pytest.raises(ValueError, match="not a regular file"):
        repo_paths.load_verified_json(root, "adir.json")
    with pytest.raises(ValueError, match="not a regular file"):
        repo_paths.write_verified_text(root, "adir.json", "text", reject_protected=False)

    if hasattr(os, "mkfifo"):
        fifo_path = root / "pipe.json"
        try:
            os.mkfifo(fifo_path)
        except OSError:
            pytest.skip("mkfifo not permitted")
        with pytest.raises(ValueError, match="not a regular file"):
            fd = repo_paths.open_verified_readonly(root, "pipe.json")
            os.close(fd)
        with pytest.raises(ValueError, match="not a regular file"):
            repo_paths.load_verified_json(root, "pipe.json")


def test_repo_paths_fails_closed_when_descriptor_verification_unavailable_or_failed(tmp_path: Path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.json").write_text('{"ok": true}', encoding="utf-8")

    # Case 1: /proc/self/fd unavailable -> os.readlink fails
    if os.name != "nt":
        monkeypatch.setattr(repo_paths.os, "readlink", lambda _p: (_ for _ in ()).throw(FileNotFoundError(_p)))
        with pytest.raises(ValueError, match="cannot verify opened descriptor path"):
            repo_paths.load_verified_json(root, "ok.json")
        with pytest.raises(ValueError, match="cannot verify opened descriptor path"):
            repo_paths.write_verified_text(root, "new.txt", "x", reject_protected=False)

    # Case 2: descriptor resolves outside trusted root
    outside = tmp_path / "outside.json"
    outside.write_text('{"outside": true}', encoding="utf-8")
    monkeypatch.setattr(repo_paths, "_opened_file_path", lambda _fd: str(outside))
    with pytest.raises(ValueError, match="escapes trusted root"):
        fd = repo_paths.open_verified_readonly(root, "ok.json")
        os.close(fd)


def test_repo_paths_valid_in_boundary_read_and_write(tmp_path: Path):
    if os.name == "nt":
        pytest.skip("POSIX write_verified_text test")
    root = tmp_path / "repo"
    root.mkdir()

    written = repo_paths.write_verified_text(root, "core/sub/mod.json", '{"v": 1}\n', reject_protected=True)
    assert written == (root / "core" / "sub" / "mod.json").resolve()
    assert repo_paths.path_exists_contained(root, "core/sub/mod.json", reject_protected=True) is True
    assert repo_paths.path_exists_contained(root, "core/sub/missing.json", reject_protected=True) is False
    assert repo_paths.load_verified_json(root, "core/sub/mod.json") == {"v": 1}

    # Atomic overwrite
    repo_paths.write_verified_text(root, "core/sub/mod.json", '{"v": 2}\n', reject_protected=True)
    assert repo_paths.load_verified_json(root, "core/sub/mod.json") == {"v": 2}


def test_policy_registry_missing_policy_exact_exception_and_cause(tmp_path: Path):
    missing_digest = "sha256:" + ("0" * 64)
    with pytest.raises(ValueError) as exc_info:
        resolve_policy(str(tmp_path), missing_digest)
    assert exc_info.value.args == ("governing policy artifact not found",)
    assert str(exc_info.value) == "governing policy artifact not found"
    assert isinstance(exc_info.value.__cause__, FileNotFoundError)


def test_repo_paths_no_pathname_fallback_after_secure_open_failure(tmp_path: Path, monkeypatch):
    import builtins

    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.json").write_text('{"ok": true}', encoding="utf-8")

    fallback_calls: list[tuple[str, tuple]] = []
    real_builtin_open = builtins.open

    def spy_builtin_open(file, *args, **kwargs):
        if "ok.json" in str(file) or "new.txt" in str(file):
            fallback_calls.append(("builtins.open", (str(file),)))
        return real_builtin_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_builtin_open)
    monkeypatch.setattr(
        repo_paths,
        "_require_posix_dirfd_primitives",
        lambda: (_ for _ in ()).throw(ValueError("O_NOFOLLOW unavailable")),
    )

    with pytest.raises(ValueError, match="O_NOFOLLOW unavailable"):
        repo_paths.load_verified_json(root, "ok.json")
    with pytest.raises(ValueError, match="O_NOFOLLOW unavailable"):
        fd = repo_paths.open_verified_readonly(root, "ok.json")
        os.close(fd)
    with pytest.raises(ValueError, match="O_NOFOLLOW unavailable"):
        repo_paths.write_verified_text(root, "new.txt", "hello", reject_protected=False)

    assert fallback_calls == []


def test_mutation_commit_batch_rejects_symlink_swap_race(tmp_path: Path, monkeypatch):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink race test requires POSIX")
    import shutil
    import threading
    from core import mutation

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    outside_dir = tmp_path / "outside_decisions"
    outside_dir.mkdir()

    precondition_entered = threading.Event()
    swap_done = threading.Event()

    def sync_precondition(_aios_dir: str) -> None:
        precondition_entered.set()
        assert swap_done.wait(timeout=5.0), "race test attacker thread timed out"

    def attacker() -> None:
        assert precondition_entered.wait(timeout=5.0), "commit_batch did not reach precondition"
        dec_dir = aios_dir / "decisions"
        shutil.rmtree(dec_dir)
        os.symlink(outside_dir, dec_dir)
        swap_done.set()

    t = threading.Thread(target=attacker, daemon=True)
    t.start()
    try:
        with pytest.raises(ValueError, match="symlink"):
            mutation.commit_batch(
                str(aios_dir),
                [("decisions/DEC-RACE.json", {"entity_id": "DEC-RACE"})],
                precondition=sync_precondition,
            )
    finally:
        t.join(timeout=5.0)
    assert not (outside_dir / "DEC-RACE.json").exists()


def test_mutation_recover_pending_rejects_symlink_swap_race(tmp_path: Path, monkeypatch):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink race test requires POSIX")
    import shutil
    import threading
    from core import mutation

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    outside_dir = tmp_path / "outside_recover"
    outside_dir.mkdir()

    # Stage a pending journaled batch without committing the final replace
    batch_dir = aios_dir / ".staging" / "batch-race001"
    batch_dir.mkdir(parents=True)
    payload = (mutation.canonical_json({"entity_id": "DEC-REC"}) + "\n").encode("utf-8")
    tmp_file = batch_dir / "staged.tmp"
    tmp_file.write_bytes(payload)
    journal = {
        "batch_id": "race001",
        "ops": [
            {
                "tmp": str(tmp_file),
                "dest": str(aios_dir / "decisions" / "DEC-REC.json"),
                "rel_dest": "decisions/DEC-REC.json",
                "digest": mutation._digest_bytes(payload),
            }
        ],
    }
    (batch_dir / "journal.json").write_text(mutation.canonical_json(journal), encoding="utf-8")

    traversal_entered = threading.Event()
    swap_done = threading.Event()
    real_traverse = mutation._traverse_dir_fds

    def sync_traverse(root_fd: int, root_real: str, dir_parts: tuple[str, ...], *, create: bool = False) -> int:
        if dir_parts == ("decisions",):
            traversal_entered.set()
            assert swap_done.wait(timeout=5.0), "race test attacker thread timed out"
        return real_traverse(root_fd, root_real, dir_parts, create=create)

    def attacker() -> None:
        assert traversal_entered.wait(timeout=5.0), "recover_pending did not reach dest traversal"
        dec_dir = aios_dir / "decisions"
        shutil.rmtree(dec_dir)
        os.symlink(outside_dir, dec_dir)
        swap_done.set()

    monkeypatch.setattr(mutation, "_traverse_dir_fds", sync_traverse)
    t = threading.Thread(target=attacker, daemon=True)
    t.start()
    try:
        with pytest.raises(ValueError, match="symlink"):
            mutation.recover_pending(str(aios_dir))
    finally:
        t.join(timeout=5.0)
    assert not (outside_dir / "DEC-REC.json").exists()


def test_mutation_load_existing_and_require_committed_event_reject_symlinks(tmp_path: Path):
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks unavailable")
    from core import mutation

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    outside = tmp_path / "outside.json"
    outside.write_text('{"entity_type": "DECISION", "entity_id": "D-1"}', encoding="utf-8")

    try:
        os.symlink(outside, aios_dir / "decisions" / "D-1.json")
    except OSError:
        pytest.skip("symlink creation not permitted")

    with pytest.raises(ValueError, match="symlink"):
        mutation._load_existing(str(aios_dir), "decisions/D-1.json")

    ev_link = aios_dir / "events" / "EVT-20260101T000000Z-fake.json"
    os.symlink(outside, ev_link)
    entity = {
        "entity_type": "DECISION",
        "entity_id": "D-1",
        "status": "open",
        "statement": "test",
        "source_file": "reg.md",
        "source_line": 1,
        "snapshot_id": "snap-1",
    }
    with pytest.raises(ValueError, match="symlink"):
        mutation._require_committed_event(str(aios_dir), entity)


def test_persist_policy_json_null_sentinel_and_symlink_swap_race(tmp_path: Path, monkeypatch):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink race test requires POSIX")
    import shutil
    import threading
    from core import mutation, policy_registry

    policy = {"policy_type": policy_registry.POLICY_TYPE, "name": "null-sentinel-test"}
    digest = policy_registry.policy_digest(policy)
    hex_id = digest.split(":", 1)[1]

    # Case 1: Pre-existing JSON null artifact must NOT be treated as missing
    aios_null = tmp_path / "aios_null"
    pol_dir = aios_null / "policies"
    pol_dir.mkdir(parents=True)
    (pol_dir / f"{hex_id}.json").write_text("null\n", encoding="utf-8")

    with pytest.raises(ValueError, match="existing policy identity has different content"):
        policy_registry.persist_policy(str(aios_null), policy)

    # Case 2: Symlink swap between persist_policy containment check and commit_batch
    aios_race = tmp_path / "aios_race"
    (aios_race / "policies").mkdir(parents=True)
    outside_dir = tmp_path / "outside_policies"
    outside_dir.mkdir()

    commit_entered = threading.Event()
    swap_done = threading.Event()
    real_commit_batch = policy_registry.commit_batch

    def sync_commit_batch(aios_dir: str, payloads, precondition=None):
        commit_entered.set()
        assert swap_done.wait(timeout=5.0), "race test attacker thread timed out"
        return real_commit_batch(aios_dir, payloads, precondition=precondition)

    def attacker() -> None:
        assert commit_entered.wait(timeout=5.0), "persist_policy did not reach commit_batch"
        pdir = aios_race / "policies"
        shutil.rmtree(pdir)
        os.symlink(outside_dir, pdir)
        swap_done.set()

    monkeypatch.setattr(policy_registry, "commit_batch", sync_commit_batch)
    t = threading.Thread(target=attacker, daemon=True)
    t.start()
    try:
        with pytest.raises(ValueError, match="symlink"):
            policy_registry.persist_policy(str(aios_race), policy)
    finally:
        t.join(timeout=5.0)
    assert not (outside_dir / f"{hex_id}.json").exists()


def test_verification_rejects_symlinked_stores(tmp_path: Path):
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks unavailable")
    from core import mutation, verification

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    outside_dir = tmp_path / "outside_verif"
    outside_dir.mkdir()

    vdir = aios_dir / "verifications"
    if vdir.exists():
        vdir.rmdir()
    os.symlink(outside_dir, vdir)

    with pytest.raises(ValueError, match="symlink"):
        verification.apply_verification(
            str(aios_dir),
            "DECISION",
            "D-1",
            [],
            "tester",
        )
    assert list(outside_dir.iterdir()) == []


def test_mutation_lock_and_root_init_reject_symlinked_ancestor_and_root(tmp_path: Path):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink test requires POSIX")
    from core import mutation

    outside_parent = tmp_path / "outside_parent"
    outside_parent.mkdir()
    linked_parent = tmp_path / "linked_parent"
    try:
        os.symlink(outside_parent, linked_parent)
    except OSError:
        pytest.skip("symlink creation not permitted")

    # A trusted workspace may be reached through a legitimate symlinked
    # ancestor. Resolve that parent once, while retaining no-follow checks
    # for the AIOS root and all descendants.
    aios_via_link = linked_parent / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_via_link))
    assert (outside_parent / ".aios" / "events").is_dir()
    with mutation._MutationLock(str(aios_via_link)):
        pass
    mutation.commit_batch(
        str(aios_via_link),
        [("decisions/DEC-ANCESTOR.json", {"entity_id": "DEC-ANCESTOR"})],
    )
    mutation.recover_pending(str(aios_via_link))
    assert (outside_parent / ".aios" / "decisions" / "DEC-ANCESTOR.json").is_file()
    assert (outside_parent / ".aios.mutation.lock").is_file()

    # Symlinked aios_dir itself must be rejected
    outside_aios = tmp_path / "outside_aios"
    outside_aios.mkdir()
    linked_aios = tmp_path / "linked_aios"
    os.symlink(outside_aios, linked_aios)
    with pytest.raises(ValueError, match="symlink"):
        mutation.commit_batch(str(linked_aios), [("decisions/D-1.json", {"id": "D-1"})])
    with pytest.raises(ValueError, match="symlink"):
        mutation.recover_pending(str(linked_aios))
    assert not (tmp_path / ".aios.mutation.lock").exists()
    assert list(outside_aios.iterdir()) == []


def test_mutation_commit_batch_uses_retained_parent_fd_after_symlink_swap(tmp_path: Path, monkeypatch):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink race test requires POSIX")
    import threading
    from core import mutation

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    outside_dir = tmp_path / "outside_postopen"
    outside_dir.mkdir()

    parent_opened = threading.Event()
    swap_done = threading.Event()
    real_traverse = mutation._traverse_dir_fds

    decisions_calls = 0

    def post_open_sync_traverse(root_fd: int, root_real: str, dir_parts: tuple[str, ...], *, create: bool = False) -> int:
        nonlocal decisions_calls
        fd = real_traverse(root_fd, root_real, dir_parts, create=create)
        if dir_parts == ("decisions",):
            decisions_calls += 1
            if decisions_calls == 2:
                parent_opened.set()
                assert swap_done.wait(timeout=5.0), "race test attacker thread timed out"
        return fd

    def attacker() -> None:
        assert parent_opened.wait(timeout=5.0), "commit_batch did not open dest_parent_fd"
        dec_dir = aios_dir / "decisions"
        moved_dir = aios_dir / "decisions.moved"
        os.rename(dec_dir, moved_dir)
        os.symlink(outside_dir, dec_dir)
        swap_done.set()

    monkeypatch.setattr(mutation, "_traverse_dir_fds", post_open_sync_traverse)
    t = threading.Thread(target=attacker, daemon=True)
    t.start()
    try:
        mutation.commit_batch(
            str(aios_dir),
            [("decisions/DEC-POSTOPEN.json", {"entity_id": "DEC-POSTOPEN"})],
        )
    finally:
        t.join(timeout=5.0)

    # Outside symlink target must remain completely untouched
    assert list(outside_dir.iterdir()) == []
    # Operation used the already-open original directory inode
    persisted = aios_dir / "decisions.moved" / "DEC-POSTOPEN.json"
    assert persisted.is_file()
    assert json.loads(persisted.read_text(encoding="utf-8")) == {"entity_id": "DEC-POSTOPEN"}


def test_mutation_recover_pending_uses_retained_parent_fd_after_symlink_swap(tmp_path: Path, monkeypatch):
    if os.name == "nt" or not hasattr(os, "symlink"):
        pytest.skip("POSIX dir_fd + symlink race test requires POSIX")
    import threading
    from core import mutation

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    outside_dir = tmp_path / "outside_rec_postopen"
    outside_dir.mkdir()

    batch_dir = aios_dir / ".staging" / "batch-postopen001"
    batch_dir.mkdir(parents=True)
    payload = (mutation.canonical_json({"entity_id": "DEC-REC-POSTOPEN"}) + "\n").encode("utf-8")
    tmp_file = batch_dir / "staged.tmp"
    tmp_file.write_bytes(payload)
    journal = {
        "batch_id": "postopen001",
        "ops": [
            {
                "tmp": str(tmp_file),
                "dest": str(aios_dir / "decisions" / "DEC-REC-POSTOPEN.json"),
                "rel_dest": "decisions/DEC-REC-POSTOPEN.json",
                "digest": mutation._digest_bytes(payload),
            }
        ],
    }
    (batch_dir / "journal.json").write_text(mutation.canonical_json(journal), encoding="utf-8")

    parent_opened = threading.Event()
    swap_done = threading.Event()
    real_traverse = mutation._traverse_dir_fds

    decisions_calls = 0

    def post_open_sync_traverse(root_fd: int, root_real: str, dir_parts: tuple[str, ...], *, create: bool = False) -> int:
        nonlocal decisions_calls
        fd = real_traverse(root_fd, root_real, dir_parts, create=create)
        if dir_parts == ("decisions",):
            decisions_calls += 1
            if decisions_calls == 2:
                parent_opened.set()
                assert swap_done.wait(timeout=5.0), "race test attacker thread timed out"
        return fd

    def attacker() -> None:
        assert parent_opened.wait(timeout=5.0), "recover_pending did not open dest_parent_fd"
        dec_dir = aios_dir / "decisions"
        moved_dir = aios_dir / "decisions.moved"
        os.rename(dec_dir, moved_dir)
        os.symlink(outside_dir, dec_dir)
        swap_done.set()

    monkeypatch.setattr(mutation, "_traverse_dir_fds", post_open_sync_traverse)
    t = threading.Thread(target=attacker, daemon=True)
    t.start()
    try:
        mutation.recover_pending(str(aios_dir))
    finally:
        t.join(timeout=5.0)

    assert list(outside_dir.iterdir()) == []
    persisted = aios_dir / "decisions.moved" / "DEC-REC-POSTOPEN.json"
    assert persisted.is_file()
    assert json.loads(persisted.read_text(encoding="utf-8")) == {"entity_id": "DEC-REC-POSTOPEN"}


def test_mutation_replace_at_disables_pathname_fallback_outside_pytest(tmp_path: Path, monkeypatch):
    from core import mutation

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    called = []

    def custom_replace(src, dst):
        called.append((src, dst))

    monkeypatch.setattr(mutation, "_replace", custom_replace)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)

    with pytest.raises(ValueError, match="pathname replacement fallback is disabled"):
        mutation.commit_batch(str(aios_dir), [("decisions/DEC-NOFALLBACK.json", {"id": "1"})])
    assert called == []
    assert not (aios_dir / "decisions" / "DEC-NOFALLBACK.json").exists()


def test_mutation_lock_closes_resources_when_flock_fails(tmp_path: Path, monkeypatch):
    if os.name == "nt":
        pytest.skip("POSIX flock test requires POSIX")
    import fcntl
    from core import mutation

    aios_dir = tmp_path / ".aios"
    captured_root_fds = []
    captured_handles = []
    real_open_parent_and_root = mutation._open_parent_and_root_fds
    real_fdopen = os.fdopen

    def capture_root_fd(*args, **kwargs):
        result = real_open_parent_and_root(*args, **kwargs)
        captured_root_fds.append(result[2])
        return result

    def capture_fdopen(*args, **kwargs):
        handle = real_fdopen(*args, **kwargs)
        captured_handles.append(handle)
        return handle

    def fail_flock(*args, **kwargs):
        raise OSError("injected flock failure")

    monkeypatch.setattr(mutation, "_open_parent_and_root_fds", capture_root_fd)
    monkeypatch.setattr(mutation.os, "fdopen", capture_fdopen)
    monkeypatch.setattr(fcntl, "flock", fail_flock)

    lock = mutation._MutationLock(str(aios_dir))
    with pytest.raises(OSError, match="injected flock failure"):
        lock.__enter__()

    assert lock.fh is None
    assert lock.root_fd is None
    assert len(captured_handles) == 1
    assert captured_handles[0].closed
    assert len(captured_root_fds) == 1
    with pytest.raises(OSError):
        os.fstat(captured_root_fds[0])



def test_repo_paths_allows_safe_dotfiles_but_keeps_explicit_protections(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".editorconfig").write_text("root = true\\n", encoding="utf-8")
    (root / ".gitignore").write_text("*.pyc\\n", encoding="utf-8")

    assert repo_paths.resolve_contained_path(root, ".editorconfig") == (root / ".editorconfig").resolve()
    assert repo_paths.resolve_contained_path(root, ".gitignore") == (root / ".gitignore").resolve()

    for protected in (".git/config", ".github/workflows/ci.yml", ".aios/state.json", ".env", ".env.local"):
        with pytest.raises(ValueError, match="protected"):
            repo_paths.resolve_contained_path(root, protected)


def test_windows_read_checks_symlink_components_before_open(tmp_path: Path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "safe.json"
    target.write_text('{"ok": true}', encoding="utf-8")

    order = []
    real_open = os.open
    real_verify = repo_paths._verify_fd_contained

    def check_symlinks(root_real, parts):
        order.append("symlink-check")
        return None

    def tracked_open(path, flags, *args, **kwargs):
        order.append("open")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(repo_paths.os, "name", "nt")
    monkeypatch.setattr(repo_paths, "_assert_no_symlinks", check_symlinks)
    monkeypatch.setattr(repo_paths, "_verify_fd_contained", lambda *a, **k: str(target))
    monkeypatch.setattr(repo_paths.os, "open", tracked_open)
    fd = repo_paths.open_verified_readonly(root, "safe.json")
    os.close(fd)

    assert order[:2] == ["symlink-check", "open"]
