# AIOS-CONTRACT: D8b-D WAL, lock and new-directory permissions; snapshot is a projection
# AIOS-REGRESSION: WAL files followed the umask (0644) and could be read by other local users
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: Permissions are hardening only; a same-UID writer is not stopped by them
# AIOS-BASELINE: D8b reproducer test_confirmed_wal_file_mode_follows_umask (747934f)

import json
import os
import stat

import pytest

from core.durable_wal import DurableTransitionLog
from core.wal_state_store import WalStateStore

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def permissive_umask():
    old = os.umask(0o000)
    try:
        yield
    finally:
        os.umask(old)


def test_new_wal_lock_and_directory_are_owner_only(tmp_path, permissive_umask):
    wal_path = tmp_path / "new" / "journal.wal"
    DurableTransitionLog(str(wal_path)).append(transition="T", payload={})
    assert _mode(wal_path) == 0o600
    assert _mode(str(wal_path) + ".lock") == 0o600
    assert _mode(wal_path.parent) == 0o700


def test_existing_world_readable_wal_and_lock_are_tightened(tmp_path, permissive_umask):
    wal_path = tmp_path / "journal.wal"
    wal = DurableTransitionLog(str(wal_path))
    wal.append(transition="T", payload={})
    os.chmod(wal_path, 0o644)
    os.chmod(str(wal_path) + ".lock", 0o666)
    wal.append(transition="T", payload={})
    assert _mode(wal_path) == 0o600
    assert _mode(str(wal_path) + ".lock") == 0o600
    assert len(wal.replay().records) == 2


def test_existing_directory_mode_is_left_unchanged(tmp_path, permissive_umask):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    os.chmod(shared, 0o755)
    DurableTransitionLog(str(shared / "journal.wal")).append(transition="T", payload={})
    assert _mode(shared) == 0o755


def test_state_store_files_are_owner_only(tmp_path, permissive_umask):
    store = WalStateStore(str(tmp_path / "state" / "state.json"))
    store.save({"step": 1})
    for path in (store.snapshot_path, store.wal_path, str(store.wal_path) + ".lock"):
        assert _mode(path) == 0o600, path
    assert _mode(store.snapshot_path.parent) == 0o700


def test_snapshot_is_a_projection_not_an_authority(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    store.save({"step": 1})
    store.snapshot_path.write_text(json.dumps({"step": 99, "status": "PASS"}))
    assert store.load() == {"step": 1}
    os.remove(store.wal_path)
    with pytest.raises(Exception, match="unauthenticated snapshot"):
        store.load()


def test_ungoverned_durable_state_still_saves_and_loads(tmp_path):
    store = WalStateStore(str(tmp_path / "pcb" / "state.json"))
    store.save({"step": 0, "status": "RUNNING"})
    store.save({"step": 1, "status": "RUNNING"})
    assert WalStateStore(str(tmp_path / "pcb" / "state.json")).load()["step"] == 1


def test_residual_permissions_do_not_stop_a_same_uid_writer(tmp_path):
    """0600 is hardening: the owner can still rewrite the WAL (writer auth BLOCKED)."""
    wal_path = tmp_path / "journal.wal"
    DurableTransitionLog(str(wal_path)).append(transition="T", payload={})
    with open(wal_path, "ab") as fh:
        fh.write(b"x")
    assert _mode(wal_path) == 0o600


# --- D8b-D round 2: symlinks, owner, file type, directory, lock replacement ---

from core.durable_wal import DurableWalUnsafeFile, _ProcessFileLock  # noqa: E402


def _seeded(tmp_path):
    path = tmp_path / "journal.wal"
    wal = DurableTransitionLog(str(path))
    wal.append(transition="T", payload={})
    return wal, path


def test_symlinked_wal_is_refused_for_read_and_write(tmp_path):
    wal, path = _seeded(tmp_path)
    target = tmp_path / "real.wal"
    os.rename(path, target)
    path.symlink_to(target)
    with pytest.raises(DurableWalUnsafeFile, match="symlink"):
        wal.replay()
    with pytest.raises(DurableWalUnsafeFile, match="symlink"):
        wal.append(transition="T", payload={})


def test_dangling_wal_symlink_is_not_read_as_an_empty_log(tmp_path):
    path = tmp_path / "journal.wal"
    path.symlink_to(tmp_path / "missing.wal")
    with pytest.raises(DurableWalUnsafeFile, match="symlink"):
        DurableTransitionLog(str(path)).replay()


def test_symlinked_lock_is_refused(tmp_path):
    wal, path = _seeded(tmp_path)
    lock = tmp_path / "journal.wal.lock"
    lock.unlink()
    lock.symlink_to(tmp_path / "elsewhere.lock")
    with pytest.raises(DurableWalUnsafeFile, match="symlink"):
        wal.append(transition="T", payload={})
    assert not (tmp_path / "elsewhere.lock").exists()


@pytest.mark.parametrize("kind", ["fifo", "dir"])
def test_non_regular_wal_is_refused(tmp_path, kind):
    path = tmp_path / "journal.wal"
    os.mkfifo(path) if kind == "fifo" else path.mkdir()
    wal = DurableTransitionLog(str(path))
    with pytest.raises((DurableWalUnsafeFile, IsADirectoryError, OSError)):
        wal.replay()
    with pytest.raises((DurableWalUnsafeFile, IsADirectoryError, OSError)):
        wal.append(transition="T", payload={})


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to chown")
@pytest.mark.parametrize("which", ["wal", "lock", "dir"])
def test_wrong_owner_is_refused(tmp_path, which):
    wal, path = _seeded(tmp_path)
    target = {"wal": path, "lock": tmp_path / "journal.wal.lock", "dir": tmp_path}[which]
    os.chown(target, 65534, 65534)
    try:
        with pytest.raises(DurableWalUnsafeFile, match="another user"):
            wal.append(transition="T", payload={})
    finally:
        os.chown(target, 0, 0)


def test_world_writable_directory_without_sticky_bit_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    with pytest.raises(DurableWalUnsafeFile, match="writable by group or others"):
        DurableTransitionLog(str(shared / "journal.wal")).append(transition="T", payload={})
    os.chmod(shared, 0o1777)
    DurableTransitionLog(str(shared / "journal.wal")).append(transition="T", payload={})


@pytest.mark.parametrize("kind", ["symlink", "dir"])
def test_snapshot_target_that_is_not_a_regular_file_is_refused(tmp_path, kind):
    store = WalStateStore(str(tmp_path / "state.json"))
    store.save({"n": 1})
    store.snapshot_path.unlink()
    decoy = tmp_path / "decoy.json"
    decoy.write_text("{}")
    if kind == "symlink":
        store.snapshot_path.symlink_to(decoy)
    else:
        store.snapshot_path.mkdir()
    with pytest.raises(DurableWalUnsafeFile, match="not a regular file"):
        store.save({"n": 2})
    assert decoy.read_text() == "{}"


def test_snapshot_temporary_files_are_owner_only_and_cleaned_up(tmp_path, permissive_umask):
    store = WalStateStore(str(tmp_path / "state.json"))
    store.save({"n": 1})
    leftovers = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == [] and _mode(store.snapshot_path) == 0o600


def test_lock_replaced_while_held_stops_the_write(tmp_path):
    wal, path = _seeded(tmp_path)
    lock = tmp_path / "journal.wal.lock"
    before = path.read_bytes()
    real = DurableTransitionLog._ensure_terminated_tail

    def replace_lock(self):
        real(self)
        lock.unlink()
        lock.write_bytes(b"")  # another process recreates the lock file

    DurableTransitionLog._ensure_terminated_tail = replace_lock
    try:
        with pytest.raises(DurableWalUnsafeFile, match="replaced while held"):
            wal.append(transition="T", payload={})
    finally:
        DurableTransitionLog._ensure_terminated_tail = real
    assert path.read_bytes() == before


def test_lock_replaced_before_acquisition_is_retried_on_the_new_file(tmp_path):
    wal, path = _seeded(tmp_path)
    lock_path = str(path)
    real = _ProcessFileLock._acquire
    swapped = []

    def acquire_after_swap(self):
        if not swapped:
            swapped.append(True)
            os.unlink(self.path)
            open(self.path, "wb").close()
        real(self)

    _ProcessFileLock._acquire = acquire_after_swap
    try:
        wal.append(transition="T", payload={"after": True})
    finally:
        _ProcessFileLock._acquire = real
    assert swapped and len(DurableTransitionLog(lock_path).replay().records) == 2


def test_residual_owner_only_modes_do_not_isolate_a_same_uid_process(tmp_path):
    """0600/0700 stop other local users, not a malicious process with our UID."""
    wal, path = _seeded(tmp_path)
    path.write_bytes(path.read_bytes())  # the owner can always rewrite
    os.chmod(path, 0o600)
    assert len(wal.replay().records) == 1


# --- D8b round 3 P1: group-writable policy, snapshot directory, fd leak --------

def test_group_writable_directory_without_sticky_bit_is_refused(tmp_path):
    shared = tmp_path / "group"
    shared.mkdir()
    os.chmod(shared, 0o770)
    with pytest.raises(DurableWalUnsafeFile, match="writable by group or others"):
        DurableTransitionLog(str(shared / "journal.wal")).append(transition="T", payload={})
    os.chmod(shared, 0o1770)  # sticky: only owners may rename or unlink their files
    DurableTransitionLog(str(shared / "journal.wal")).append(transition="T", payload={})


def test_snapshot_directory_is_validated_like_the_wal_directory(tmp_path):
    snap_dir, wal_dir = tmp_path / "snap", tmp_path / "wal"
    snap_dir.mkdir()
    wal_dir.mkdir()
    store = WalStateStore(str(snap_dir / "state.json"), str(wal_dir / "state.wal"))
    os.chmod(snap_dir, 0o777)
    with pytest.raises(DurableWalUnsafeFile, match="writable by group or others"):
        store.save({"n": 1})


def test_snapshot_rename_is_relative_to_the_validated_directory(tmp_path, monkeypatch):
    """Swapping the snapshot directory path after it was opened does not
    redirect the write: the rename happens in the opened directory."""
    import core.wal_state_store as wss
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    store = WalStateStore(str(real_dir / "state.json"), str(tmp_path / "state.wal"))
    store.save({"n": 1})
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    real_open_dir = wss.open_checked_dir

    def open_then_swap(directory):
        fd = real_open_dir(directory)
        os.rename(real_dir, tmp_path / "moved")
        os.symlink(decoy, real_dir)
        return fd

    monkeypatch.setattr(wss, "open_checked_dir", open_then_swap)
    monkeypatch.setattr(wss, "_fsync_parent_dir", lambda path: None)
    store._write_snapshot({"n": 2})
    assert list(decoy.iterdir()) == []
    assert json.loads((tmp_path / "moved" / "state.json").read_text()) == {"n": 2}


def test_lock_acquisition_failure_does_not_leak_the_descriptor(tmp_path, monkeypatch):
    wal, path = _seeded(tmp_path)
    fd_dir = "/proc/self/fd"
    if not os.path.isdir(fd_dir):
        pytest.skip("needs /proc/self/fd")
    before = len(os.listdir(fd_dir))

    def failing(self):
        raise InterruptedError("signal during flock")

    monkeypatch.setattr(_ProcessFileLock, "_acquire", failing)
    for _ in range(20):
        with pytest.raises(InterruptedError):
            wal.append(transition="T", payload={})
    assert len(os.listdir(fd_dir)) <= before + 1
