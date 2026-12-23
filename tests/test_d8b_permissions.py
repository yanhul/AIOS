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
