"""Runtime lock (P1): parsing, cache verification against the lock, reproducible build and inventory."""
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from core.eea import runtime

ROOT = Path(__file__).resolve().parents[1]
LOCK = (ROOT / "eea/requirements.lock").read_bytes()


def test_lock_covers_aios_test_dependencies_with_hashes():
    lock = runtime.parse_lock(LOCK.decode())
    assert {"pytest", "pyyaml", "cryptography", "cffi", "pycparser", "pluggy", "iniconfig", "packaging",
            "pygments"} == set(lock)
    assert all(hs and all(len(h) == 64 for h in hs) for _v, hs in lock.values())


@pytest.mark.parametrize("bad", ["pytest>=8 --hash=sha256:" + "a" * 64, "pytest==8.0", "pytest==8.0 --hash=md5:aa",
                                 "pytest==8.0 --hash=sha256:" + "a" * 64 + "\npytest==8.1 --hash=sha256:" + "b" * 64,
                                 "-e git+https://x", "pluggy==1.0 --hash=sha256:" + "a" * 64])
def test_malformed_or_incomplete_lock_rejected(bad):
    with pytest.raises(runtime.RuntimeLockError):
        runtime.parse_lock(bad)


def test_cache_with_foreign_or_tampered_wheel_rejected(tmp_path):
    lock = runtime.parse_lock("pytest==9.1.1 --hash=sha256:" + "a" * 64)
    (tmp_path / "pytest-9.1.1-py3-none-any.whl").write_bytes(b"not the locked artifact")
    with pytest.raises(runtime.RuntimeBuildError):
        runtime.verify_cache(lock, str(tmp_path))
    (tmp_path / "pytest-9.1.1-py3-none-any.whl").unlink()
    (tmp_path / "evil-1.0-py3-none-any.whl").write_bytes(b"x")
    with pytest.raises(runtime.RuntimeBuildError):
        runtime.verify_cache(lock, str(tmp_path))


@pytest.fixture(scope="module")
def cache():
    c = os.environ.get("AIOS_EEA_WHEEL_CACHE")
    if c:
        return c
    c = tempfile.mkdtemp(prefix="eea-wheels-")
    try:
        runtime.fetch_wheels(str(ROOT / "eea/requirements.lock"), c)
    except runtime.RuntimeBuildError as exc:
        shutil.rmtree(c)
        (pytest.fail if os.environ.get("AIOS_REQUIRE_OS_SANDBOX") == "1" else pytest.skip)(
            f"locked wheels not downloadable (PyPI unreachable?): {str(exc)[:200]}")
    return c


def test_runtime_build_reproducible_and_inventory_exact(cache, tmp_path):
    dest = str(tmp_path / "venv")
    a = runtime.build(LOCK, cache, dest)
    shutil.rmtree(dest)
    b = runtime.build(LOCK, cache, dest)
    assert a["runtime_tree_digest"] == b["runtime_tree_digest"]
    assert a["runtime_inventory_digest"] == b["runtime_inventory_digest"]
    assert a["distributions"]["cryptography"] == "50.0.1" and a["distributions"]["pyyaml"] == "6.0.3"


def test_runtime_tamper_detected_by_inventory(cache, tmp_path):
    dest = str(tmp_path / "venv")
    runtime.build(LOCK, cache, dest)
    sp = runtime._site_packages(dest)
    target = os.path.join(sp, "yaml", "__init__.py")
    with open(target, "a") as fh:
        fh.write("\n# tampered\n")
    with pytest.raises(runtime.RuntimeBuildError):
        runtime.inventory(dest, runtime.parse_lock(LOCK.decode()))
    os.makedirs(os.path.join(sp, "extra_pkg"))
    open(os.path.join(sp, "extra_pkg", "__init__.py"), "w").close()
    with pytest.raises(runtime.RuntimeBuildError):
        runtime.inventory(dest, runtime.parse_lock(LOCK.decode()))
