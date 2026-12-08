# AIOS-CONTRACT: shared test fixtures: simulated deployment trust anchors, isolated artifact outputs, and
#                (Round 4) a session-scoped TEST signer host policy so host-mode signing can be exercised;
#                it is installed only if absent and removed byte-exactly afterwards.
# AIOS-REGRESSION: Round 4 host-mode finding (the supervisor now requires a root-owned signer policy).
# AIOS-OWNER: security/F7 Round 4 remediation (wip/f7-round4-from-c82561e)
# AIOS-BASELINE: at c82561e no policy existed; host mode accepted any argv/UID.
# AIOS-COVERAGE-GAP: without root/passwordless sudo no policy is installed and host-mode signing fails
#                    closed (signer tests then report refusals, not passes).
import pytest

from core.effect_authority import PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV
from core.provider_authority import PROVIDER_SIGNING_KEYS_ENV
from core.provider_ed25519 import ED25519_KEYRING_ENV
from tests.provider_keys import ED25519_PUBLIC_KEYRING_JSON, KEYRING_JSON as PROVIDER_KEYRING_JSON, SIGNING_KEYS_JSON
from tests.retry_issuers import KEYRING_JSON


@pytest.fixture(autouse=True)
def _deployment_trust_anchors(monkeypatch):
    """Simulate deployment-supplied trust anchors (never stored in AIOS state)."""
    monkeypatch.setenv(RETRY_KEYRING_ENV, KEYRING_JSON)
    monkeypatch.setenv(PROVIDER_KEYRING_ENV, PROVIDER_KEYRING_JSON)
    monkeypatch.setenv(PROVIDER_SIGNING_KEYS_ENV, SIGNING_KEYS_JSON)
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "unit-test-authority-secret-32")
    monkeypatch.setenv("AIOS_EVIDENCE_SIGNING_SECRET", "unit-test-evidence-secret-32")
    if ED25519_PUBLIC_KEYRING_JSON is not None:
        monkeypatch.setenv(ED25519_KEYRING_ENV, ED25519_PUBLIC_KEYRING_JSON)


@pytest.fixture(autouse=True)
def _isolate_absorption_artifacts(tmp_path, monkeypatch):
    """Keep pytest and nested pytest runs from writing into tracked research artifacts."""
    outputs = (
        "AIOS_ABSORPTION_OUT",
        "AIOS_ABSORPTION_VERIFY",
        "AIOS_ABSORPTION_EXECUTOR_OUT",
        "AIOS_ABSORPTION_VERIFY_OUT",
        "AIOS_ABSORPTION_PROMOTION_OUT",
        "AIOS_ABSORPTION_RUNTIME_PROOF_OUT",
        "AIOS_ABSORPTION_REPAIR_OUT",
        "AIOS_ABSORPTION_OUTCOME",
    )
    for name in outputs:
        monkeypatch.setenv(name, str(tmp_path / (name.lower() + ".json")))


@pytest.fixture
def downstream_test_only_attestation(monkeypatch, request):
    """Isolated downstream test seam (tests/downstream_seam.py). Outcomes are DOWNSTREAM_TEST_ONLY,
    never F7-01 PASS: the real verifier runs every binding; only its final F7-RT-01 rejection is
    converted, so the logic below the verifier can be unit-tested."""
    from tests.downstream_seam import install
    return install(monkeypatch, request)


@pytest.fixture(scope="session", autouse=True)
def _test_signer_host_policy(tmp_path_factory):
    """Round 4: the supervisor's host mode runs only the signer of a root-owned policy file. Test sessions
    with root/passwordless sudo provision a TEST policy (signer = DEFAULT_SIGNER_UID, this checkout's code,
    this interpreter) and remove exactly that file afterwards. An existing policy is never overwritten;
    without root nothing is installed and host-mode signing fails closed."""
    import os
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    tool = root / "scripts" / "install_signer_host_policy.py"
    path = "/etc/aios/signer-host-policy.json"
    if not sys.platform.startswith("linux") or os.path.exists(path):
        yield
        return
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    if prefix and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        yield
        return
    from core.independent_oracle import DEFAULT_SIGNER_UID
    py = os.path.realpath(sys.executable)
    p = subprocess.run(prefix + [sys.executable, "-I", str(tool), "install", "--signer-uid", str(DEFAULT_SIGNER_UID),
                                 "--signer-gid", str(DEFAULT_SIGNER_UID), "--python", py,
                                 "--code-root", os.path.realpath(root)], capture_output=True, text=True)
    snapshot = tmp_path_factory.mktemp("signer-policy") / "installed.json"
    installed = p.returncode == 0
    if installed:
        snapshot.write_bytes(open(path, "rb").read())
    try:
        yield
    finally:
        if installed:
            subprocess.run(prefix + [sys.executable, "-I", str(tool), "remove", "--if-content", str(snapshot)],
                           capture_output=True)


# CI-only diagnostic for F7 signer-tree ownership drift. This observes test phases;
# it does not alter permissions or weaken the production trust check.
def _audit_f7_signer_cache(item, phase):
    import os
    import stat
    from pathlib import Path

    root = os.environ.get("AIOS_CI_TRUSTED_TREE_AUDIT")
    if not root:
        return
    cache = Path(root) / "__pycache__"
    paths = [cache]
    if cache.is_dir() and not cache.is_symlink():
        paths.extend(cache.rglob("*"))
    bad = []
    for path in paths:
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            bad.append(f"{path}:uid={st.st_uid}:mode={stat.S_IMODE(st.st_mode):04o}:symlink={stat.S_ISLNK(st.st_mode)}")
    if bad:
        print(
            "AIOS_F7_SIGNER_CACHE_DRIFT "
            f"phase={phase} nodeid={item.nodeid!r} "
            + " | ".join(bad),
            flush=True,
        )


def pytest_runtest_setup(item):
    _audit_f7_signer_cache(item, "setup")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    yield
    _audit_f7_signer_cache(item, "call")


def pytest_runtest_teardown(item, nextitem):
    _audit_f7_signer_cache(item, "teardown")
