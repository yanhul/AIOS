import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import product_e2e_durable_crash_recovery as product_e2e


def test_product_e2e_crash_harness_blocks_before_temp_state_without_service(monkeypatch):
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_SOCKET", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_UID", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", raising=False)
    with pytest.raises(SystemExit, match="absolute Unix socket"):
        product_e2e.main()



def test_product_e2e_child_mode_cannot_bypass_authority_preflight(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(product_e2e.__file__).resolve().parents[1])
    for key in (
        "AIOS_AUTHORITY_ATTESTATION_MODE",
        "AIOS_AUTHORITY_SOCKET",
        "AIOS_AUTHORITY_UID",
        "AIOS_AUTHORITY_ED25519_PUBLIC_KEY",
    ):
        env.pop(key, None)
    marker = tmp_path / "marker.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(Path(product_e2e.__file__).resolve()),
            "--child-root",
            str(tmp_path),
            "--marker",
            str(marker),
        ],
        env=env,
        text=True,
        capture_output=True,
    )
    assert proc.returncode != 0
    assert "AIOS_AUTHORITY_SOCKET" in proc.stderr
    assert not marker.exists()
    assert not (tmp_path / "authority").exists()
