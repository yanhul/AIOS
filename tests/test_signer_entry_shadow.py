"""R4-H3: the signer must run the policy-verified tree, never a shadow ``core`` package."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from core.sandbox_supervisor import SIGNER_ENTRY, expected_signer_config


def _tree(base: Path, marker: str) -> Path:
    (base / "core").mkdir(parents=True)
    (base / "core" / "__init__.py").write_text("")
    (base / "core" / "attestation_signer.py").write_text(
        f"def signer_main():\n    print({marker!r})\n    return 0\n")
    return base


def _run(prelude: str, root: Path) -> subprocess.CompletedProcess:
    code = prelude + "\n" + SIGNER_ENTRY.format(root=str(root))
    return subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True, cwd="/")


def test_verified_tree_signer_runs(tmp_path):
    root = _tree(tmp_path / "root", "GENUINE")
    p = _run("", root)
    assert p.returncode == 0 and p.stdout.strip() == "GENUINE", (p.stdout, p.stderr)


def test_shadow_core_earlier_on_path_is_refused(tmp_path):
    root = _tree(tmp_path / "root", "GENUINE")
    shadow = _tree(tmp_path / "site", "FORGED-BY-SHADOW")
    p = _run(f"import sys; sys.path.insert(0, {str(shadow)!r})", root)
    assert "FORGED-BY-SHADOW" not in p.stdout, p.stdout
    assert p.returncode != 0 and "outside code_root" in p.stderr, (p.returncode, p.stderr)


def test_shadow_core_already_imported_is_refused(tmp_path):
    root = _tree(tmp_path / "root", "GENUINE")
    shadow = _tree(tmp_path / "site", "FORGED-BY-SHADOW")
    p = _run(f"import sys; sys.path.insert(0, {str(shadow)!r}); import core.attestation_signer; "
             "sys.path.pop(0)", root)
    assert "FORGED-BY-SHADOW" not in p.stdout and p.returncode != 0, (p.stdout, p.stderr)


def test_signer_does_not_execute_site_pth_files(tmp_path):
    import os
    import venv

    env_root = tmp_path / "venv"
    venv.EnvBuilder(with_pip=False).create(env_root)
    python = env_root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    site_packages = subprocess.check_output(
        [str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        text=True,
    ).strip()
    marker = tmp_path / "pth-executed"
    pth = Path(site_packages) / "audit-exploit.pth"
    pth.write_text(
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('executed')\\n",
        encoding="utf-8",
    )

    # Positive control: isolated mode alone still processes executable .pth files.
    control = subprocess.run([str(python), "-I", "-B", "-c", "pass"], capture_output=True, text=True)
    assert control.returncode == 0, control.stderr
    assert marker.read_text(encoding="utf-8") == "executed"
    marker.unlink()

    root = _tree(tmp_path / "root", "GENUINE")
    policy = {
        "python": str(python),
        "code_root": str(root),
        "signer_uid": 61002,
        "signer_gid": 61002,
    }
    argv = expected_signer_config(policy)["argv"]
    assert argv[:5] == [str(python), "-I", "-S", "-B", "-c"]
    result = subprocess.run(argv, capture_output=True, text=True, cwd="/")
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stdout.strip() == "GENUINE"
    assert not marker.exists(), "signer interpreter executed a site .pth file"
