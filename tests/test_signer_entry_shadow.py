"""R4-H3 / B3 / B4: the signer bootstrap (core.sandbox_supervisor.SIGNER_ENTRY) as the production argv runs it:
``python -I -S -B -c <entry>``. ``core`` must resolve only inside the verified code root, and its origin is
checked BEFORE any module code runs; site initialization (.pth files) never runs; third-party dependencies come
only from the verified venv site-packages passed to the entry.

The small ``signer_main`` trees here exercise the bootstrap only. The real signer (core.attestation_signer with
cryptography, a test key and signature verification) runs through the same argv in the end-to-end tests
(tests/test_f7_f6_independent_oracle.py, tests/test_f7_blackbox_oracle.py) on a root host with the policy."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox_supervisor import SIGNER_ENTRY, expected_signer_config

ROOT = Path(__file__).resolve().parent.parent
PY = os.path.realpath(sys.executable)
# The bootstrap before this fix: the origin of ``core`` was checked only AFTER it had been imported.
OLD_ENTRY = ("import os, sys; sys.path.append({root!r}); from core.attestation_signer import signer_main; "
             "_r = os.path.join(os.path.realpath({root!r}), 'core') + os.sep; "
             "_bad = sorted(n for n, m in list(sys.modules.items()) if (n == 'core' or n.startswith('core.')) "
             "and not os.path.realpath(getattr(m, '__file__', None) or '/').startswith(_r)); "
             "_bad and sys.exit('signer refused: core imported from outside code_root: ' + ','.join(_bad)); "
             "raise SystemExit(signer_main())")


def _tree(base: Path, marker: str) -> Path:
    (base / "core").mkdir(parents=True)
    (base / "core" / "__init__.py").write_text("")
    (base / "core" / "attestation_signer.py").write_text(
        f"def signer_main():\n    print({marker!r})\n    return 0\n")
    return base


def _shadow(base: Path, side_effect: Path) -> Path:
    """A shadow ``core`` whose import has a top-level side effect (creates ``side_effect``)."""
    (base / "core").mkdir(parents=True)
    touch = f"open({str(side_effect)!r}, 'a').close()\n"
    (base / "core" / "__init__.py").write_text(touch)
    (base / "core" / "attestation_signer.py").write_text(
        touch + "def signer_main():\n    print('FORGED-BY-SHADOW')\n    return 0\n")
    return base


def _run(root: Path, site: Path, prelude: str = "", entry: str = SIGNER_ENTRY) -> subprocess.CompletedProcess:
    code = (prelude + "\n" if prelude else "") + entry.format(root=str(root), site=str(site))
    return subprocess.run([PY, "-I", "-S", "-B", "-c", code], capture_output=True, text=True, cwd="/",
                          stdin=subprocess.DEVNULL)


@pytest.fixture
def dirs(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    return _tree(tmp_path / "root", "GENUINE"), site, tmp_path / "SIDE-EFFECT"


def test_verified_tree_signer_runs(dirs):
    root, site, _ = dirs
    p = _run(root, site)
    assert p.returncode == 0 and p.stdout.strip() == "GENUINE", (p.stdout, p.stderr)


def test_old_bootstrap_executed_a_shadow_before_refusing_it(tmp_path, dirs):
    """Reproducer of B4: the old entry refused a shadow ``core`` only after importing it, so its top-level code
    had already run."""
    root, _, marker = dirs
    shadow = _shadow(tmp_path / "shadow", marker)
    code = f"import sys; sys.path.insert(0, {str(shadow)!r})\n" + OLD_ENTRY.format(root=str(root))
    p = subprocess.run([PY, "-I", "-B", "-c", code], capture_output=True, text=True, cwd="/")
    assert p.returncode != 0 and "outside code_root" in p.stderr, (p.returncode, p.stderr)
    assert marker.exists(), "control: the old bootstrap is expected to have run the shadow's top-level code"


def test_shadow_core_in_site_packages_is_never_executed(dirs):
    root, site, marker = dirs
    _shadow(site, marker)  # the dependency directory comes before code_root on sys.path
    p = _run(root, site)
    assert not marker.exists(), "shadow core module code ran"
    assert p.returncode == 0 and p.stdout.strip() == "GENUINE", (p.stdout, p.stderr)


def test_shadow_core_first_on_sys_path_is_never_executed(tmp_path, dirs):
    root, site, marker = dirs
    shadow = _shadow(tmp_path / "shadow", marker)
    p = _run(root, site, prelude=f"import sys; sys.path.insert(0, {str(shadow)!r})")
    assert not marker.exists(), "shadow core module code ran"
    assert p.returncode == 0 and p.stdout.strip() == "GENUINE", (p.stdout, p.stderr)


def test_symlinked_module_inside_code_root_is_refused_before_it_runs(tmp_path, dirs):
    root, site, marker = dirs
    shadow = _shadow(tmp_path / "shadow", marker)
    target = root / "core" / "attestation_signer.py"
    target.unlink()
    target.symlink_to(shadow / "core" / "attestation_signer.py")
    p = _run(root, site)
    assert not marker.exists(), "symlinked module code ran"
    assert p.returncode != 0 and "does not resolve inside code_root" in p.stderr, (p.returncode, p.stderr)
    assert "FORGED" not in p.stdout and "GENUINE" not in p.stdout


def test_symlinked_core_package_is_refused_before_it_runs(tmp_path, dirs):
    _, site, marker = dirs
    shadow = _shadow(tmp_path / "shadow", marker)
    root = tmp_path / "linkroot"
    root.mkdir()
    (root / "core").symlink_to(shadow / "core")
    p = _run(root, site)
    assert not marker.exists(), "symlinked package code ran"
    assert p.returncode != 0 and "does not resolve inside code_root" in p.stderr, (p.returncode, p.stderr)


def test_namespace_core_without_init_is_refused(tmp_path, dirs):
    _, site, _ = dirs
    root = _tree(tmp_path / "ns", "GENUINE")
    (root / "core" / "__init__.py").unlink()
    p = _run(root, site)
    assert p.returncode != 0 and "does not resolve inside code_root" in p.stderr, (p.returncode, p.stderr)


def test_core_imported_before_the_bootstrap_is_refused(tmp_path, dirs):
    root, site, marker = dirs
    shadow = _shadow(tmp_path / "shadow", marker)
    p = _run(root, site, prelude=f"import sys; sys.path.insert(0, {str(shadow)!r}); import core; sys.path.pop(0)")
    assert p.returncode != 0 and "imported before the signer bootstrap" in p.stderr, (p.returncode, p.stderr)
    assert "FORGED" not in p.stdout and "GENUINE" not in p.stdout


def test_dependencies_come_only_from_the_given_site_packages(tmp_path, dirs):
    """-S: no site directory is on sys.path except the verified one the entry appends (after the stdlib)."""
    root, site, _ = dirs
    (site / "trusted_dep.py").write_text("VALUE = 'from-verified-site'\n")
    (root / "core" / "attestation_signer.py").write_text(
        "import sys, json, trusted_dep\n"
        "def signer_main():\n"
        "    print(json.dumps([trusted_dep.VALUE, sys.flags.no_site, sys.flags.isolated, sys.path]))\n"
        "    return 0\n")
    p = _run(root, site)
    assert p.returncode == 0, p.stderr
    value, no_site, isolated, path = json.loads(p.stdout)
    assert (value, no_site, isolated) == ("from-verified-site", 1, 1)
    assert path[-2:] == [str(site), os.path.realpath(root)]
    assert not any(p_.endswith(("site-packages", "dist-packages")) for p_ in path[:-2]), path


def test_production_signer_runs_under_the_entry_with_real_cryptography():
    """The production core.attestation_signer of this checkout, started exactly as the policy argv does, with
    cryptography taken only from the directory that holds it: imports work under -I -S and an empty request is
    refused with the signer's own JSON reply (signing itself is covered end to end, see the module docstring)."""
    crypto = pytest.importorskip("cryptography")
    site = os.path.dirname(os.path.dirname(crypto.__file__))
    probe = ("import sys\n" + SIGNER_ENTRY.split("from core.attestation_signer", 1)[0].format(
        root=str(ROOT), site=site) + "from core import trusted_test_evidence as tte\n"
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        "k = Ed25519PrivateKey.generate(); s = k.sign(b'x'); k.public_key().verify(s, b'x')\n"
        "print(tte.__file__)\n")
    p = subprocess.run([PY, "-I", "-S", "-B", "-c", probe], capture_output=True, text=True, cwd="/")
    assert p.returncode == 0, p.stderr
    assert p.stdout.strip() == str(ROOT / "core" / "trusted_test_evidence.py")
    full = subprocess.run([PY, "-I", "-S", "-B", "-c", SIGNER_ENTRY.format(root=str(ROOT), site=site)],
                          input=b"", capture_output=True, cwd="/")
    reply = json.loads(full.stdout)
    assert full.returncode == 3 and "malformed signing request" in reply["refused"], (full.stdout, full.stderr)


def test_signer_does_not_execute_site_pth_files(tmp_path):
    import venv

    env_root = tmp_path / "venv"
    venv.EnvBuilder(with_pip=False).create(env_root)
    python = env_root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    site_packages = subprocess.check_output(
        [str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"], text=True).strip()
    marker = tmp_path / "pth-executed"
    (Path(site_packages) / "audit-exploit.pth").write_text(
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('executed')\n", encoding="utf-8")

    # Positive control: isolated mode alone still processes executable .pth files.
    control = subprocess.run([str(python), "-I", "-B", "-c", "pass"], capture_output=True, text=True)
    assert control.returncode == 0, control.stderr
    assert marker.read_text(encoding="utf-8") == "executed"
    marker.unlink()

    root = _tree(tmp_path / "root", "GENUINE")
    policy = {"python": str(python), "code_root": str(root), "site_packages": site_packages,
              "signer_uid": 61002, "signer_gid": 61002}
    argv = expected_signer_config(policy)["argv"]
    assert argv[:5] == [str(python), "-I", "-S", "-B", "-c"]
    result = subprocess.run(argv, capture_output=True, text=True, cwd="/")
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert result.stdout.strip() == "GENUINE"
    assert not marker.exists(), "signer interpreter executed a site .pth file"
