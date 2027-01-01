"""Offline packing evidence only; archive members are never executed."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

from scripts.dr_reset_build_bundle import build
from scripts.reference_package_receipt import verify

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def reference(tmp_path):
    candidate = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    path = tmp_path / "reference.zip"
    built = build(ROOT, path)
    return path, candidate, built


def test_reference_receipt_binds_exact_source_and_archive(reference):
    path, candidate, built = reference
    receipt = verify(ROOT, path, candidate)
    assert receipt["authority"] == "NONE"
    assert receipt["production"] == "HOLD"
    assert receipt["classification"] == "MODEL_FREE_REFERENCE_ONLY"
    assert receipt["candidate"] == candidate
    assert receipt["tree"] == subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD^{tree}"], text=True).strip()
    assert receipt["archive"]["sha256"] == built["sha256"]
    assert receipt["archive"]["bytes"] == path.stat().st_size
    assert receipt["archive"]["files"] == built["files"]
    with zipfile.ZipFile(path) as z:
        assert receipt["archive"]["manifestSha256"] == hashlib.sha256(z.read("MANIFEST.json")).hexdigest()
    proc = subprocess.run([sys.executable, str(ROOT / "scripts/reference_package_receipt.py"),
                           "--archive", str(path), "--candidate", candidate],
                          text=True, capture_output=True, check=True)
    assert json.loads(proc.stdout) == receipt


@pytest.mark.parametrize("change", ["extra", "missing", "member", "member-and-manifest", "native"])
def test_reference_receipt_rejects_changed_package(reference, tmp_path, change):
    path, candidate, _ = reference
    with zipfile.ZipFile(path) as z:
        data = {name: z.read(name) for name in z.namelist()}
    name = "docs/dr-reset/B5-QUALIFICATION.md"
    if change == "extra":
        data["extra.txt"] = b"ordinary unrelated file"
    elif change == "missing":
        del data[name]
    elif change == "native":
        manifest = json.loads(data["MANIFEST.json"])
        manifest["classification"] = "NATIVE_STAGING_ONLY"
        data["MANIFEST.json"] = json.dumps(manifest).encode()
    else:
        data[name] += b"\nordinary changed document"
        if change == "member-and-manifest":
            manifest = json.loads(data["MANIFEST.json"])
            manifest["files"][name] = {"sha256": hashlib.sha256(data[name]).hexdigest(),
                                        "bytes": len(data[name])}
            data["MANIFEST.json"] = json.dumps(manifest).encode()
    changed = tmp_path / "changed.zip"
    with zipfile.ZipFile(changed, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for filename, raw in data.items():
            z.writestr(filename, raw)
    with pytest.raises(ValueError):
        verify(ROOT, changed, candidate)


def test_reference_receipt_rejects_wrong_candidate(reference):
    path, _, _ = reference
    with pytest.raises(ValueError, match="candidate"):
        verify(ROOT, path, "0" * 40)
