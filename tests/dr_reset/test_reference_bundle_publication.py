"""Reference archive publication: a failed build never leaves a final artifact."""
import hashlib
from pathlib import Path
import zipfile

import pytest

from scripts.dr_reset_build_bundle import build

ROOT = Path(__file__).resolve().parents[2]


def test_interrupted_bundle_build_has_no_final_file_and_can_retry(tmp_path, monkeypatch):
    output = tmp_path / "reference.zip"
    original = zipfile.ZipFile.writestr
    writes = 0

    def interrupted(archive, *args, **kwargs):
        nonlocal writes
        writes += 1
        if writes == 2:
            raise OSError("simulated archive write failure")
        return original(archive, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(zipfile.ZipFile, "writestr", interrupted)
        with pytest.raises(OSError, match="simulated archive write failure"):
            build(ROOT, output)
    assert writes == 2
    assert not output.exists()
    assert list(tmp_path.iterdir()) == []

    result = build(ROOT, output)
    assert result["production"] == "HOLD"
    assert result["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
        assert "MANIFEST.json" in archive.namelist()


def test_concurrent_output_creation_is_preserved(tmp_path, monkeypatch):
    output = tmp_path / "reference.zip"
    original = zipfile.ZipFile.writestr
    earlier_writer = b"output created by another build"
    created = False

    def concurrent(archive, *args, **kwargs):
        nonlocal created
        if not created:
            # The final path must still be absent during archive construction.
            with output.open("xb") as file:
                file.write(earlier_writer)
            created = True
        return original(archive, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "writestr", concurrent)
    with pytest.raises(FileExistsError):
        build(ROOT, output)
    assert created
    assert output.read_bytes() == earlier_writer
    assert list(tmp_path.iterdir()) == [output]
