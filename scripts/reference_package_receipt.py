"""Verify an existing model-free reference archive against exact Git source.

This is packaging evidence only. It does not import or execute archive members,
install a service, authorize a release, or contact a provider.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
# The CI entrypoint is invoked directly, like the existing B32 gate.
sys.path.insert(0, str(ROOT))
from core.process_env import child_process_environment

SHA40 = re.compile(r"[0-9a-f]{40}")
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_MEMBER = 2_000_000


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args],
                          check=True, capture_output=True,
                          env=child_process_environment()).stdout


def verify(root, archive, candidate):
    if not SHA40.fullmatch(candidate) or git(root, "rev-parse", "HEAD").decode().strip() != candidate:
        raise ValueError("reference package candidate does not match HEAD")
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    if not SHA40.fullmatch(tree):
        raise ValueError("invalid source tree")
    registry = json.loads(git(root, "cat-file", "blob", candidate + ":contracts/vnext/ROUTES.json"))
    files = registry["reference_bundle_files"]
    if not isinstance(files, list) or len(files) != len(set(files)) or "MANIFEST.json" in files:
        raise ValueError("invalid pinned reference file list")
    with Path(archive).open("rb") as stream:
        raw = stream.read(MAX_ARCHIVE + 1)
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("reference archive too large")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members = z.infolist()
        names = [m.filename for m in members]
        if len(names) != len(set(names)) or set(names) != set(files) | {"MANIFEST.json"}:
            raise ValueError("reference archive member list mismatch")
        if any(m.file_size > MAX_MEMBER for m in members):
            raise ValueError("reference archive member too large")
        manifest_bytes = z.read("MANIFEST.json")
        manifest = json.loads(manifest_bytes)
        if (not isinstance(manifest, dict)
                or manifest != {"classification": "MODEL_FREE_REFERENCE_ONLY", "production": "HOLD",
                         "files": manifest.get("files")}
                or not isinstance(manifest["files"], dict)
                or set(manifest["files"]) != set(files)):
            raise ValueError("reference archive manifest/classification mismatch")
        for name in files:
            data = z.read(name)
            if manifest["files"][name] != {"sha256": digest(data), "bytes": len(data)}:
                raise ValueError("reference member manifest mismatch: " + name)
            if data != git(root, "cat-file", "blob", candidate + ":" + name):
                raise ValueError("reference member does not match pinned Git source: " + name)
    return {"schema": "aios.reference-package-evidence.v1",
            "classification": "MODEL_FREE_REFERENCE_ONLY", "production": "HOLD",
            "authority": "NONE", "candidate": candidate, "tree": tree,
            "archive": {"sha256": digest(raw), "bytes": len(raw), "files": len(files),
                        "manifestSha256": digest(manifest_bytes)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(ROOT, args.archive, args.candidate), sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"invalid reference package evidence: {exc}\n")


if __name__ == "__main__":
    main()
