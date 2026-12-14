#!/usr/bin/env python3
"""Re-check eea/requirements.lock against the PyPI JSON API (independent artifact metadata).

Every locked hash must be the published sha256 of a wheel file of exactly that name and version.
Exit 0 only if all match. Network access to pypi.org is required; no answer is a failure.
"""
import json
import re
import sys
import urllib.request
from pathlib import Path

LOCK = Path(__file__).resolve().parents[1] / "eea" / "requirements.lock"


def main(path=LOCK):
    bad = 0
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, ver = re.match(r"^([^=]+)==(\S+)", line).groups()
        want = set(re.findall(r"sha256:([0-9a-f]{64})", line))
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{ver}/json", timeout=30) as r:
            meta = json.load(r)
        published = {u["digests"]["sha256"]: u["filename"] for u in meta["urls"] if u["filename"].endswith(".whl")}
        missing = want - set(published)
        print(f"{name}=={ver}: {len(want)} hash(es) " + ("OK " + ",".join(published[h] for h in sorted(want))
                                                           if not missing else f"NOT PUBLISHED {sorted(missing)}"))
        bad += bool(missing)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else LOCK))
