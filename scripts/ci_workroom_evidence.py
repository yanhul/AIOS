"""Offline display-only conversion of pinned pytest JUnit and CI job log files.

The manifest's repository, Git IDs, job metadata and artifact identity are caller
assertions. This tool does not authenticate GitHub, certify a release, or verify
the bundle's commit graph. It reads local files and emits Workroom evidence v2.
The expected artifact SHA256 is also caller-asserted. The supported full-suite
log format is the pinned pytest step in .github/workflows/ci.yml with a count
summary before the next GitHub Actions command group. Other formats are refused.
"""
import argparse
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

MAX_XML = 32 * 1024 * 1024


def read_junit(path, expected_sha256):
    with Path(path).open("rb") as stream:
        zipped = stream.read(MAX_XML + 1)
    if len(zipped) > MAX_XML or hashlib.sha256(zipped).hexdigest() != expected_sha256:
        raise ValueError("JUnit ZIP size or SHA256 mismatch")
    with zipfile.ZipFile(io.BytesIO(zipped)) as archive:
        names = archive.infolist()
        if len(names) != 1 or names[0].filename != "aios-full-suite.xml":
            raise ValueError("expected one aios-full-suite.xml member")
        if names[0].file_size > MAX_XML:
            raise ValueError("JUnit artifact exceeds size limit")
        with archive.open(names[0]) as stream:
            data = stream.read(MAX_XML + 1)
        if len(data) > MAX_XML:
            raise ValueError("JUnit artifact exceeds size limit")
    if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)", data, re.I):
        raise ValueError("DTD/entity declarations are not supported")
    root = ET.fromstring(data)
    if root.tag != "testsuites" or len(root) != 1 or root[0].tag != "testsuite":
        raise ValueError("expected standard pytest single-suite JUnit")
    suite = root[0]
    declared = {k: int(suite.attrib[k]) for k in ("tests", "skipped", "failures", "errors")}
    actual = {"tests": 0, "skipped": 0, "failures": 0, "errors": 0}
    for case in suite:
        if case.tag in {"properties", "system-out", "system-err"}:
            continue
        if case.tag != "testcase":
            raise ValueError("unexpected suite child")
        actual["tests"] += 1
        outcomes = [x.tag for x in case if x.tag in {"failure", "error", "skipped"}]
        if len(outcomes) > 1:
            raise ValueError("multiple testcase outcomes")
        if outcomes:
            actual[{"failure": "failures", "error": "errors", "skipped": "skipped"}[outcomes[0]]] += 1
    if actual != declared or actual["tests"] == 0:
        raise ValueError("JUnit summary disagrees with testcase counts or is empty")
    return (actual["tests"] - actual["skipped"] - actual["failures"] - actual["errors"],
            actual["skipped"], actual["failures"] + actual["errors"])


FULL_STEP = '##[group]Run python -m pytest -q --strict-markers -rs --junitxml="$RUNNER_TEMP/aios-full-suite.xml"'
SUMMARY = re.compile(r"((?:[0-9]+ (?:passed|skipped|failed|error|errors|warning|warnings)(?:, )?)+) in [0-9]+(?:\.[0-9]+)?s(?: \([0-9:]+\))?")
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ")


def read_reported(log_bytes):
    lines = [STAMP.sub("", line) for line in log_bytes.decode("utf-8").splitlines()]
    starts = [i for i, line in enumerate(lines) if line == FULL_STEP]
    if len(starts) != 1:
        raise ValueError("missing or ambiguous full-suite log step")
    tail = lines[starts[0] + 1:]
    end = next((i for i, line in enumerate(tail) if line.startswith("##[group]Run ")), None)
    if end is None:
        raise ValueError("full-suite step boundary missing")
    matches = [SUMMARY.fullmatch(line) for line in tail[:end]]
    matches = [match for match in matches if match]
    if len(matches) != 1:
        raise ValueError("missing, unsupported or ambiguous full-suite pytest summary")
    counts = {}
    for part in matches[0].group(1).split(", "):
        number, label = part.split(" ")
        label = {"error": "errors", "warning": "warnings"}.get(label, label)
        if label in counts:
            raise ValueError("duplicate pytest summary count")
        counts[label] = int(number)
    return (counts.get("passed", 0), counts.get("skipped", 0),
            counts.get("failed", 0) + counts.get("errors", 0))


def hash_file(path):
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def convert(manifest, directory):
    def local(name):
        return directory / manifest[name]

    candidate = manifest["candidate"]
    for name in ("base", "candidate", "tree"):
        if not re.fullmatch(r"[a-f0-9]{40}", manifest[name]):
            raise ValueError(f"invalid {name}")
    attempt = manifest["attempt"]
    run = manifest["run"]
    artifact = manifest["artifact"]
    if any(type(n) is not int or n <= 0 for n in (attempt, run, artifact["id"])):
        raise ValueError("invalid run/attempt/artifact ID")
    if artifact["name"] != f"aios-full-suite-{candidate}-{attempt}" or manifest["ciSha"] != candidate:
        raise ValueError("artifact/run SHA or attempt mismatch")
    passed, skipped, failed = read_junit(local("junit"), artifact["sha256"])
    bundle_sha, size = hash_file(local("bundle"))
    jobs = []
    seen = set()
    reported = None
    for job in manifest["jobs"]:
        name = job["name"]
        if not isinstance(name, str) or not name or name in seen or job["outcome"] not in {
            "success", "failure", "cancelled", "skipped", "unknown",
        }:
            raise ValueError("invalid or duplicate job")
        seen.add(name)
        if name == "full-suite":
            log_bytes = (directory / job["log"]).read_bytes()
            reported = read_reported(log_bytes)
            digest = hashlib.sha256(log_bytes).hexdigest()
        else:
            digest, _ = hash_file(directory / job["log"])
        jobs.append({"name": name, "outcome": job["outcome"], "logSha256": digest})
    if "full-suite" not in seen:
        raise ValueError("full-suite job log is required")
    if reported != (passed, skipped, failed):
        raise ValueError("full-suite log summary disagrees with JUnit counts")
    # Two records of the same run, not independent test execution.
    return {"schema": "workroom.evidence.v2", "handoff": {
        "task": manifest["task"], "repo": manifest["repo"],
        "base": manifest["base"], "candidate": candidate, "tree": manifest["tree"],
        "bundleSha256": bundle_sha, "bundleBytes": size,
        "reportedPass": reported[0], "reportedSkip": reported[1],
        "checkedPass": passed, "checkedSkip": skipped, "checkedFail": failed,
        "checkedScope": f"GitHub full-suite JUnit artifact {artifact['id']}",
    }, "ci": {"repo": manifest["repo"], "sha": candidate, "run": run, "jobs": jobs}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="local metadata JSON; file paths relative to its directory")
    args = parser.parse_args()
    try:
        result = convert(json.loads(args.manifest.read_text()), args.manifest.parent)
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"invalid evidence: {exc}\n")


if __name__ == "__main__":
    main()
