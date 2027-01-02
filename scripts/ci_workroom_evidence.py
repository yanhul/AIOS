"""Offline display-only conversion of pinned pytest JUnit and CI job log files.

The manifest's repository, Git IDs, job metadata and artifact identity are caller
assertions. This tool does not authenticate GitHub, certify a release, or verify
the bundle's commit graph. It reads local files and emits Workroom evidence v2.
The expected artifact SHA256 is also caller-asserted. The supported full-suite
log format is the pinned pytest step in .github/workflows/ci.yml with a count
summary before the next GitHub Actions command group, with the finalized
artifact upload name, ID and ZIP digest in the same upload step. Other formats are refused.
Run/attempt/job IDs and expected log digests are caller-supplied provenance,
not authenticated by this offline converter. Successful explicitly carried
jobs remain labeled as prior-attempt jobs in the v2 display.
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
MAX_LOG_BYTES = 32 * 1024 * 1024
# OpenDuet WR8 display-only evidence v2 LABEL grammar.
WR_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.()/-]{0,119}")
WR_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
WR_MAX_COUNT = 10_000_000
WR_MAX_JOBS = 30
WR_MAX_SNAPSHOT_BYTES = 65_536
JS_MAX_SAFE_INTEGER = 9_007_199_254_740_991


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


def check_artifact_upload(log_bytes, artifact):
    lines = [STAMP.sub("", line) for line in log_bytes.decode("utf-8").splitlines()]
    finalized = []
    step_start = 0
    for i, line in enumerate(lines):
        if line.startswith("##[group]Run "):
            step_start = i
        match = re.fullmatch(r"Artifact (aios-full-suite-\S+) has been successfully uploaded! Final size is [0-9]+ bytes\. Artifact ID is ([0-9]+)", line)
        if match:
            digests = [m[1] for prior in lines[step_start:i]
                       if (m := re.fullmatch(r"SHA256 digest of uploaded artifact zip is ([a-f0-9]{64})", prior))]
            finalized.append((match[1], int(match[2]), digests))
    if [(name, ident) for name, ident, _ in finalized] != [(artifact["name"], artifact["id"])]:
        raise ValueError("full-suite log artifact upload name/ID mismatch or ambiguity")
    if finalized[0][2] != [artifact["sha256"]]:
        raise ValueError("full-suite log artifact ZIP digest mismatch or ambiguity")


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

    task, repo, input_jobs = manifest["task"], manifest["repo"], manifest["jobs"]
    if (not isinstance(task, str) or not WR_LABEL.fullmatch(task)
            or not isinstance(repo, str) or not WR_REPO.fullmatch(repo)):
        raise ValueError("task/repo incompatible with Workroom v2")
    if not isinstance(input_jobs, list) or not 1 <= len(input_jobs) <= WR_MAX_JOBS:
        raise ValueError("job count incompatible with Workroom v2")
    candidate = manifest["candidate"]
    for name in ("base", "candidate", "tree"):
        if not re.fullmatch(r"[a-f0-9]{40}", manifest[name]):
            raise ValueError(f"invalid {name}")
    attempt = manifest["attempt"]
    run = manifest["run"]
    artifact = manifest["artifact"]
    if any(type(n) is not int or n <= 0 for n in (attempt, run, artifact["id"], artifact["run"], artifact["attempt"])):
        raise ValueError("invalid run/attempt/artifact ID")
    if run > JS_MAX_SAFE_INTEGER:
        raise ValueError("CI run incompatible with Workroom v2")
    if (artifact["name"] != f"aios-full-suite-{candidate}-{artifact['attempt']}"
            or manifest["ciSha"] != candidate or artifact["run"] != run
            or artifact["attempt"] > attempt):
        raise ValueError("artifact/run SHA or attempt mismatch")
    passed, skipped, failed = read_junit(local("junit"), artifact["sha256"])
    bundle_sha, size = hash_file(local("bundle"))
    if any(n < 0 or n > WR_MAX_COUNT for n in (size, passed, skipped, failed)):
        raise ValueError("bundle/test count incompatible with Workroom v2")
    jobs = []
    seen = set()
    seen_ids = set()
    reported = None
    full_suite_outcome = None
    for job in input_jobs:
        name = job["name"]
        if not isinstance(name, str) or not name or name in seen or job["outcome"] not in {
            "success", "failure", "cancelled", "skipped", "unknown",
        }:
            raise ValueError("invalid or duplicate job")
        seen.add(name)
        job_id, job_run, job_attempt = job["id"], job["run"], job["attempt"]
        if (any(type(n) is not int or n <= 0 for n in (job_id, job_run, job_attempt))
                or job_id in seen_ids or job_run != run or job["headSha"] != candidate
                or job_attempt > attempt):
            raise ValueError("invalid or mismatched job provenance")
        seen_ids.add(job_id)
        carried = job["carriedForward"]
        if (type(carried) is not bool or carried != (job_attempt < attempt)
                or (carried and job["outcome"] != "success")):
            raise ValueError("prior job must be explicitly carried forward as successful")
        # Retain exact log bytes. Oversize logs are refused, never truncated.
        with (directory / job["log"]).open("rb") as stream:
            log_bytes = stream.read(MAX_LOG_BYTES + 1)
        if len(log_bytes) > MAX_LOG_BYTES:
            raise ValueError("job log exceeds size limit")
        names = [STAMP.sub("", line).removeprefix("Complete job name: ")
                 for line in log_bytes.decode("utf-8").splitlines()
                 if STAMP.sub("", line).startswith("Complete job name: ")]
        if names != [name]:
            raise ValueError("job log name mismatch or ambiguity")
        if name == "full-suite":
            full_suite_outcome = job["outcome"]
            if job_attempt != artifact["attempt"]:
                raise ValueError("full-suite job attempt disagrees with artifact attempt")
            reported = read_reported(log_bytes)
            check_artifact_upload(log_bytes, artifact)
        digest = hashlib.sha256(log_bytes).hexdigest()
        if digest != job["logSha256"]:
            raise ValueError("job log SHA256 mismatch")
        display_name = f"{name} (carried from attempt {job_attempt})" if carried else name
        if not WR_LABEL.fullmatch(display_name):
            raise ValueError("job display name incompatible with Workroom v2")
        jobs.append({"name": display_name, "outcome": job["outcome"], "logSha256": digest})
    if len({job["name"] for job in jobs}) != len(jobs):
        raise ValueError("duplicate display job name")
    if "full-suite" not in seen:
        raise ValueError("full-suite job log is required")
    if reported != (passed, skipped, failed):
        raise ValueError("full-suite log summary disagrees with JUnit counts")
    # The pinned pytest step does not continue on errors. A later gate may
    # fail after pytest passes, but a successful job cannot contain pytest failures.
    if full_suite_outcome == "success" and failed:
        raise ValueError(f"full-suite marked success but pytest reports {failed} failures/errors")
    scope = (f"GitHub full-suite JUnit artifact {artifact['id']} "
             f"attempt {artifact['attempt']} of {attempt} (caller metadata)")
    if not WR_LABEL.fullmatch(scope):
        raise ValueError("scope incompatible with Workroom v2")
    # Two records of the same run, not independent test execution.
    result = {"schema": "workroom.evidence.v2", "handoff": {
        "task": manifest["task"], "repo": manifest["repo"],
        "base": manifest["base"], "candidate": candidate, "tree": manifest["tree"],
        "bundleSha256": bundle_sha, "bundleBytes": size,
        "reportedPass": reported[0], "reportedSkip": reported[1],
        "checkedPass": passed, "checkedSkip": skipped, "checkedFail": failed,
        "checkedScope": scope,
    }, "ci": {"repo": repo, "sha": candidate, "run": run, "jobs": jobs}}
    # Match importer serialized UTF-8 snapshot limit, including CLI newline.
    if len((json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")) > WR_MAX_SNAPSHOT_BYTES:
        raise ValueError("snapshot size incompatible with Workroom v2")
    return result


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
