#!/usr/bin/env python3
"""B32 CI gate: the real multi-UID receiver test must RUN (root), against the exact pinned Timon B31
checkout, with zero skips. A missing pin, non-root, zero collected tests, a skip or a failure is a
gate FAILURE (exit 1), never a pass. Runs on copies in a root-owned 0755 directory so the separate
fixture uids can read the exact committed bytes (git clone; commits/trees verified)."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

B31 = ("6df0fe0dcb6abc1497c617242b3acecca6513772", "879ceca5c20396599e0be81a2b1765f2aab5b477")
ROOT = Path(__file__).resolve().parents[1]
MIN_TESTS = 1

# This gate is invoked as a script, even when the checkout is shallow.
sys.path.insert(0, str(ROOT))
from core.process_env import child_process_environment


def git(*args, cwd=None):
    env = {**child_process_environment(), "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout.strip()


def fail(msg):
    print("B32 GATE FAIL: " + msg); return 1


def main():
    if os.geteuid() != 0:
        return fail("not root: the multi-UID test cannot run")
    timon = Path(os.environ.get("B32_TIMON_CHECKOUT", ""))
    if not timon.is_dir() or git("-C", str(timon), "rev-parse", "HEAD", "HEAD^{tree}").split() != list(B31):
        return fail("pinned Timon B31 checkout missing or not exact")
    head = git("-C", str(ROOT), "rev-parse", "HEAD", "HEAD^{tree}").split()
    base = Path(tempfile.mkdtemp(prefix="b32-ci-", dir="/tmp")); os.chmod(base, 0o755)
    try:
        t, a = base / "timon", base / "aios"
        git("clone", "-q", "--no-hardlinks", str(timon), str(t)); git("-C", str(t), "checkout", "-q", "--detach", B31[0])
        git("clone", "-q", "--no-hardlinks", str(ROOT), str(a)); git("-C", str(a), "checkout", "-q", "--detach", head[0])
        if git("-C", str(t), "rev-parse", "HEAD", "HEAD^{tree}").split() != list(B31) or \
                git("-C", str(a), "rev-parse", "HEAD", "HEAD^{tree}").split() != head:
            return fail("copied checkouts are not the exact commits/trees")
        subprocess.run(["chmod", "-R", "a+rX", str(base)], check=True, env=child_process_environment())
        xml = base / "junit.xml"
        env = {**child_process_environment(), "B32_TIMON_CHECKOUT": str(t), "B32_REQUIRE_MULTIUID": "1",
               "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "b32_multiuid", "-rA",
                               "--junitxml", str(xml), "tests/dr_reset/test_b32_cf_bridge_receiver.py"], cwd=a, env=env)
        suite = ET.parse(xml).getroot()
        suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
        counts = {k: int(suite.get(k, 0)) for k in ("tests", "failures", "errors", "skipped")}
        print("B32 GATE counts:", counts, "timon", B31[0], "aios", head[0])
        if proc.returncode != 0 or counts["tests"] < MIN_TESTS or counts["failures"] or counts["errors"] or counts["skipped"]:
            return fail("multi-UID test did not pass with zero skips")
        print("B32 GATE PASS (this is test evidence for review, not production GO)")
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
