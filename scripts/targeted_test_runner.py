"""Failure-fingerprint driven pytest runner with fail-closed full-suite fallback.

A targeted pass is never a release signal: a successful targeted run is
followed by the full suite. Unknown or unsafe fingerprints run the full suite
directly. A targeted failure stops early for a fast repair loop.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

# Executing this file directly sets sys.path[0] to scripts/, not the
# repository root. Add the resolved root before importing the AIOS packages.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.failure_fingerprint import build_failure_fingerprint, verify_failure_fingerprint
from core.ed25519_trace_attestation import verify_signed_gitlab_trace_attestation
from core.targeted_test_selection import FULL_PYTEST_COMMAND, select_pytest_targets


def _run(command: list[str], root: Path) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            cwd=str(root),
            text=True,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        output = f"{type(exc).__name__}: {exc}\n"
        print(output, end="")
        return {
            "command": command,
            "returncode": 127,
            "status": "ERROR",
            "error_type": type(exc).__name__,
            "output": output,
        }

    output = (completed.stdout or "") + (completed.stderr or "")
    print(output, end="" if output.endswith("\n") or not output else "\n")
    return {
        "command": command,
        "returncode": completed.returncode,
        "status": "PASS" if completed.returncode == 0 else "FAIL",
        "output": output,
    }


def run_targeted_then_full(
    repo_root: Path,
    artifact_dir: Path,
    failure_log: Path | None = None,
    pytest_args: list[str] | None = None,
    attestation_context: dict[str, Any] | None = None,
    fast_loop: bool = False,
) -> dict[str, Any]:
    root = repo_root.resolve(strict=True)
    artifact_dir.mkdir(parents=True, exist_ok=True)

    log_text = ""
    log_read_status = "NOT_PROVIDED"
    if failure_log is not None:
        try:
            log_text = failure_log.read_text(encoding="utf-8", errors="replace")
            log_read_status = "READ"
        except OSError:
            log_read_status = "UNREADABLE"

    fingerprint = build_failure_fingerprint(log_text)
    # Structural consistency only; this does not authenticate the log producer.
    try:
        verify_failure_fingerprint(fingerprint)
        fingerprint_integrity = "CONSISTENT"
    except (TypeError, ValueError):
        fingerprint = None
        fingerprint_integrity = "REJECTED"

    # No in-process caller-supplied trust context can authorize narrowing.
    # Sigstore verification remains BLOCKED until an independently operated
    # attestor and pinned verifier are integrated through a trusted boundary.
    attestation_status = "BLOCKED_INDEPENDENT_SIGSTORE_VERIFIER_UNAVAILABLE"
    attestation_verified = False

    if fingerprint is None:
        selection = {
            "mode": "FULL_SUITE",
            "nodeids": [],
            "command": list(FULL_PYTEST_COMMAND),
            "reason": "fingerprint_integrity_check_failed",
        }
    elif not attestation_verified and not fast_loop:
        selection = {
            "mode": "FULL_SUITE",
            "nodeids": [],
            "command": list(FULL_PYTEST_COMMAND),
            "reason": "independent_attestation_not_verified_release_gate",
        }
    else:
        selection = select_pytest_targets(fingerprint, root)
    extra_args = list(pytest_args or [])
    attempts: list[dict[str, Any]] = []

    if selection["mode"] == "TARGETED_THEN_FULL":
        targeted = _run([*selection["command"], *extra_args], root)
        attempts.append({key: value for key, value in targeted.items() if key != "output"})
        (artifact_dir / "targeted.log").write_text(targeted["output"], encoding="utf-8")
        if targeted["returncode"] != 0:
            result = {
                "schema": 1,
                "status": "TARGETED_EXECUTION_ERROR" if targeted["status"] == "ERROR" else "TARGETED_FAILED",
                "log_read_status": log_read_status,
                "fingerprint_integrity": fingerprint_integrity,
                "attestation_status": attestation_status,
                "fingerprint": fingerprint,
                "selection": selection,
                "attempts": attempts,
                "full_suite": "NOT_RUN_TARGETED_FAILED",
            }
            _write_manifest(artifact_dir, result)
            return result
        if fast_loop and not attestation_verified:
            result = {
                "schema": 1,
                "status": "TARGETED_PASS_NOT_RELEASE_SIGNAL",
                "log_read_status": log_read_status,
                "fingerprint_integrity": fingerprint_integrity,
                "attestation_status": attestation_status,
                "fingerprint": fingerprint,
                "selection": selection,
                "attempts": attempts,
                "full_suite": "NOT_RUN_FAST_LOOP",
            }
            _write_manifest(artifact_dir, result)
            return result

    full_command = [*FULL_PYTEST_COMMAND, *extra_args]
    full = _run(full_command, root)
    attempts.append({key: value for key, value in full.items() if key != "output"})
    (artifact_dir / "full-suite.log").write_text(full["output"], encoding="utf-8")

    result = {
        "schema": 1,
        "status": (
            "PASS" if full["returncode"] == 0
            else "FULL_SUITE_EXECUTION_ERROR" if full["status"] == "ERROR"
            else "FULL_SUITE_FAILED"
        ),
        "log_read_status": log_read_status,
        "fingerprint_integrity": fingerprint_integrity,
        "attestation_status": attestation_status,
        "fingerprint": fingerprint,
        "selection": selection,
        "attempts": attempts,
        "full_suite": full["status"],
    }
    _write_manifest(artifact_dir, result)
    return result


def _write_manifest(artifact_dir: Path, result: dict[str, Any]) -> None:
    target = artifact_dir / "result.json"
    temporary = artifact_dir / "result.json.tmp"
    temporary.write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(target)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--failure-log", type=Path)
    parser.add_argument("--fast-loop", action="store_true", help="Run mapped tests for a local repair loop; never a release signal.")
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path("artifacts/targeted-test-runner"),
    )
    parser.add_argument(
        "--pytest-arg",
        action="append",
        default=[],
        help="Additional pytest argument; may be supplied more than once.",
    )
    args = parser.parse_args(argv)

    result = run_targeted_then_full(
        repo_root=args.repo_root,
        artifact_dir=args.artifact_dir,
        failure_log=args.failure_log,
        pytest_args=args.pytest_arg,
        fast_loop=args.fast_loop,
    )
    print(json.dumps({key: value for key, value in result.items() if key != "fingerprint"}, indent=2))
    # Keep a fast-loop success distinct from a full-suite/release PASS.\n    if result["status"] == "PASS":\n        return 0\n    if result["status"] == "TARGETED_PASS_NOT_RELEASE_SIGNAL":\n        return 2\n    return 1


if __name__ == "__main__":
    raise SystemExit(main())
