"""Real multi-process race helper for tests (multiprocessing ``spawn``).

Threads share one interpreter and one lock table, so they cannot prove
cross-process safety.  This helper starts fresh OS processes with the
``spawn`` start method, holds them at a barrier, then lets them race one
target function.  Each child gets the same deployment trust anchors that
``tests/conftest.py`` installs for in-process tests.

Test-only: nothing in ``core/`` or ``adapters/`` may import this module.
"""
from __future__ import annotations

import importlib
import multiprocessing as mp
import os
import queue as _queue
import traceback
from dataclasses import dataclass
from typing import Any, Sequence

DEFAULT_TIMEOUT = 120.0


def trust_anchor_env() -> dict[str, str]:
    """The env-var trust anchors that ``tests/conftest.py`` sets (same sources)."""
    from core.effect_authority import PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV
    from core.provider_authority import PROVIDER_SIGNING_KEYS_ENV
    from core.provider_ed25519 import ED25519_KEYRING_ENV
    from tests.provider_keys import (
        ED25519_PUBLIC_KEYRING_JSON,
        KEYRING_JSON as PROVIDER_KEYRING_JSON,
        SIGNING_KEYS_JSON,
    )
    from tests.retry_issuers import KEYRING_JSON

    env = {
        RETRY_KEYRING_ENV: KEYRING_JSON,
        PROVIDER_KEYRING_ENV: PROVIDER_KEYRING_JSON,
        PROVIDER_SIGNING_KEYS_ENV: SIGNING_KEYS_JSON,
        "AIOS_EVIDENCE_SIGNING_SECRET": "unit-test-evidence-secret-32",
    }
    if ED25519_PUBLIC_KEYRING_JSON is not None:
        env[ED25519_KEYRING_ENV] = ED25519_PUBLIC_KEYRING_JSON
    try:
        from tests.authority_keys import TRUSTED_KEYS_JSON
    except ImportError:  # cryptography missing: authorize() then fails closed
        TRUSTED_KEYS_JSON = None
    if TRUSTED_KEYS_JSON is not None:
        env["AIOS_AUTHORITY_TRUSTED_KEYS"] = TRUSTED_KEYS_JSON
    return env


def install_trust_anchors() -> None:
    """Install conftest-equivalent anchors in this process (child side)."""
    for name in ("AIOS_AUTHORITY_SIGNING_KEY_FILE", "AIOS_AUTHORITY_SIGNING_KEY",
                 "AIOS_AUTHORITY_ATTESTATION_SECRET"):
        os.environ.pop(name, None)  # verifier process must not hold signing material
    os.environ.update(trust_anchor_env())
    # D8b-C: each worker is its own deployment as far as the test anchor is
    # concerned (its own authority store), so give it its own namespace.
    if os.environ.get("AIOS_ANCHOR_NAMESPACE"):
        os.environ["AIOS_ANCHOR_NAMESPACE"] += f"-w{os.getpid()}"
    try:
        from tests.authority_keys import signer
    except ImportError:  # pragma: no cover
        return
    import core.authority as authority
    authority._process_signer = signer()


@dataclass(frozen=True)
class WorkerResult:
    index: int
    pid: int
    outcome: str          # "ok" or the exception class name
    detail: Any           # return value, or exception message
    exitcode: int | None


def _child(index: int, target: str, args: tuple, barrier, results) -> None:
    pid = os.getpid()
    try:
        install_trust_anchors()
        module_name, func_name = target.split(":", 1)
        func = getattr(importlib.import_module(module_name), func_name)
        barrier.wait()
        value = func(*args)
        results.put((index, pid, "ok", value))
    except BaseException as exc:  # report every failure; never hang the parent
        detail = f"{exc}" if str(exc) else traceback.format_exc(limit=3)
        try:
            results.put((index, pid, type(exc).__name__, detail[:500]))
        except Exception:  # pragma: no cover - queue broken
            pass


def race(target: str, args_per_worker: Sequence[tuple], *,
         timeout: float = DEFAULT_TIMEOUT) -> list[WorkerResult]:
    """Run ``target`` ("module:function") once per args tuple, in parallel spawned processes.

    All workers start the call only after every worker reached the barrier.
    Raises ``TimeoutError`` (after terminating stragglers) if any worker
    does not finish, and ``RuntimeError`` if a worker died without a result.
    """
    if ":" not in target:
        raise ValueError("target must be 'module:function'")
    n = len(args_per_worker)
    if n < 2:
        raise ValueError("a race needs at least two workers")
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(n, timeout=timeout)
    results = ctx.Queue()
    procs = [ctx.Process(target=_child, args=(i, target, tuple(a), barrier, results), daemon=True)
             for i, a in enumerate(args_per_worker)]
    for p in procs:
        p.start()
    collected: dict[int, tuple] = {}
    try:
        while len(collected) < n:
            try:
                item = results.get(timeout=timeout)
            except _queue.Empty:
                break
            collected[item[0]] = item
        for p in procs:
            p.join(timeout)
    finally:
        stuck = [p for p in procs if p.is_alive()]
        for p in stuck:
            p.terminate()
            p.join(5)
    if stuck:
        raise TimeoutError(f"{len(stuck)} of {n} worker processes did not finish")
    missing = sorted(set(range(n)) - set(collected))
    if missing:
        raise RuntimeError(f"worker processes {missing} exited without a result "
                           f"(exitcodes {[procs[i].exitcode for i in missing]})")
    return [WorkerResult(i, collected[i][1], collected[i][2], collected[i][3], procs[i].exitcode)
            for i in range(n)]


def l6_dispatch(aios_dir: str, effect_id: str, actor: str, attempt_id: str, provider: str) -> str:
    """Worker target: one initial L6 dispatch attempt. Returns the resulting state."""
    from core.effect_authority import dispatch
    return dispatch(aios_dir, effect_id, actor, attempt_id, provider)["state"]
