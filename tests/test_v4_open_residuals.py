"""v4 residuals, kept executable (strict xfail while open; an ordinary test once fixed).

* PUBKEY-SHAPE-01  the gateway public-key channel accepts a value with the shape of an Ed25519
                   private seed (64 hex). BLOCKED: needs an authority-controlled trust root.
* PROC-TREE-01     a descendant of a repository test command outlived the worker's timeout.
                   Fixed by core.worker_containment (user+PID namespace); kept here as an
                   ordinary regression test (adversarial suite: tests/test_worker_containment.py).
Synthetic values only.
"""
import json
import os
import signal
import sys

import pytest

from core.process_env import child_process_environment


@pytest.mark.xfail(strict=True, reason="PUBKEY-SHAPE-01 BLOCKED: no trust root; shape checks cannot tell a seed")
def test_seed_shaped_value_is_not_accepted_as_a_public_key(monkeypatch):
    seed_shaped = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"  # RFC 8032 test seed
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", json.dumps({"ed25519:k": seed_shaped}))
    env = child_process_environment(caller="core.gateway_effect_adapter.cli")
    assert "AIOS_GATEWAY_RETRY_PUBLIC_KEYS" not in env


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux PID namespace containment")
def test_descendant_does_not_outlive_the_worker_timeout(tmp_path):
    """PROC-TREE-01 (fixed): formerly strict-xfail. The descendant is located on the host by a
    marker in its argv; a pid written from inside the sandbox belongs to the sandbox PID
    namespace and cannot be checked from the host."""
    from core.agent_repair_worker import AgentRepairWorker
    marker = "aios-v4-residual-" + os.urandom(8).hex()
    expr = f"({marker[:10]!r} + {marker[10:]!r})"  # not literal in the parent's own argv
    code = ("import subprocess, sys, time\n"
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)', {expr}], start_new_session=True)\n"
            "time.sleep(30)\n")
    worker = AgentRepairWorker(str(tmp_path), object(), allowed_test_commands=((sys.executable, "-c", code),),
                               timeout_seconds=2)

    def marked():
        pids = []
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    if marker.encode() in open(f"/proc/{entry}/cmdline", "rb").read():
                        pids.append(int(entry))
                except OSError:
                    pass
        return pids

    try:
        result = worker.test()
        assert result.status == "FAIL" and result.details["results"][0]["outcome"] == "timeout"
        assert marked() == [], "descendant survived the worker timeout"
    finally:
        for pid in marked():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
