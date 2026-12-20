"""Open v4 residuals, kept executable (strict xfail: a future fix XPASSes and must drop the marker).

* PUBKEY-SHAPE-01  the gateway public-key channel accepts a value with the shape of an Ed25519
                   private seed (64 hex). BLOCKED: needs an authority-controlled trust root.
* PROC-TREE-01     a descendant of a repository test command outlives the worker's timeout
                   (same UID, no PID namespace). BLOCKED: needs distinct-UID / PID-namespace
                   containment for AgentRepairWorker.test.
Synthetic values only.
"""
import json
import os
import signal
import sys
import time

import pytest

from core.process_env import child_process_environment


@pytest.mark.xfail(strict=True, reason="PUBKEY-SHAPE-01 BLOCKED: no trust root; shape checks cannot tell a seed")
def test_seed_shaped_value_is_not_accepted_as_a_public_key(monkeypatch):
    seed_shaped = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"  # RFC 8032 test seed
    monkeypatch.setenv("AIOS_GATEWAY_RETRY_PUBLIC_KEYS", json.dumps({"ed25519:k": seed_shaped}))
    env = child_process_environment(caller="core.gateway_effect_adapter.cli")
    assert "AIOS_GATEWAY_RETRY_PUBLIC_KEYS" not in env


@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
@pytest.mark.xfail(strict=True, reason="PROC-TREE-01 BLOCKED: no distinct-UID/PID-namespace containment")
def test_descendant_does_not_outlive_the_worker_timeout(tmp_path):
    from core.agent_repair_worker import AgentRepairWorker
    pidfile = tmp_path / "grandchild.pid"
    code = ("import subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)\n"
            f"open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
            "time.sleep(30)\n")
    worker = AgentRepairWorker(str(tmp_path), object(), allowed_test_commands=((sys.executable, "-c", code),),
                               timeout_seconds=2)
    try:
        worker.test()
    except Exception:  # the timeout surfaces as an exception today
        pass
    try:
        for _ in range(50):
            if pidfile.exists() and pidfile.read_text():
                break
            time.sleep(0.05)
        pid = int(pidfile.read_text())
        alive = True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            alive = False
        assert not alive, "descendant survived the worker timeout"
    finally:
        if pidfile.exists() and pidfile.read_text():
            try:
                os.kill(int(pidfile.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass
