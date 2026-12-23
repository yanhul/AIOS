"""WS-C probe parent (test-only). Started with canary secrets in its INITIAL
environment; optionally builds a child environment through
core.process_env (which hardens the parent), then starts a same-UID child
that tries to read /proc/<ppid>/environ. Prints one JSON line."""
import json
import os
import subprocess
import sys

harden = sys.argv[1] == "harden"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if harden:
    from core.process_env import child_process_environment
    env = child_process_environment(caller="adapters.process.provider")
else:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
CHILD = r"""
import json, os
out = {}
try:
    with open(f"/proc/{os.getppid()}/environ", "rb") as fh:
        out["environ"] = fh.read().decode("utf-8", "replace")
except OSError as exc:
    out["error"] = type(exc).__name__
print(json.dumps(out))
"""
proc = subprocess.run([sys.executable, "-I", "-c", CHILD], env=env, capture_output=True, text=True, timeout=30)
child = json.loads(proc.stdout or "{}")
print(json.dumps({"child_env_has_canary": any("WS_C_CANARY" in v for v in env.values()),
                  "proc_error": child.get("error"),
                  "proc_has_canary": "WS_C_CANARY" in child.get("environ", "")}))
