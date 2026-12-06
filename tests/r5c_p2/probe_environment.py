#!/usr/bin/env python3
"""Read-only capability probe for the R5c P2 block-level crash harness.

This does not create loop devices, mount filesystems, load kernel modules, or
modify host state. A positive result is only a prerequisite check, never P2
crash-consistency evidence.
"""
import gzip
import json
import os
import shutil
import subprocess
from pathlib import Path

def run(argv):
    exe = shutil.which(argv[0])
    if not exe:
        return {"available": False, "reason": "not installed"}
    try:
        p = subprocess.run([exe, *argv[1:]], text=True, capture_output=True, timeout=8)
        return {"available": True, "returncode": p.returncode,
                "stdout": p.stdout[-4000:], "stderr": p.stderr[-2000:]}
    except Exception as e:
        return {"available": True, "error": type(e).__name__ + ": " + str(e)}

kernel = os.uname().release
config = ""
config_source = None
for candidate in (Path("/proc/config.gz"), Path("/boot") / ("config-" + kernel)):
    try:
        config = gzip.open(candidate, "rt").read() if str(candidate).endswith(".gz") else candidate.read_text()
        config_source = str(candidate)
        break
    except Exception:
        pass

dm_targets = run(["dmsetup", "targets"])
target_log_writes = "log-writes" in dm_targets.get("stdout", "")
cap_eff = 0
try:
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("CapEff:"):
            cap_eff = int(line.split()[1], 16)
            break
except Exception:
    pass

checks = {
    "kernel_release": kernel,
    "kernel_config_source": config_source,
    "config_dm_log_writes": next((line.strip() for line in config.splitlines()
                                  if "CONFIG_DM_LOG_WRITES" in line), "not exposed"),
    "cap_sys_admin": bool(cap_eff & (1 << 21)),
    "device_mapper_control": Path("/dev/mapper/control").exists(),
    "loop_control": Path("/dev/loop-control").exists(),
    "dm_log_writes_module": Path("/sys/module/dm_log_writes").exists(),
    "dm_mod_module": Path("/sys/module/dm_mod").exists(),
    "tools": {
        "dmsetup_targets": dm_targets,
        "losetup": run(["losetup", "-f"]),
        "mkfs.ext4": run(["mkfs.ext4", "-V"]),
        "mount": run(["mount", "--version"]),
    },
    "dm_log_writes_target_registered": target_log_writes,
}
required = [
    bool(cap_eff & (1 << 21)),
    Path("/dev/mapper/control").exists(),
    Path("/dev/loop-control").exists(),
    target_log_writes,
    dm_targets.get("returncode") == 0,
    shutil.which("losetup") is not None,
    shutil.which("mkfs.ext4") is not None,
]
checks["minimum_prerequisites_present"] = all(required)
checks["verdict"] = "PREREQUISITES_PRESENT_NOT_TESTED" if all(required) else "BLOCKED"
print(json.dumps(checks, indent=2, sort_keys=True))
