#!/bin/sh
# Run a command with AIOS_WORKER_CGROUP_V2_PARENT pointing at a delegated cgroup v2 subtree.
#
# Use inside a cgroup the caller already owns with delegation, for example:
#   systemd-run --user --scope -p Delegate=yes -- scripts/worker_cgroup_scope.sh python -m pytest ...
# or as ExecStart wrapper of a service unit with Delegate=yes.
# It only writes inside that delegated cgroup (moves itself into a "leaf" child and enables
# memory/pids/cpu for a "workers" child). It never changes host cgroup policy; if delegation or
# a controller is missing it fails, and the worker then refuses to run tests (fail closed).
set -eu
rel=$(sed -n 's/^0:://p' /proc/self/cgroup)
cg="/sys/fs/cgroup${rel}"
[ -w "$cg/cgroup.procs" ] || { echo "worker_cgroup_scope: $cg is not delegated to $(id -u)" >&2; exit 3; }
mkdir -p "$cg/leaf" "$cg/workers"
echo $$ > "$cg/leaf/cgroup.procs"
enable=""
for c in memory pids cpu; do
  if grep -qw "$c" "$cg/cgroup.controllers"; then
    enable="$enable +$c"
  elif [ "$c" != cpu ]; then
    echo "worker_cgroup_scope: controller $c not delegated" >&2; exit 3
  else
    # cpu missing: AIOS refuses to run tests unless the operator sets the explicit waiver
    echo "worker_cgroup_scope: controller cpu not delegated (aggregate CPU quota unavailable)" >&2
  fi
done
echo "$enable" > "$cg/cgroup.subtree_control"
echo "$enable" > "$cg/workers/cgroup.subtree_control"
AIOS_WORKER_CGROUP_V2_PARENT="$cg/workers"
export AIOS_WORKER_CGROUP_V2_PARENT
exec "$@"
