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
# All three controllers are mandatory for AIOS. If one is missing, the scope is still set up with
# what exists so that AIOS can report the gap: AIOS itself refuses to run tests without it.
enable=""
for c in memory pids cpu; do
  if grep -qw "$c" "$cg/cgroup.controllers"; then
    enable="$enable +$c"
  else
    echo "worker_cgroup_scope: controller $c not delegated; AIOS will refuse to run worker tests" >&2
  fi
done
[ -n "$enable" ] && echo "$enable" > "$cg/cgroup.subtree_control"
[ -n "$enable" ] && echo "$enable" > "$cg/workers/cgroup.subtree_control"
AIOS_WORKER_CGROUP_V2_PARENT="$cg/workers"
export AIOS_WORKER_CGROUP_V2_PARENT
exec "$@"
