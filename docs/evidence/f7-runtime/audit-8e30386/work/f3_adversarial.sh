#!/bin/bash
# F3 adversarial: (0) original test x3 for determinism; (A) orchestrator returns a shared cached signer reply
# (cross-run result mix-up) -> test must FAIL; (C) test hold removed -> reversed-completion assertion must be able to fail.
# Usage (root): f3_adversarial.sh <pristine-copy-of-HEAD>   (operates on scratch copies; never on the audited checkout)
set -u
SRC=$1; W=$(dirname "$0"); T="tests/test_f7_02_run_isolation.py::test_concurrent_real_signing_keeps_each_runs_identity"
run() { (cd "$1" && PYTHONDONTWRITEBYTECODE=1 timeout 900 python3 -m pytest -q -p no:cacheprovider "$T" 2>&1 | tail -1); }
for i in 1 2 3; do echo "orig#$i: $(run $SRC)"; done
A=$W/f3-mutA; rm -rf $A; cp -a $SRC $A; chmod -R go-w $A
python3 - "$A/core/independent_oracle.py" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
old="        return {\"refused\": f\"signer produced no reply (rc={run['returncode']}, signal={run['exit_signal']})\"}\n    return reply\n"
assert s.count(old)==1
s=s.replace(old, old.replace("    return reply\n","    _F3_CACHE.setdefault('r', reply)\n    return _F3_CACHE['r']\n"))
s=s.replace("def spawn_signer(", "_F3_CACHE = {}\n\n\ndef spawn_signer(",1); open(p,"w").write(s)
PY
echo "mutA(shared reply cache): $(run $A)"
C=$W/f3-mutC; rm -rf $C; cp -a $SRC $C; chmod -R go-w $C
python3 - "$C/tests/test_f7_02_run_isolation.py" <<'PY'
import sys; p=sys.argv[1]; s=open(p).read()
old="        if i == first and not second_done.wait(timeout=180):\n"
assert s.count(old)==1; s=s.replace(old,"        if False:\n"); open(p,"w").write(s)
PY
for i in 1 2 3; do echo "mutC(no hold)#$i: $(run $C)"; done
rm -rf $A $C
