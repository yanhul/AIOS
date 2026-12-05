#!/bin/bash
# usage: checker_bypass.sh <copy-of-repo-at-43e7a7c>  (do NOT run in real checkout)
cd "$1" || exit 1
run(){ python3 -I scripts/architecture_boundary_check.py --root . --strict | python3 -c "import json,sys;d=json.load(sys.stdin);print('$1','NEW=',[f['rule'] for f in d['new_findings']])"; }
p(){ printf '%s\n' "$2" > adapters/zz_probe.py; run "$1"; rm adapters/zz_probe.py; }
p control "from core.provider_authority import ProviderReceiptSigner"
p import-as "import core.provider_authority as pa"
p from-core "from core import provider_authority"
p private-attr "import core.effect_authority as ea; ea._validate_persisted_effect"
p importlib "import importlib; importlib.import_module('core.provider_ed25519')"
p hmac-mint "from core.effect_authority import provider_receipt_signature, RetryIssuerKeyring"
cp core/mutation.py /tmp/mut.bak; printf '\nexec("import subprocess")\n' >> core/mutation.py; run L5-exec; cp /tmp/mut.bak core/mutation.py
cp core/project.py /tmp/proj.bak; printf '\nfrom core.provider_ed25519 import Ed25519ReceiptSigner\n' >> core/project.py
p launder-X "from core.project import Ed25519ReceiptSigner"; cp /tmp/proj.bak core/project.py
