"""L6 retirement policy: denied legacy operational routes, no executor."""
import json

RETIRED_SCRIPTS=frozenset({
    "scripts/ci_repair_apply.py","scripts/ci_repair_apply_attempt.py",
    "scripts/ci_repair_propose.py","scripts/ci_repair_publish.py",
    "scripts/ci_repair_reconcile.py","scripts/ci_repair_run_trusted_tests.py",
    "scripts/run_pcb_eda_durable.py","scripts/run_pcb_eda_schematic_durable.py",
    "research/daily_ecosystem_scan.py","research/absorption_pipeline.py",
    "research/absorption_executor.py","research/absorption_verifier.py",
    "research/absorption_runtime_proof.py","research/absorption_promotion.py",
    "research/absorption_repair.py","research/absorption_apply.py",
    "aios.py:snapshot","scripts/aios_authority_signer.py",
    "adapters/minimind/workload_entry.py","adapters/pcb_eda/adapter.py",
})
RETIRED_WORKFLOWS=frozenset({
    "ci-autonomous-repair.yml","notify-try-on-failure.yml","ci-per-run-watchdog.yml",
    "ci-wake-supervisor.yml","pcb-eda-durable.yml","aios-research-absorb.yml",
    "aios-replay-ledger-app-preflight.yml",
})

def blocked(route):
    print(json.dumps({"status":"BLOCKED","authority":"NONE","route":route,
        "reason":"legacy effect route retired; qualified signed vNext capability required"},
        sort_keys=True,separators=(",",":")))
    return 2
