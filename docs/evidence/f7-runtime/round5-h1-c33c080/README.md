# Round 5 — R4-H1 evidence (code commit c33c080f4762dae09f49feda9607a0bf19ed2f18, tree 94b43c8fc4132f0ea7c51238034be62cbc28cc4b)

Self-produced by the fixing agent on one host (root, kernel 6.18.44, Python 3.13.18, x86_64).
NOT independent: no independent trust anchor; needs independent re-run.

- repro_baseline.log: audit reproducer on 8e30386 -> VULNERABLE (target truncated to 0, root-owned file and dir created on host), exit 1
- repro_after.log: same reproducer on c33c080 -> setup refused (openat2 ELOOP), worker not run, host unchanged, exit 0
- tests_on_baseline.log: new regression file on 8e30386 -> 20 failed / 8 passed (sandbox cases fail on host-state assertions)
- tests_after.log: new file 28 passed; supervisor/sandbox set 164 passed
- Full suite on identical tree (pre-commit run): 1547 passed, 24 skipped, 0 failed (not re-run at the commit)
