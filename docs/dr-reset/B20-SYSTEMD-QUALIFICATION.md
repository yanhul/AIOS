# B20: actual systemd qualification on the disposable Linux runner

B5/B15/B18 exercised separate Unix UID processes. B20 executes the same
adversarial test and restart/rollback scenarios through fresh systemd transient
units on the disposable hosted CI runner, with zero external model calls.

The disposable fixture creates its root-owned release, exact config and
per-role state below /run: PrivateTmp masks /tmp and /var/tmp. Two service
units run as distinct non-root accounts with a narrow shared IPC group,
NoNewPrivileges, empty capability bounding set, ProtectSystem=strict, private
temporary directories, AF_UNIX only, resource limits, and explicit private
write paths. Unit state and live /proc process identity, capability and
seccomp flags are checked at each start. The existing signed IPC probes check
actual caller UID, cross-role key isolation, negative authority while the
kernel is down, witness outage, restart, graph stop, and restored ledger denial.

The test is fail-closed if systemd is unavailable. No direct-process fallback
claims a systemd pass. All transient units are scoped by a fresh ID and
stopped before their fixture state and accounts are removed. This is a CI
qualification, not installing services on a shared VPS or production system.

InstaBox host preflight on 2026-12-29 showed PID 1 systemd, system and user
managers running, Linux x86-64, and 2.3 GiB free on /data. It does not prove
the independent custody or service deployment contract. Do not run the
disposable CI root fixture on that host. A separately authorized staged
installation requires immutable release/config paths, provisioned roles,
private storage, startup/restart tests, signed existing-store genesis and
rollback protection. Do not automatically reinitialize missing state.
Provider-side acceptance fencing and independently administered witness
remain production HOLD.
