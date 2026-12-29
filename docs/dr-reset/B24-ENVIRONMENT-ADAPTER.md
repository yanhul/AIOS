# B24 environment adapter contract (reference, no deployment)

The stack separates environment discovery, native role qualification and action
authority. InstaBox is a carrier, not a required provider. The same bounded JSON
challenge/observation can be carried over an existing local process, authorized
SSH command channel or authorized cloud-exec interface. This CLI opens no
network connection and allocates no machines. An actual SSH/cloud host is not
qualified by the protocol test.

Each configured target has an operator-held identifier and registered Ed25519
public key. Issue a random short-lived challenge binding the target, carrier,
policy digest, exact commit/tree for every role, minimum workspace free space and
optional previously expected boot digest. The operator must deliberately
requalify a changed boot/target. A host-local trusted operator uses the
`measure` entrypoint under its actual non-root identity, exports only bounded
facts (architecture, kernel, hashed boot identity, actual local peer socket
roundtrip, procfs, free bytes), and signs the response. Controller `evaluate`
uses the locally retained challenge and registered public key, never a key or
challenge chosen by the response. The signed report expires after at most 120 s.

Role report format (each system produces its own diagnostic):
```
{"schema":"aios.environment.role.v1","component":"timon","profile":"native-strict",
 "status":"UNKNOWN","checks":{"native_fence":"PASS","unix_socket_denial":"UNKNOWN",
 "strict_enabled":"PASS"},"authority":"NONE"}
```
Strict required checks: Timon native_fence, unix_socket_denial, strict_enabled;
OpenDuet native_launcher, strict_probe, broker_boundary, stop_tracking;
Orchestra kernel_sandbox, privilege_drop, readonly_oracle. Unknown or missing
means HOLD, lab/development never qualify. Native Windows, macOS, WSL and
container are not inferred from labels; only Linux can enter this reference
precheck, and role-specific actual probes must qualify each instance. Neither
boot ID nor a signature proves the host is honest; operator key custody and
trusted native role diagnostics are prerequisites. Optional role report files
must be private, exact SHA-pinned from a trusted operator and associated with
a measured clean tracked source commit/tree; this is source identity, not an
attestation of arbitrary compiled/runtime dependencies. It cannot turn agent
claims into trusted evidence.

Example (all paths explicit, no InstaBox-specific path):
```
python -m scripts.dr_reset_environment issue --target lab-a --transport local \
  --pins-file /private/pins.json --policy-sha256 <64hex> --minimum-free-bytes 1073741824 > challenge.json
chmod 600 challenge.json
python -m scripts.dr_reset_environment measure --target lab-a --transport local \
  --workspace /private/workspace --key-file /private/host.key < challenge.json > observation.json
python -m scripts.dr_reset_environment evaluate --challenge-file /private/challenge.json \
  --key-file /private/registered-host.pub < observation.json
```
Issue with private umask and store the challenge under operator custody. Keys
are exact hex Ed25519 raw 32-byte files; both signing and registered verification
key files and the pin/challenge inputs must be owner-only, inside an owner-only directory; no automatic key
creation, enrollment or external transfer. `--roles-file` on measure accepts
a private JSON mapping of role to checkout, report_file and report_sha256; absent
roles remain UNKNOWN. Report files have the role schema above, not runtime
authority. Role source hashes and private report pin must match before signing.

Output `READY_FOR_NATIVE_RECHECK` never means dispatch permitted; existing
Timon strict-free native fence, OpenDuet broker/approval/epoch and Orchestra
trusted independent sandbox must recheck at actual execution. Status `HOLD`
(exit 3) is a legitimate measured result, `DENIED` (exit 2) rejects bad proof.
Repeated verification of the same live observation is read-only, not a reusable
execution capability. Do not add a new scheduler, privilege, remote execution,
model route, deployment, or task/STOP semantics to this diagnostic slice.
Production remains HOLD; no real new environment/provider or service installed.
