# B25: actual SSH environment measurement (reference only)

B24's carrier-independent signed challenge is now transported by one bounded
OpenSSH command, with no alternate route. This is a **read-only observation**,
not remote mission dispatch, permission to start a process from an AI task,
or proof of production capability. Local and external cloud carriers remain
available through B24's explicit stdio protocol, not automatic fallbacks.

The operator prepares a private target file (0600 in a 0700 owner directory):
```json
{"schema":"aios.environment.ssh-target.v1","target":"lab-a",
 "host":"192.0.2.1","port":22,"user":"probe",
 "host_key":"<base64 wire blob of the pinned ssh-ed25519 host public key>",
 "ssh_sha256":"<64hex of trusted /usr/bin/ssh>",
 "identity_file":"/private/client-key","identity_sha256":"<64hex>",
 "timeout_seconds":15}
```
The address is IPv4 only in this bounded first carrier. No hostname discovery,
proxy, forwarding, agent, interactive authentication, arbitrary command, or
known-hosts fallback. The selected root-owned SSH binary and path chain must
be trusted and match its explicit digest. The private client identity is
read once and pinned by digest, used in a private temporary directory. The
server key pin is independently provisioned; never trust-on-first-use.
The application signing key is a **separate** previously registered public
key. A successful SSH login alone does not qualify any host.

On the remote host, the operator must provision a dedicated non-root account,
an authorized key restricted to a forced command, no forwarding/TTY, and a
fixed operator-owned wrapper that accepts only SSH_ORIGINAL_COMMAND
"aios-environment-measure-v1". The wrapper runs the B24 measure entrypoint
with the exact target, carrier ssh, workspace and private signing key paths
already provisioned on that host. It reads the bounded challenge on stdin,
prints the signed observation, and does not dispatch anything else. Do not
install or configure this automatically on a shared host.

Controller:
```
python -m scripts.dr_reset_environment_exchange \
  --challenge-file /private/challenge.json \
  --target-file /private/target.json --key-file /private/registered-host.pub
```
Only one attempt; timeout, invalid response, wrong host key, registered
signature mismatch, stale scope, source or boot drift fail closed. The local
SSH process is bounded and cleaned up; this is not proof of provider-side
cancellation. Timeout covers the transport; expiry is independently rechecked
on the signed response. Output is HOLD (3), DENIED (2), or
READY_FOR_NATIVE_RECHECK (0), always authority NONE.

Portable tests exercise both-stream/timeout bounds, injection/target
rejection and no fallback. The disposable GitHub Linux qualification also
starts an ephemeral loopback sshd with two distinct non-root accounts, forced
measurement, pinned SSH host key and separately registered application key.
It checks expected HOLD (no component role reports), wrong SSH key and wrong
registered key. That is real transport across separate process/user
boundaries, not an independent physical host, not current InstaBox evidence,
not actual Windows/WSL/cloud execution. No paid calls or external listener.
