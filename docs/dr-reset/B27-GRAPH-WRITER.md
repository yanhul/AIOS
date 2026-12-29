# B27: bind the existing one-shot public writer to a signed mission graph

The B13 writer now has an explicit reference `--graph-bound` mode. The same
review plan, one-effect contract, permit, scoped free model route and
independent verifier remain unchanged. It derives a one-node graph template
from the exact unbound contract, registers an owner-signed graph, and
registers the separately owner-signed bound contract. The kernel verifies
the graph at claim, submit and the receiver's final native local launch
gate. The same review plan cannot be rebound to a new graph or the legacy
unbound contract to gain another attempt.

A lost response is reconciled with B21's existing committed-receipt path;
only the same verified decision unlocks a terminal PASS. A STOP after
SUBMITTING but before admission to the receiver launch gate prevents the
provider Popen. It does not guarantee cancellation of a provider that has
already accepted the operation; preparation is not an external atomic
acceptance fence. An UNKNOWN operation is not resent. The operator graph
status query is redacted, read-only, authority NONE; a PASS with no proven
TERMINAL_PASS graph status is reported as HOLD.

The B13 command remains reference only. B27 binds the actual writer command
to a graph, but the tests use synthetic provider/decision fixtures, real
Git and anchored ledger. The B26 owner bridge is independently qualified
with the model-free graph fixture; B27 does not claim that the same
in-process reference writer has a production OS controller/receiver
deployment. No new model request, production install or publication.
