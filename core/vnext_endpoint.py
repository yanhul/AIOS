"""L2 strict JSON ingress for the model-free B1 API.

This parser and signature gate are transport-independent. A production service
must authenticate the OS/process boundary too. No socket or live provider here.
"""
import json
from core.vnext_authority import Denied, exact
from core.vnext_broker import FixtureBroker
from core import vnext_memory, vnext_repo_review, vnext_mission, vnext_experiment

MAX_BYTES = 131072


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Denied("duplicate JSON field")
        result[key] = value
    return result


def _nonfinite(_):
    raise Denied("nonfinite JSON")


class ReferenceEndpoint:
    def __init__(self, kernel):
        self.kernel = kernel
        self.broker = FixtureBroker(kernel)

    def handle(self, raw):
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
            raise Denied("invalid request size")
        try:
            message = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                                 parse_constant=_nonfinite)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise Denied("invalid JSON request") from exc
        if type(message) is not dict or type(message.get("request")) is not dict:
            raise Denied("invalid request")
        request = message["request"]
        exact(request, "signer kind body signature")
        kind = request["kind"]
        if kind == "claim":
            exact(message, "request permit")
            return self.kernel.claim(request, message["permit"])
        exact(message, "request")
        if kind == "experiment-exposure":
            return vnext_experiment.exposure(self.kernel,request)
        if kind == "experiment-coverage":
            return vnext_experiment.certify_coverage(self.kernel,request)
        if kind == "experiment-plan":
            return vnext_experiment.register(self.kernel,request)
        if kind == "experiment-freeze":
            return vnext_experiment.freeze(self.kernel,request)
        if kind == "experiment-stage":
            return vnext_experiment.observe(self.kernel,request)
        if kind == "experiment-status":
            return vnext_experiment.status(self.kernel,request)
        if kind == "mission-graph-plan":
            return vnext_mission.register(self.kernel,request)
        if kind == "mission-graph-status":
            return vnext_mission.status(self.kernel,request)
        if kind == "mission-graph-stop":
            return vnext_mission.stop(self.kernel,request)
        if kind == "contract":
            return self.kernel.register(request)
        if kind == "send":
            return self.broker.dispatch(request)
        if kind == "effect-status":
            return self.kernel.effect_status(request)
        if kind == "revoke":
            return self.kernel.revoke(request)
        if kind == "decision":
            return self.kernel.finalize(request)
        if kind == "artifact-decision":
            return self.kernel.finalize_artifact(request)
        if kind == "submit":
            return self.kernel.begin_cooperative(request)
        if kind == "unknown":
            return self.kernel.mark_unknown(request)
        if kind == "receiver-handoff":
            return self.kernel.prepare_receiver_handoff(request)
        if kind == "receiver-handoff-read":
            return self.kernel.read_receiver_handoff(request)
        if kind == "receiver-reconciliation-status":
            return self.kernel.receiver_reconciliation_status(request)
        if kind == "receipt":
            return self.kernel.receive_cooperative(request)
        if kind == "cf-route-admission":
            return self.kernel.register_cf_admission(request)
        if kind == "cf-qualification-withdraw":
            return self.kernel.withdraw_cf_qualification(request)
        if kind == "cf-send-open":
            return self.kernel.cf_send_open(request)
        if kind == "cf-send-admit":
            return self.kernel.cf_send_admit(request)
        if kind == "cf-send-outcome":
            return self.kernel.cf_send_outcome(request)
        if kind == "cf-bridge-session":
            return self.kernel.cf_bridge_hello(request)
        if kind == "cf-send-delivery":
            return self.kernel.cf_send_delivery(request)
        if kind == "memory-promote":
            return vnext_memory.promote(self.kernel,request)
        if kind == "memory-read":
            return vnext_memory.retrieve(self.kernel,request)
        if kind == "legacy-history":
            return vnext_memory.import_history(self.kernel,request)
        if kind == "legacy-history-read":
            return vnext_memory.history(self.kernel,request)
        if kind == "repo-review-plan":
            return vnext_repo_review.register(self.kernel,request)
        if kind == "repo-review-observation":
            return vnext_repo_review.observe(self.kernel,request)
        if kind == "repo-writer-rejection":
            return self.kernel.reject_repo_writer(request)
        if kind == "repo-writer-finalize":
            return self.kernel.finalize_repo_writer(request)
        if kind == "repo-review-run-admit":
            return vnext_repo_review.admit_run(self.kernel,request)
        if kind == "repo-review-decision":
            return vnext_repo_review.decide(self.kernel,request)
        if kind == "repo-review-status":
            return vnext_repo_review.status(self.kernel,request)
        if kind == "legacy-proposal":
            return vnext_memory.propose_legacy(self.kernel,request)
        raise Denied("unsupported request kind")
