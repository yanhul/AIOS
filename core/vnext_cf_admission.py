"""B30: AIOS admission for the B29 Timon Cloudflare Workers AI route.

Pure validation helpers. The authority (ledger events, W fences, one-shot
reservations) stays in core.vnext_authority.Kernel; this module never grants.

Fail-closed rules (production default HOLD):
  * The AIOS qualification registry is EMPTY in this release
    (CF_QUALIFIED_ROUTES), mirroring B29's empty CLOUDFLARE_QUALIFIED_MODELS and
    CLOUDFLARE_FREE_EVIDENCE_SOURCES. An entry can only be injected by trusted
    Kernel wiring; fixtures do that, production does not.
  * A route is admitted only by an owner-signed, operation-bound admission that
    names the exact registered qualification digest, route binding, Timon pin,
    roster, receiver instance, native profile digest, explicit opt-in, an owner
    send budget and a validity window. Caller-supplied route text or cost=0 is
    never an admission.
  * Every provider send needs fresh positive FREE hard-cap evidence signed by
    the registered evidence-source key, observed inside that gate's own window
    (B29 `evidenceProblem` semantics; no age parameter is invented here).
  * The provider token never reaches AIOS: the native environment may carry only
    the per-launch loopback broker capability (B29 `cloudflareOpencodeConfig`).

There is NO production bridge from Timon's broker to these gates at the pinned
Timon commit (broker receipts are stderr only, evidence source is null). The
only bridge is the fixture one under tests/. Production therefore stays HOLD.
"""
import hashlib
import json
import re
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FAMILY = "cloudflare-workers-ai"
NAMESPACE = "timon-cloudflare-workers-ai"
ENDPOINT_TEMPLATE = "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions"
PROVIDER_NPM = "@ai-sdk/openai-compatible"
PROVIDER_NAME = "Timon Cloudflare Workers AI broker"
# The B29 commit/tree whose route contract this admission mirrors (independently
# CI-qualified by Dot, run 52743972784). A different Timon pin is a different route.
B29_TIMON_COMMIT = "db09a2caea834e84558ff9cb1f9ac27f74bc2d4b"
B29_TIMON_TREE = "c1b7c17924ff5a5ace9b14c3bbd5b2c31858a0b5"
QUALIFICATION_VERSION = "aios.cf-qualification.v1"
ADMISSION_VERSION = "aios.cf-route-admission.v1"
# B32: explicit v2 API for the Timon B31 authenticated bridge (`timon.cf-bridge.v1`). A v2
# qualification names the B31 Timon pin (staging GO offline by Dot, CI 52784335702); a v2 admission
# names only a v2 qualification; an effect admitted under v1 never runs v2 operations and vice versa.
QUALIFICATION_VERSION_V2 = "aios.cf-qualification.v2"
ADMISSION_VERSION_V2 = "aios.cf-route-admission.v2"
B31_TIMON_COMMIT = "6df0fe0dcb6abc1497c617242b3acecca6513772"
B31_TIMON_TREE = "879ceca5c20396599e0be81a2b1765f2aab5b477"
API_V2 = "aios.cf-send.v2"
BRIDGE_VERSION = "timon.cf-bridge.v1"
PINS = {QUALIFICATION_VERSION: (None, None), QUALIFICATION_VERSION_V2: (B31_TIMON_COMMIT, B31_TIMON_TREE)}
ADMISSION_FOR = {ADMISSION_VERSION: QUALIFICATION_VERSION, ADMISSION_VERSION_V2: QUALIFICATION_VERSION_V2}
EVIDENCE_VERSION = "cloudflare-free-evidence.v1"
OPT_IN = "explicit-cf-for-this-operation"
# Release data: EMPTY by design. Owner must supply a vouched model and an
# authoritative account-bound free hard-cap evidence source first (B29 HOLD).
CF_QUALIFIED_ROUTES = ()
# Hard structural ceiling on an owner-signed send budget (a refusal bound,
# never a default: the admission must name its own value).
MAX_SEND_BUDGET = 8
QUAL_KEYS = ("version family model account_sha256 token_id endpoint timon_commit timon_tree "
             "binding_sha256 evidence_source evidence_key request_timeout_ms").split()
ROUTE_KEYS = "family model opencode_model account_sha256 token_id endpoint timon_commit timon_tree binding_sha256".split()
ADMISSION_KEYS = ("version store contract effect route qualification roster issuer receiver receiver_instance "
                  "profile_sha256 opt_in max_provider_sends not_before deadline").split()
EVIDENCE_KEYS = ("version source authoritative account_id token_id model plan provider_hard_cap "
                 "paid_models_accessible observed_at").split()
# B29 BrokerOutcome, exact.
OUTCOMES = frozenset(("completed held refused-local refused-stopped aborted-before-send quota-terminal "
                      "paid-only-terminal capacity-terminal http-terminal unknown-timeout unknown-transport "
                      "unknown-truncated unknown-invalid unknown-cancelled unknown-undelivered route-violation").split())
RECEIPT_KEYS = "seq at outcome status code requestSha256 upstream reason".split()
CF_MODEL = re.compile(r"@(?:cf|hf)/[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,127}\Z")
ACCOUNT_ID = re.compile(r"[0-9a-f]{32}\Z")
TOKEN_ID = re.compile(r"[0-9a-f]{16}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
SOURCE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z")
BROKER_URL = re.compile(r"http://127\.0\.0\.1:([0-9]{1,5})/v1\Z")
CAPABILITY = re.compile(r"[0-9a-f]{64}\Z")  # B29 randomBytes(32).toString('hex')


class CfDenied(ValueError):
    """Raised as authority.Denied by the Kernel wrapper; fail closed."""


def _canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _digest(body):
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def _exact(body, keys, what):
    if type(body) is not dict or set(body) != set(keys):
        raise CfDenied(what + ": unexpected or missing fields")


def _int(value, what, minimum=1):
    if type(value) is not int or value < minimum:
        raise CfDenied(what + ": not a bounded integer")


def endpoint_for(account_id):
    if type(account_id) is not str or not ACCOUNT_ID.fullmatch(account_id):
        raise CfDenied("account id is not 32 lowercase hex")
    return ENDPOINT_TEMPLATE.replace("{account_id}", account_id)


def validate_qualification(entry):
    """One registered, independently qualified route identity. Returns digest."""
    _exact(entry, QUAL_KEYS, "qualification")
    if entry["version"] not in PINS or entry["family"] != FAMILY:
        raise CfDenied("qualification version/family")
    if type(entry["model"]) is not str or not CF_MODEL.fullmatch(entry["model"]):
        raise CfDenied("qualification model shape")
    for key in ("account_sha256", "binding_sha256"):
        if type(entry[key]) is not str or not HEX64.fullmatch(entry[key]):
            raise CfDenied("qualification " + key)
    if type(entry["token_id"]) is not str or not TOKEN_ID.fullmatch(entry["token_id"]):
        raise CfDenied("qualification token id")
    if type(entry["endpoint"]) is not str or not entry["endpoint"].startswith("https://api.cloudflare.com/client/v4/accounts/") \
            or not entry["endpoint"].endswith("/ai/v1/chat/completions"):
        raise CfDenied("qualification endpoint is not the fixed B29 egress")
    account = entry["endpoint"][len("https://api.cloudflare.com/client/v4/accounts/"):-len("/ai/v1/chat/completions")]
    if endpoint_for(account) != entry["endpoint"] or hashlib.sha256(account.encode()).hexdigest() != entry["account_sha256"]:
        raise CfDenied("qualification endpoint/account mismatch")
    for key in ("timon_commit", "timon_tree"):
        if type(entry[key]) is not str or not HEX40.fullmatch(entry[key]):
            raise CfDenied("qualification Timon pin")
    pin = (B29_TIMON_COMMIT, B29_TIMON_TREE) if entry["version"] == QUALIFICATION_VERSION else PINS[entry["version"]]
    if (entry["timon_commit"], entry["timon_tree"]) != pin:
        raise CfDenied("qualification is not for the independently qualified Timon pin of its version")
    if type(entry["evidence_source"]) is not str or not SOURCE_ID.fullmatch(entry["evidence_source"]):
        raise CfDenied("qualification evidence source")
    if type(entry["evidence_key"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", entry["evidence_key"]):
        raise CfDenied("qualification evidence key")
    # Owner value; no default anywhere in code (B29: binding request_timeout_ms).
    _int(entry["request_timeout_ms"], "qualification request_timeout_ms")
    return _digest(entry)


def freeze_registry(entries):
    if type(entries) not in (tuple, list):
        raise CfDenied("qualification registry must be a sequence")
    out = {}
    keys = set()
    sources = {}
    for entry in entries:
        d = validate_qualification(entry)
        # B34: an evidence source identity is ONE signer: one source id <-> one key. A source id bound to
        # two keys (or a key shared by two source ids or two entries) is ambiguous trust wiring: refused.
        source = entry["evidence_source"]
        if source in sources and sources[source] != entry["evidence_key"]:
            raise CfDenied("evidence source id bound to two different keys")
        if d in out or entry["evidence_key"] in keys:
            raise CfDenied("duplicate qualification or shared evidence key")
        sources[source] = entry["evidence_key"]
        keys.add(entry["evidence_key"])
        out[d] = MappingProxyType(dict(entry))
    return MappingProxyType(out)


REGISTRY_TRUST_VERSION = "aios.trust.cf-qualifications.v1"


def registry_trust_root(registry):
    """B34: domain-separated, order-independent commitment to a frozen NON-EMPTY qualification registry.

    Each element is the SHA-256 of the entry's full canonical content (every field: key, model, timeout,
    pins, ...), sorted, so an equivalent reordering commits identically and any add/remove/change does not.
    """
    if not registry:
        raise CfDenied("an empty qualification registry has no CF trust root")
    return {"version": REGISTRY_TRUST_VERSION, "qualifications": sorted(_digest(dict(e)) for e in registry.values())}


def route_of(entry):
    return {"family": entry["family"], "model": entry["model"], "opencode_model": NAMESPACE + "/" + entry["model"],
            "account_sha256": entry["account_sha256"], "token_id": entry["token_id"], "endpoint": entry["endpoint"],
            "timon_commit": entry["timon_commit"], "timon_tree": entry["timon_tree"],
            "binding_sha256": entry["binding_sha256"]}


def admission_problem(body, *, registry, contract, contract_digest, effect, roster, now):
    """None if this owner admission binds exactly this operation's context."""
    if type(body) is not dict or set(body) != set(ADMISSION_KEYS):
        return "admission fields are not exactly the expected ones"
    if body["version"] not in ADMISSION_FOR:
        return "admission version"
    if body["opt_in"] != OPT_IN:
        return "admission lacks explicit opt-in for this operation"
    if (body["contract"], body["effect"], body["store"]) != (contract_digest, effect, contract["store"]):
        return "admission is for another contract/effect/store"
    entry = registry.get(body["qualification"]) if type(body["qualification"]) is str else None
    if entry is None:
        return "qualification is not registered (HOLD)"
    if entry["version"] != ADMISSION_FOR[body["version"]]:
        return "admission and qualification API versions differ (no v1/v2 mixing)"
    if body["route"] != route_of(entry):
        return "admission route differs from the registered qualification"
    if body["roster"] != roster:
        return "admission roster/issuer key set differs"
    if (body["issuer"], body["receiver"], body["receiver_instance"]) != (
            contract["issuer"], contract["receiver"], contract["receiver_instance"]):
        return "admission issuer/receiver/instance differs"
    if type(body["profile_sha256"]) is not str or not HEX64.fullmatch(body["profile_sha256"]):
        return "admission profile digest"
    budget = body["max_provider_sends"]
    if type(budget) is not int or not 1 <= budget <= MAX_SEND_BUDGET:
        return "admission send budget missing or out of bounds"
    nb, dl = body["not_before"], body["deadline"]
    if type(nb) is not int or type(dl) is not int or not 0 <= nb < dl:
        return "admission validity window"
    if dl > contract["expires"]:
        return "admission deadline exceeds contract expiry"
    if now < nb:
        return "admission not yet valid"
    if now >= dl:
        return "admission expired"
    return None


def evidence_problem(raw, source, query, started_ms, ended_ms):
    """Mirror of B29 strict-cloudflare-route.ts evidenceProblem (db09a2c)."""
    if type(raw) is not dict:
        return "evidence is not an object"
    if set(raw) != set(EVIDENCE_KEYS):
        return "evidence fields are not exactly the expected ones"
    if raw["version"] != EVIDENCE_VERSION:
        return "evidence version is unknown"
    if raw["source"] != source:
        return "evidence names another source"
    if raw["authoritative"] is not True:
        return "evidence is not authoritative"
    if raw["account_id"] != query["account_id"]:
        return "evidence is for another account"
    if raw["token_id"] != query["token_id"]:
        return "evidence is for another token"
    if raw["model"] != query["model"]:
        return "evidence is for another model"
    if raw["plan"] != "workers-free":
        return "evidence does not show the Workers Free plan"
    if raw["provider_hard_cap"] is not True:
        return "evidence does not show a provider-enforced hard cap"
    if raw["paid_models_accessible"] is not False:
        return "evidence does not show paid usage disabled"
    t = raw["observed_at"]
    if type(t) is not int or t < started_ms or t > ended_ms:
        return "evidence is not fresh (not observed during this check)"
    return None


def verify_evidence(envelope, entry, version, started_ms, ended_ms):
    """Signed by the registered evidence-source key; returns verified body."""
    if type(envelope) is not dict or set(envelope) != {"signer", "kind", "body", "signature"}:
        raise CfDenied("evidence envelope shape")
    if envelope["kind"] != "cf-free-evidence" or envelope["signer"] != entry["evidence_source"]:
        raise CfDenied("evidence signer/kind")
    sig = envelope["signature"]
    if type(sig) is not str or not re.fullmatch(r"[0-9a-f]{128}", sig):
        raise CfDenied("evidence signature encoding")
    payload = {"version": version, "kind": "cf-free-evidence", "signer": envelope["signer"], "body": envelope["body"]}
    try:
        encoded = _canonical(payload).encode()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["evidence_key"])).verify(bytes.fromhex(sig), encoded)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise CfDenied("evidence signature invalid") from exc
    body = json.loads(encoded)["body"]
    account = entry["endpoint"][len("https://api.cloudflare.com/client/v4/accounts/"):-len("/ai/v1/chat/completions")]
    problem = evidence_problem(body, entry["evidence_source"],
                               {"account_id": account, "token_id": entry["token_id"], "model": entry["model"]},
                               started_ms, ended_ms)
    if problem:
        raise CfDenied("HOLD before inference: " + problem)
    return body


def validate_broker_receipt(receipt):
    """Shape of a B29 BrokerReceipt (fields exact; never content/credential)."""
    _exact(receipt, RECEIPT_KEYS, "broker receipt")
    if receipt["outcome"] not in OUTCOMES:
        raise CfDenied("unknown broker outcome")
    _int(receipt["seq"], "broker receipt seq")
    if type(receipt["at"]) is not str or len(receipt["at"]) > 40:
        raise CfDenied("broker receipt time")
    if receipt["status"] is not None and (type(receipt["status"]) is not int or not 100 <= receipt["status"] <= 599):
        raise CfDenied("broker receipt status")
    if receipt["code"] is not None and type(receipt["code"]) is not int:
        raise CfDenied("broker receipt code")
    if receipt["requestSha256"] is not None and (type(receipt["requestSha256"]) is not str or not HEX64.fullmatch(receipt["requestSha256"])):
        raise CfDenied("broker receipt request digest")
    if type(receipt["upstream"]) is not bool or type(receipt["reason"]) is not str or len(receipt["reason"]) > 512:
        raise CfDenied("broker receipt fields")
    if receipt["outcome"] == "completed" and (receipt["upstream"] is not True or receipt["status"] != 200
                                               or receipt["requestSha256"] is None):
        raise CfDenied("completed receipt without an upstream 200 send")
    if receipt["outcome"] in ("held", "refused-local", "refused-stopped", "aborted-before-send") and receipt["upstream"]:
        raise CfDenied("pre-send outcome claims an upstream call")
    return receipt


# ------------------------------------------------- B32: bridge v2 outcome and receipt

# Pinned B31 broker outcome names after a dispatch (cloudflare-workers-ai-broker.ts, 6df0fe0).
TERMINAL_AFTER_DISPATCH = frozenset(("quota-terminal paid-only-terminal capacity-terminal http-terminal route-violation "
                                     "unknown-timeout unknown-transport unknown-truncated unknown-invalid unknown-cancelled").split())
# The ONLY explicit provider refusals (B29 B6 classifyRefusal exact pairs); anything else may have run.
EXPLICIT_REFUSALS = {"quota-terminal": (429, 3036), "paid-only-terminal": (403, 5035), "capacity-terminal": (429, 3040)}
OUTCOME_FIELDS = ("outcome", "upstream", "status", "code", "response_sha256", "phase")


def outcome_state_v2(o):
    """The authority state for a bridge outcome, or CfDenied when the outcome is malformed.

    Mirrors the pinned B31 `expectedOutcomeState`, stricter on terminal refusals: the status/code pair
    must be the exact provider refusal; a well-formed terminal of any other kind is UNKNOWN."""
    if type(o) is not dict or set(o) != set(OUTCOME_FIELDS):
        raise CfDenied("bridge outcome fields")
    phase, out, up, status, code, resp = (o[k] for k in ("phase", "outcome", "upstream", "status", "code", "response_sha256"))
    if type(up) is not bool or (status is not None and (type(status) is not int or not 100 <= status <= 599)) \
            or (code is not None and (type(code) is not int or not 0 <= code <= 2**53 - 1)) \
            or (resp is not None and (type(resp) is not str or not HEX64.fullmatch(resp))):
        raise CfDenied("bridge outcome field types")
    if phase == "not-dispatched":
        if (out, up, status, code, resp) != ("not-dispatched", False, None, None, None):
            raise CfDenied("a not-dispatched outcome cannot claim a provider call or answer")
        return "STOPPED_NO_SEND"
    if phase == "validated":
        if (out, up, status, code) != ("validated", True, 200, None) or resp is None:
            raise CfDenied("validated phase without a validated 200 answer digest")
        return "VALIDATED"
    if phase != "terminal" or out not in TERMINAL_AFTER_DISPATCH or up is not True or resp is not None:
        raise CfDenied("terminal outcome malformed")
    return "TERMINAL_REFUSED" if EXPLICIT_REFUSALS.get(out) == (status, code) else "UNKNOWN"


# ---------------------------------------------- B32 R2: Timon journal attestation (receipt gate)
# A Kernel delivery record proves only that the receiver signed a delivery ACK, never that Timon
# received it (B31 Timon signs nothing; its journal is unkeyed and private to the daemon uid T). A v2
# mission receipt therefore needs an attestation by an independently trusted observer that ran the
# PINNED B31 recovery (recoverLaneFromProfile) on T's actual journal: VERIFIED, every send COMPLETED,
# lane closed. Release registry: EMPTY. Missing interface for production: a release-vouched journal
# observer with read custody of T's journal, or a Timon-authenticated completion attestation (not in
# B31). Without one the v2 receipt route is HOLD.
CF_JOURNAL_OBSERVERS = ()
ATTESTATION_VERSION = "aios.cf-journal-attestation.v1"
ATTESTATION_KEYS = ("version store effect operation admission session mission agent bridge_profile_sha256 "
                    "fence_profile_sha256 timon_commit timon_tree journal_sha256 closed recovery sends").split()
ATTESTED_SEND_KEYS = ("ordinal", "state", "request_sha256", "response_sha256")


def freeze_observers(entries):
    """Trusted wiring only: (name, Ed25519 public key hex) pairs; names and keys unique."""
    if type(entries) not in (tuple, list):
        raise CfDenied("journal observer registry must be a sequence")
    out = {}
    for entry in entries:
        if type(entry) not in (tuple, list) or len(entry) != 2:
            raise CfDenied("journal observer entry")
        name, key = entry
        if type(name) is not str or not SOURCE_ID.fullmatch(name) or type(key) is not str or not HEX64.fullmatch(key):
            raise CfDenied("journal observer name/key")
        if name in out or key in out.values():
            raise CfDenied("duplicate journal observer")
        out[name] = key
    return MappingProxyType(out)


def verify_journal_attestation(envelope, observers, version):
    """Verified body of an observer-signed Timon journal attestation, or CfDenied."""
    if not observers:
        raise CfDenied("HOLD: no trusted Timon journal observer (release registry EMPTY); B31 offers no "
                       "Timon-authenticated completion proof")
    if type(envelope) is not dict or set(envelope) != {"signer", "kind", "body", "signature"}:
        raise CfDenied("journal attestation envelope shape")
    if type(envelope["signer"]) is not str or envelope["kind"] != "cf-journal-attestation" or envelope["signer"] not in observers:
        raise CfDenied("journal attestation signer/kind is not a trusted observer")
    sig = envelope["signature"]
    if type(sig) is not str or not re.fullmatch(r"[0-9a-f]{128}", sig):
        raise CfDenied("journal attestation signature encoding")
    payload = {"version": version, "kind": "cf-journal-attestation", "signer": envelope["signer"], "body": envelope["body"]}
    try:
        encoded = _canonical(payload).encode()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(observers[envelope["signer"]])).verify(bytes.fromhex(sig), encoded)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise CfDenied("journal attestation signature invalid") from exc
    body = json.loads(encoded)["body"]
    _exact(body, ATTESTATION_KEYS, "journal attestation")
    if body["version"] != ATTESTATION_VERSION or body["closed"] is not True or body["recovery"] != "VERIFIED":
        raise CfDenied("journal attestation is not a closed, VERIFIED pinned recovery")
    if type(body["sends"]) is not list or not body["sends"]:
        raise CfDenied("journal attestation without sends")
    for x in body["sends"]:
        _exact(x, ATTESTED_SEND_KEYS, "attested send")
        if x["state"] != "COMPLETED":
            raise CfDenied("journal attestation with a send that is not COMPLETED in Timon's journal")
    return body


# Protected-lane receipt (B31 BrokerReceipt + sendSeq; new outcome unknown-unpersisted). Diagnostic only.
RECEIPT_KEYS_V2 = RECEIPT_KEYS + ["sendSeq"]
OUTCOMES_V2 = OUTCOMES | {"unknown-unpersisted"}


def validate_broker_receipt_v2(receipt):
    """Exact shape of a B31 protected-lane receipt; never evidence, never a transition."""
    _exact(receipt, RECEIPT_KEYS_V2, "broker receipt v2")
    send_seq = receipt["sendSeq"]
    if send_seq is not None:
        _int(send_seq, "broker receipt sendSeq")
    core = {k: receipt[k] for k in RECEIPT_KEYS}
    if receipt["outcome"] == "unknown-unpersisted":
        core["outcome"] = "unknown-invalid"  # same field rules as any other post-dispatch UNKNOWN
        if receipt["upstream"] is not True or receipt["requestSha256"] is None or send_seq is None:
            raise CfDenied("unknown-unpersisted receipt without an admitted send")
    validate_broker_receipt(core)
    if receipt["outcome"] == "completed" and send_seq is None:
        raise CfDenied("completed protected-lane receipt without its admitted send")
    return receipt


def receipt_state_v2(receipt):
    """The state a receipt CLAIMS (compared read-only with the anchored record)."""
    o = receipt["outcome"]
    if o == "completed":
        return "COMPLETED"
    if not receipt["upstream"]:
        return "STOPPED_NO_SEND" if receipt["sendSeq"] is not None else "NOT_ADMITTED"
    if EXPLICIT_REFUSALS.get(o) == (receipt["status"], receipt["code"]):
        return "TERMINAL_REFUSED"
    return "UNKNOWN"


# ---------------------------------------------------------------- native env

OPENCODE_FIXED = {
    "OPENCODE_DISABLE_PROJECT_CONFIG": "1", "OPENCODE_PURE": "1", "OPENCODE_DISABLE_CLAUDE_CODE": "1",
    "OPENCODE_DISABLE_EXTERNAL_SKILLS": "1", "OPENCODE_DISABLE_AUTOUPDATE": "1",
    "OPENCODE_DISABLE_LSP_DOWNLOAD": "1", "OPENCODE_AUTH_CONTENT": "{}",
}
CF_NATIVE_ENV_KEYS = frozenset("""PATH HOME LANG LC_ALL LC_CTYPE TMPDIR
    TIMON_MISSION_ID TIMON_TRACE_ID TIMON_WORKFLOW_RUN_ID TIMON_WORKFLOW_NODE_ID
    TIMON_AGENT TIMON_API TIMON_PROJECT TIMON_API_TOKEN
    OPENCODE_CONFIG_CONTENT XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME""".split()) | OPENCODE_FIXED.keys()


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate config key")
        out[key] = value
    return out


def cf_native_environment(source, route, *, required=True):
    """B29 broker-custody route: only the per-launch loopback capability.

    Returns (clean_env, broker_port). Any provider token, billing token, other
    provider, other URL, other model, extra key or duplicate key is refused.
    """
    if type(source) is not dict and not hasattr(source, "items"):
        raise CfDenied("native environment unavailable")
    source = dict(source)
    if set(source) - CF_NATIVE_ENV_KEYS:
        raise CfDenied("ambient credential or unapproved CF native environment variable")
    for key, value in OPENCODE_FIXED.items():
        if source.get(key) != value:
            raise CfDenied("CF native fixed opencode flag differs")
    try:
        config = json.loads(source["OPENCODE_CONFIG_CONTENT"], object_pairs_hook=_unique)
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise CfDenied("CF native route config unavailable") from exc
    if type(config) is not dict or set(config) != {"model", "small_model", "enabled_providers", "share", "autoupdate", "mcp", "provider"}:
        raise CfDenied("CF native route config keys differ")
    bound = route["opencode_model"]
    try:
        provider = config["provider"][NAMESPACE]
        options = provider["options"]
        url, capability = options["baseURL"], options["apiKey"]
    except (KeyError, TypeError) as exc:
        raise CfDenied("CF native provider block missing") from exc
    m = BROKER_URL.fullmatch(url) if type(url) is str else None
    if m is None or not 1 <= int(m.group(1)) <= 65535:
        raise CfDenied("CF native base URL is not the loopback broker")
    if type(capability) is not str or not CAPABILITY.fullmatch(capability):
        raise CfDenied("CF native credential is not a per-launch broker capability")
    expected = {"model": bound, "small_model": bound, "enabled_providers": [NAMESPACE], "share": "disabled",
                "autoupdate": False, "mcp": {},
                "provider": {NAMESPACE: {"npm": PROVIDER_NPM, "name": PROVIDER_NAME,
                             "options": {"baseURL": url, "apiKey": capability},
                             "models": {route["model"]: {"name": route["model"], "tool_call": True}}}}}
    if config != expected:
        raise CfDenied("CF native route config differs from the admitted route")
    if required and any(not source.get(k) for k in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME")):
        raise CfDenied("CF native route home missing")
    clean = {k: v for k, v in source.items() if k != "TIMON_API_TOKEN"}
    clean["OPENCODE_CONFIG_CONTENT"] = _canonical(config)
    return clean, int(m.group(1))


# ------------------------------------------------------- Timon durable state

def verify_cf_durable_mission(db, mission, agent, route, *, stop_requested_ms=None):
    """Timon's SQLite projection for a CF mission: an independent veto only.

    The CF route proof is the Kernel's own send ledger; Timon's zero cost is
    never accepted as provider-plan proof. Wrong backend/model, non-free,
    missing/failed/late/nonzero/unknown-cost result or a running mission after
    the controller stop all refuse completion.
    """
    from core.vnext_timon_stage import read_durable_timon_mission, verify_durable_timon_results
    from core.vnext_authority import Denied
    row = db.execute("SELECT backend_override,model_override FROM missions WHERE id=? AND agent_name=?",
                     (mission, agent)).fetchone()
    if row is None or tuple(row) != ("opencode", route["opencode_model"]):
        raise Denied("CF mission backend/model differs from the admitted route")
    phase = "live" if stop_requested_ms is None else "scope"
    read_durable_timon_mission(db, mission, agent=agent, phase=phase)
    return verify_durable_timon_results(db, mission, stop_requested_ms=stop_requested_ms)
