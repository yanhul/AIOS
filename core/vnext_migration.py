"""L6 data-only legacy migration. No executable capability is derived here.

The catalog is descriptive and pinned to the reviewed source. A legacy manifest
and exact adapter bytes can be proposed for review; neither is an authorization.
"""
import base64
import hashlib
import json
from pathlib import PurePosixPath
import re

CATALOG_SHA256 = "168c4e8d8a4b624a58897dc29eff6b6316508fb5486c1f79562ec46256d40d6d"
# Owner, capability, normative manifest path, declared terminals. B4a admits
# data proposals only for the legacy workload interface. All remain BLOCKED.
WORKLOADS = {
    "yanhul/try": ("try.research@1", "aios/workload.json", {"PASS","EDGE_FOUND","NO_EDGE_FOUND","INCONCLUSIVE","BLOCKED"}),
    "yanhul/android-ai-assistant": ("android.assistant@1","aios/workload.json",{"PASS","BLOCKED","INCONCLUSIVE"}),
    "yanhul/RX50": ("rx50.engineering@1","aios/workload.json",{"PASS","BLOCKED","INCONCLUSIVE"}),
    "jingyaogong/minimind": ("minimind.model@1","adapters/minimind/workload.json",{"AVAILABLE","BLOCKED","INCONCLUSIVE"}),
    "ptn1411/skill": ("software.audit@1","external/skill/authorized-artifact-auditor/workload.json",{"PASS","BLOCKED","INCONCLUSIVE"}),
}
# Full reviewed catalog coverage; no legacy capability is activated yet.
# Descriptive inventory, not an allowlist for provider calls.
CAPABILITY_ROUTES = {
    "try.research@1": ("yanhul/try","aios/workload.json","PROPOSAL_ONLY"),
    "android.assistant@1": ("yanhul/android-ai-assistant","aios/workload.json","PROPOSAL_ONLY"),
    "rx50.engineering@1": ("yanhul/RX50","aios/workload.json","PROPOSAL_ONLY"),
    "minimind.model@1": ("jingyaogong/minimind","adapters/minimind/workload.json","PROPOSAL_ONLY"),
    "software.audit@1": ("ptn1411/skill","external/skill/authorized-artifact-auditor/workload.json","PROPOSAL_ONLY"),
    "pcb.eda@1": ("yanhul/temp","adapters/pcb_eda/workload.json","BLOCKED"),
    "research.deep@1": ("yanhul/AIOS","core/research_worker.py","BLOCKED"),
    "research.recent_signals@1": ("yanhul/AIOS","core/research_worker.py","BLOCKED"),
    "runtime.background_worker@1": ("yanhul/AIOS","core/worker_lifecycle.py","BLOCKED"),
    "execution.coding@1": ("yanhul/AIOS","core/worker_lifecycle.py","BLOCKED"),
    "market.universe_discovery@1": ("yanhul/AIOS","core/research_worker.py","BLOCKED"),
}
VERIFICATION = {
    "try.research@1":{"regression_tests","locked_validation","locked_oos","provenance"},
    "android.assistant@1":{"android_ci","adversarial_conformance","authority_boundary"},
    "rx50.engineering@1":{"requirements_coverage","contradiction_check","electrical_verification","physical_evidence"},
    "minimind.model@1":{"artifact_lineage","independent_evaluation","locked_holdout","provenance"},
    "software.audit@1":{"report_contract","regression_tests","provenance"},
}
# Additional descriptive labels from the actual legacy TRY declaration at
# cfe92d7efc6ee399cb0c63d67db80934f029f95f (aios/workload.json). They do not
# amend the normative catalog's verification requirements or qualify evidence.
# Admit them only for an inert, exact-byte legacy proposal for this capability.
PROPOSAL_ONLY_VERIFICATION_LABELS = {
    "try.research@1":{"locked_dataset","research_pipeline","IS","validation_gate","OOS"},
}
MAX_MANIFEST = 12*1024
MAX_ADAPTER = 24*1024
MAX_HISTORY = 24*1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(value,limit):
    if type(value) is not str or len(value)>((limit+2)//3)*4:
        raise ValueError("artifact encoding exceeds bound")
    try:
        data=base64.b64decode(value,validate=True)
    except (ValueError,TypeError) as exc:
        raise ValueError("invalid artifact encoding") from exc
    if not data or len(data)>limit or base64.b64encode(data).decode()!=value:
        raise ValueError("invalid canonical artifact encoding")
    return data


def _object(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            raise ValueError("duplicate manifest field")
        out[k]=v
    return out


def _no_constant(_):
    raise ValueError("nonfinite manifest value")


def manifest_data(workload,manifest):
    if type(workload) is not str or workload not in WORKLOADS:
        raise ValueError("unregistered legacy workload")
    if type(manifest) is not bytes or not 0<len(manifest)<=MAX_MANIFEST:
        raise ValueError("manifest exceeds bound")
    try:
        body=json.loads(manifest.decode("utf-8"),object_pairs_hook=_object,parse_constant=_no_constant)
    except (UnicodeError,ValueError,RecursionError) as exc:
        raise ValueError("invalid legacy manifest") from exc
    capability,_,terminals=WORKLOADS[workload]
    if type(body) is not dict or (body.get("protocol_version"),body.get("capability"),body.get("owner"),body.get("aios_authority"))!=(1,capability,workload,"yanhul/AIOS"):
        raise ValueError("manifest identity mismatch")
    if type(body["protocol_version"]) is not int:
        raise ValueError("invalid protocol")
    rel=body.get("adapter")
    if type(rel) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",rel) or any(x in (".","..") for x in rel.split("/")) or PurePosixPath(rel).suffix not in (".py",".sh"):
        raise ValueError("unsafe or unsupported manifest adapter path")
    terminal=body.get("terminal_states")
    if type(terminal) is not list or not terminal or any(type(t) is not str or t not in terminals for t in terminal):
        raise ValueError("invalid manifest terminal states")
    verification=body.get("verification_classes")
    allowed_labels=VERIFICATION[capability] | PROPOSAL_ONLY_VERIFICATION_LABELS.get(capability,set())
    if type(verification) is not list or not verification or any(type(v) is not str or v not in allowed_labels for v in verification):
        raise ValueError("invalid manifest verification classes")
    if not isinstance(body.get("entrypoint"),str) or body["entrypoint"]!="execute":
        raise ValueError("unsupported legacy entrypoint")
    return body


def proposal_data(workload,execution,input_digest,manifest,adapter):
    if type(execution) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}",execution):
        raise ValueError("invalid execution identity")
    if type(input_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}",input_digest):
        raise ValueError("invalid input digest")
    body=manifest_data(workload,manifest)
    if type(adapter) is not bytes or not 0<len(adapter)<=MAX_ADAPTER:
        raise ValueError("adapter exceeds proposal bound")
    return {"workload":workload,"execution":execution,"capability":body["capability"],
            "catalog":CATALOG_SHA256,"input":input_digest,"adapter_path":body["adapter"],
            "manifest_sha256":sha(manifest),"adapter_sha256":sha(adapter)}


def verify_proposal(body):
    keys={"store","tenant","project","workload","execution","capability","catalog","input","adapter_path",
          "manifest_sha256","adapter_sha256","manifest","adapter"}
    if type(body) is not dict or set(body)!=keys:
        raise ValueError("unexpected proposal fields")
    manifest=decode(body["manifest"],MAX_MANIFEST)
    adapter=decode(body["adapter"],MAX_ADAPTER)
    expected=proposal_data(body["workload"],body["execution"],body["input"],manifest,adapter)
    if any(body[k]!=v for k,v in expected.items()):
        raise ValueError("manifest or adapter proposal digest mismatch")
    return expected
