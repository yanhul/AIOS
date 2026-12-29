"""L6 signed, anchored real-repository review intake (NEVER execution authority).

Owner declares a bounded review plan; a distinct oracle signs independently
captured immutable Git object facts. This is an observation, not test PASS,
a permit, a publication request, or an external effect.
"""
import json
import re
from core.vnext_authority import Denied,digest,exact,hex_digest,identifier,integer
from core.vnext_repo_decision import validate_decision,ORACLE_RUN_MODE

MAX_SCOPE=32
MAX_CHANGED_BYTES=1024*1024
MAX_FILE_BYTES=2*1024*1024
MAX_FILES=4096
MAX_TREE_BYTES=32*1024*1024
REPO=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
OID=re.compile(r"[0-9a-f]{40}\Z")
COMPONENT=re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
MODES={"100644","100755"}


def oid(value):
    if type(value) is not str or not OID.fullmatch(value) or value=="0"*40:
        raise Denied("invalid Git object identity")


def path(value):
    if type(value) is not str or not 1<=len(value)<=512:
        raise Denied("invalid review path")
    parts=value.split("/")
    if any(not COMPONENT.fullmatch(p) or p in (".","..") or p.lower()==".git"
           or p.endswith(".") for p in parts):
        raise Denied("invalid review path")


def validate_plan(b):
    exact(b,"store tenant project repo base_commit base_tree scope max_changed_bytes oracle suite runner expires"+(" writer" if type(b) is dict and "writer" in b else "")+(" execution_mode" if type(b) is dict and "execution_mode" in b else ""))
    if "execution_mode" in b and (b["execution_mode"]!=ORACLE_RUN_MODE or "writer" in b):
        raise Denied("unsupported one-shot independent review mode")
    hex_digest(b["store"])
    for k in ("tenant","project","oracle"):identifier(b[k])
    if type(b["repo"]) is not str or not REPO.fullmatch(b["repo"]):
        raise Denied("expected canonical repository name, no URL")
    for k in ("base_commit","base_tree"):oid(b[k])
    for k in ("suite","runner"):hex_digest(b[k])
    integer(b["max_changed_bytes"],1);integer(b["expires"],1)
    if b["max_changed_bytes"]>MAX_CHANGED_BYTES:
        raise Denied("changed byte budget too large")
    scope=b["scope"]
    if type(scope) is not list or not 1<=len(scope)<=MAX_SCOPE:
        raise Denied("bounded review scope required")
    paths=[]
    for entry in scope:
        exact(entry,"path op")
        path(entry["path"])
        if entry["op"] not in ("add","modify"):
            raise Denied("only explicit add/modify proposals permitted")
        paths.append(entry["path"])
    if paths!=sorted(set(paths)):
        raise Denied("duplicate or unordered review scope")
    if "writer" in b:
        w=b["writer"]
        exact(w,"input_sha256 prompt_sha256 functions imports cache_policy")
        hex_digest(w["input_sha256"]);hex_digest(w["prompt_sha256"])
        if b["repo"]!="yanhul/AIOS" or len(scope)!=1 or scope[0]["op"]!="modify" or not re.fullmatch(r"core/vnext_[a-z0-9_]+\.py",scope[0]["path"]) or b["max_changed_bytes"]>131072:
            raise Denied("bounded public code writer scope required")
        for key in ("functions","imports"):
            seq=w[key]
            if type(seq) is not list or len(seq)>32 or (key=="functions" and not seq) or any(type(x) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}",x) for x in seq) or seq!=sorted(set(seq)):
                raise Denied("invalid writer symbol scope")
        if w["cache_policy"] not in ("none","reproducible-pyc-v1"):
            raise Denied("unsupported writer byproduct policy")
    return b


def file_fact(value):
    exact(value,"mode blob sha256 bytes")
    if type(value["mode"]) is not str or value["mode"] not in MODES:raise Denied("non-regular Git object")
    oid(value["blob"]);hex_digest(value["sha256"]);integer(value["bytes"])
    if value["bytes"]>MAX_FILE_BYTES:raise Denied("file too large")


def validate_observation(b,plan):
    exact(b,"store plan repo base_commit base_tree candidate_commit candidate_tree base_inventory candidate_inventory changes")
    for k in ("store","plan","base_inventory","candidate_inventory"):hex_digest(b[k])
    for k in ("base_commit","base_tree","candidate_commit","candidate_tree"):oid(b[k])
    if (b["store"],b["plan"],b["repo"],b["base_commit"],b["base_tree"])!=(
            plan["store"],digest(plan),plan["repo"],plan["base_commit"],plan["base_tree"]):
        raise Denied("proposal plan identity mismatch")
    if b["candidate_commit"]==b["base_commit"] or b["candidate_tree"]==b["base_tree"] or b["base_inventory"]==b["candidate_inventory"]:
        raise Denied("no changed proposal")
    allowed={e["path"]:e["op"] for e in plan["scope"]}
    changes=b["changes"]
    if type(changes) is not list or not 1<=len(changes)<=len(allowed):
        raise Denied("invalid change inventory")
    names=[];total=0
    for c in changes:
        exact(c,"path op before after")
        name=c["path"];path(name);names.append(name)
        if name not in allowed or c["op"]!=allowed[name]:
            raise Denied("change outside signed review scope")
        after=c["after"];file_fact(after)
        before=c["before"]
        if c["op"]=="add":
            if before is not None or after["mode"]!="100644":
                raise Denied("new file must be regular and non-executable")
        else:
            file_fact(before)
            if before["mode"]!=after["mode"] or before["blob"]==after["blob"] or before["sha256"]==after["sha256"]:
                raise Denied("mode change or no actual content change")
            total+=before["bytes"]
        total+=after["bytes"]
    if names!=sorted(set(names)) or total>plan["max_changed_bytes"]:
        raise Denied("duplicate, unordered or oversized changes")
    return b


def _event(db,kind,subject):
    row=db.execute("SELECT payload FROM events WHERE kind=? AND subject=? ORDER BY seq DESC LIMIT 1",(kind,subject)).fetchone()
    return None if row is None else json.loads(row["payload"])


def _plan(kernel,db,plan_id):
    row=_event(db,"REPO_REVIEW_PLAN",plan_id)
    if row is None:raise Denied("unknown review plan")
    plan=validate_plan(row["plan"])
    if digest(plan)!=plan_id:raise Denied("stored review plan identity mismatch")
    # Read actual signature, not a status flag or a caller-provided digest.
    proof=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='repo-review-plan'",(row["proof"],plan_id)).fetchone()
    if proof is None:raise Denied("missing owner plan proof")
    envelope=json.loads(proof["envelope"])
    owner,body,_=kernel._signed(envelope,"owner","repo-review-plan")
    if digest(envelope)!=row["proof"] or body!=plan or owner!=row["owner"]:
        raise Denied("stored review plan proof mismatch")
    return row


def register(kernel,envelope):
    owner,b,signed=kernel._signed(envelope,"owner","repo-review-plan")
    validate_plan(b)
    if kernel.anchor is None or b["store"]!=kernel.ledger.store_id:
        raise Denied("review plan requires exact anchored store")
    oracle=kernel.principals.get(b["oracle"])
    if oracle is None or oracle.role!="oracle":raise Denied("independent oracle required")
    pid=digest(b)
    with kernel._transaction() as db:
        prior=_event(db,"REPO_REVIEW_PLAN",pid)
        if prior is not None:
            return _plan(kernel,db,pid)
        if b["expires"]<=kernel._now():raise Denied("expired review plan")
        proof=kernel._proof(db,pid,"repo-review-plan",signed)
        record={"review_id":pid,"owner":owner,"plan":b,"proof":proof,
                "status":"AWAITING_OBSERVATION","authority":"NONE"}
        kernel._event(db,"REPO_REVIEW_PLAN",pid,record)
        return record


def observe(kernel,envelope):
    oracle,b,signed=kernel._signed(envelope,"oracle","repo-review-observation")
    if type(b) is not dict:raise Denied("invalid observation")
    hex_digest(b.get("plan"))
    if kernel.anchor is None or b.get("store")!=kernel.ledger.store_id:
        raise Denied("observation requires exact anchored store")
    with kernel._transaction() as db:
        rec=_plan(kernel,db,b["plan"]);plan=rec["plan"]
        if plan["oracle"]!=oracle:raise Denied("wrong independent oracle")
        validate_observation(b,plan)
        record={"review_id":b["plan"],"oracle":oracle,"observation":b,
                "proof":digest(signed),"status":"OBSERVED_REVIEW_ONLY",
                "verification":"NOT_RUN","authority":"NONE"}
        prior=_event(db,"REPO_REVIEW_OBSERVED",b["plan"])
        if prior is not None:
            if prior!=record:raise Denied("conflicting proposal for existing plan")
            return prior
        if plan["expires"]<=kernel._now():raise Denied("expired review plan")
        if kernel._proof(db,b["plan"],"repo-review-observation",signed)!=record["proof"]:
            raise Denied("observation proof mismatch")
        kernel._event(db,"REPO_REVIEW_OBSERVED",b["plan"],record)
        return record


def _observed(kernel,db,rec):
    pid=rec["review_id"]
    observed=_event(db,"REPO_REVIEW_OBSERVED",pid)
    if observed is None:return None
    proof=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='repo-review-observation'",
                     (observed["proof"],pid)).fetchone()
    if proof is None:raise Denied("missing oracle observation proof")
    signed=json.loads(proof["envelope"])
    oracle,body,_=kernel._signed(signed,"oracle","repo-review-observation")
    if oracle!=rec["plan"]["oracle"] or body!=observed["observation"] or digest(signed)!=observed["proof"]:
        raise Denied("observation proof mismatch")
    validate_observation(body,rec["plan"])
    return observed


def _run_admission(kernel,db,rec,observed):
    pid=rec["review_id"];row=_event(db,"REPO_REVIEW_RUN_ADMITTED",pid)
    if row is None:return None
    if rec["plan"].get("execution_mode")!=ORACLE_RUN_MODE:
        raise Denied("unexpected review admission")
    proof=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='repo-review-run-admit'",(row["proof"],pid)).fetchone()
    if proof is None:raise Denied("missing review admission proof")
    signed=json.loads(proof["envelope"]);oracle,b,_=kernel._signed(signed,"oracle","repo-review-run-admit")
    exact(b,"store plan observation run")
    for k in b:hex_digest(b[k])
    if (oracle,b["store"],b["plan"],b["observation"],digest(signed))!=(rec["plan"]["oracle"],rec["plan"]["store"],pid,observed["proof"],row["proof"]) or row!={"body":b,"oracle":oracle,"proof":digest(signed),"authority":"NONE"}:
        raise Denied("review admission proof mismatch")
    return row


def admit_run(kernel,envelope):
    """Reserve one independent verification, never return a second admission.

    This is local reviewed test execution, not provider acceptance or effect
    authority. An uncertain acknowledgment is not permission to rerun.
    """
    oracle,b,signed=kernel._signed(envelope,"oracle","repo-review-run-admit")
    exact(b,"store plan observation run")
    for k in b:hex_digest(b[k])
    if kernel.anchor is None or b["store"]!=kernel.ledger.store_id:raise Denied("anchored review required")
    with kernel._transaction() as db:
        rec=_plan(kernel,db,b["plan"]);plan=rec["plan"]
        if plan.get("execution_mode")!=ORACLE_RUN_MODE or oracle!=plan["oracle"] or plan["expires"]<=kernel._now():
            raise Denied("wrong or expired one-shot review plan")
        obs=_observed(kernel,db,rec)
        if obs is None or obs["proof"]!=b["observation"]:raise Denied("exact observed proposal required")
        if _run_admission(kernel,db,rec,obs) is not None or _event(db,"REPO_REVIEW_DECISION",b["plan"]) is not None:
            raise Denied("review already admitted; reconcile only, do not rerun")
        row={"body":b,"oracle":oracle,"proof":kernel._proof(db,b["plan"],"repo-review-run-admit",signed),"authority":"NONE"}
        kernel._event(db,"REPO_REVIEW_RUN_ADMITTED",b["plan"],row)
        return {"review_id":b["plan"],"run":b["run"],"admission":row["proof"],"status":"ADMITTED_ONCE","authority":"NONE"}


def _check_run(kernel,db,rec,observed,b):
    if rec["plan"].get("execution_mode")==ORACLE_RUN_MODE:
        admission=_run_admission(kernel,db,rec,observed)
        if admission is None or b.get("run_admission")!=admission["proof"]:
            raise Denied("review decision lacks exact one-shot admission")


def _decision_record(b,oracle,observed,signed,verdict):
    return {"review_id":b["plan"],"oracle":oracle,"observation":observed["observation"],
            "observation_proof":observed["proof"],"decision":b,"proof":digest(signed),
            "status":"REVIEW_"+verdict+"_ONLY","verification":verdict,"authority":"NONE"}


def _decision(kernel,db,rec,observed):
    pid=rec["review_id"]
    prior=_event(db,"REPO_REVIEW_DECISION",pid)
    if prior is None:return None
    proof=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='repo-review-decision'",
                     (prior["proof"],pid)).fetchone()
    if proof is None:raise Denied("missing independent review decision proof")
    signed=json.loads(proof["envelope"])
    oracle,b,_=kernel._signed(signed,"oracle","repo-review-decision")
    if oracle!=rec["plan"]["oracle"]:raise Denied("wrong independent review oracle")
    verdict=validate_decision(b,rec["plan"],observed)
    _check_run(kernel,db,rec,observed,b)
    expected=_decision_record(b,oracle,observed,signed,verdict)
    if prior!=expected:raise Denied("stored review decision proof mismatch")
    return expected


def decide(kernel,envelope):
    oracle,b,signed=kernel._signed(envelope,"oracle","repo-review-decision")
    if type(b) is not dict:raise Denied("invalid review decision")
    hex_digest(b.get("plan"))
    if kernel.anchor is None or b.get("store")!=kernel.ledger.store_id:
        raise Denied("review decision requires exact anchored store")
    with kernel._transaction() as db:
        rec=_plan(kernel,db,b["plan"]);plan=rec["plan"]
        if oracle!=plan["oracle"]:raise Denied("wrong independent review oracle")
        observed=_observed(kernel,db,rec)
        if observed is None:raise Denied("missing prior proposal observation")
        verdict=validate_decision(b,plan,observed)
        _check_run(kernel,db,rec,observed,b)
        record=_decision_record(b,oracle,observed,signed,verdict)
        prior=_decision(kernel,db,rec,observed)
        if prior is not None:
            if prior!=record:raise Denied("conflicting review decision")
            return prior
        if plan["expires"]<=kernel._now():raise Denied("expired review plan")
        if kernel._proof(db,b["plan"],"repo-review-decision",signed)!=record["proof"]:
            raise Denied("review decision proof mismatch")
        kernel._event(db,"REPO_REVIEW_DECISION",b["plan"],record)
        return record


def status(kernel,envelope):
    owner,b,_=kernel._signed(envelope,"owner","repo-review-status")
    exact(b,"store plan");hex_digest(b["store"]);hex_digest(b["plan"])
    if kernel.anchor is None or b["store"]!=kernel.ledger.store_id:
        raise Denied("review status requires exact anchored store")
    with kernel._transaction() as db:
        rec=_plan(kernel,db,b["plan"])
        if rec["owner"]!=owner:raise Denied("wrong review owner")
        observed=_observed(kernel,db,rec)
        if observed is None:return rec
        decision=_decision(kernel,db,rec,observed)
        if decision is not None:return decision
        admission=_run_admission(kernel,db,rec,observed)
        if admission is not None:
            return {**observed,"status":"REVIEW_RUN_ADMITTED","verification":"UNKNOWN",
                    "run":admission["body"]["run"],"run_admission":admission["proof"]}
        return observed
