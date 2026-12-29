"""L6 evidence-linked memory projection in the canonical append-only ledger.

Historical imports are explicitly advisory and never authorize effects. A
confirmed memory is a typed projection of one actual signed terminal decision,
not an arbitrary note, caller assertion, or evidence reference.
"""
import json
from core.vnext_authority import Denied,canonical,digest,exact,hex_digest,identifier,integer,REPO_WRITER_CAPABILITIES
from core.vnext_migration import decode,sha,verify_proposal,MAX_HISTORY
from core.vnext_oracle_contract import check_decision


def _latest(db,kind,subject):
    row=db.execute("SELECT payload FROM events WHERE kind=? AND subject=? ORDER BY seq DESC LIMIT 1",(kind,subject)).fetchone()
    return None if row is None else json.loads(row["payload"])


def _proof(db,kernel,subject,kind,role,expected):
    # Revalidate actual stored signed proof bytes. A matching filename/hash or
    # caller-provided 'verified' flag is not proof of a terminal predicate.
    for row in db.execute("SELECT digest,envelope FROM proofs WHERE subject=? AND kind=?",(subject,kind)):
        raw=json.loads(row["envelope"])
        if digest(raw)!=row["digest"]:
            raise Denied("malformed proof record")
        signer,body,_=kernel._signed(raw,role,kind)
        if expected(signer,body,raw):
            return body
    raise Denied("missing signed proof lineage")


def _terminal(kernel,db,effect):
    row=db.execute("SELECT * FROM effects WHERE id=?",(effect,)).fetchone()
    if row is None or row["state"]!="TERMINAL" or row["receipt"] is None or row["decision"] is None:
        raise Denied("missing terminal subject")
    c=kernel._load(db,row["contract"])
    if c["capability"] in REPO_WRITER_CAPABILITIES:raise Denied("repo pilot review is not confirmed memory authority")
    if digest(c)!=row["contract"] or kernel.effect_id(c)!=effect or c["worker"]!=row["worker"]:
        raise Denied("contract/effect lineage mismatch")
    _proof(db,kernel,row["contract"],"contract","owner",lambda s,b,r:s==c["owner"] and b==c)
    p_row=db.execute("SELECT digest,body FROM permits WHERE id=?",(row["permit"],)).fetchone()
    if p_row is None:
        raise Denied("missing permit")
    p=json.loads(p_row["body"])
    if digest(p)!=p_row["digest"] or p["contract"]!=row["contract"] or p["worker"]!=c["worker"]:
        raise Denied("permit lineage mismatch")
    _proof(db,kernel,p["id"],"permit","issuer",lambda s,b,r:s==c["issuer"] and b==p)
    _proof(db,kernel,effect,"claim","worker",lambda s,b,r:s==c["worker"] and b=={"contract":row["contract"],"effect":effect})
    receipt=json.loads(row["receipt"]);decision=json.loads(row["decision"])
    if decision.get("result")!="PASS" or decision.get("effect")!=effect or decision.get("receipt")!=digest(receipt):
        raise Denied("no independently verified PASS")
    kind="artifact-decision" if c["oracle_suite"] is not None else "decision"
    _proof(db,kernel,effect,kind,"oracle",lambda s,b,r:{"oracle":s,**b}==decision)
    if row["submission"] is None:
        actual=db.execute("SELECT request FROM fixture_sends WHERE effect=?",(effect,)).fetchone()
        if actual is None:
            raise Denied("missing fixture evidence")
        req=json.loads(actual["request"])
        _proof(db,kernel,effect,"send","broker",lambda s,b,r:s==req["broker"] and b=={"effect":effect})
        if (req["store"],req["effect"],req["contract"],req["permit"],req["worker"],
            req["capability"],req["manifest"],req["target"],req["action"])!=(
            c["store"],effect,row["contract"],p["id"],c["worker"],c["capability"],c["manifest"],c["target"],c["action"]):
            raise Denied("fixture subject mismatch")
        if receipt!={"request":req,"observed":"fixture.counter.inserted"} or decision["evidence"]!=digest(req):
            raise Denied("fixture evidence mismatch")
    else:
        sub=json.loads(row["submission"])
        if (sub["store"],sub["effect"],sub["contract"],sub["permit"],sub["permit_digest"],sub["receiver"],sub["receiver_instance"],
            sub["capability"],sub["manifest"],sub["target"])!=(c["store"],effect,row["contract"],p["id"],digest(p),
            c["receiver"],c["receiver_instance"],c["capability"],c["manifest"],c["target"]):
            raise Denied("submission lineage mismatch")
        if digest({k:v for k,v in sub.items() if k!="operation"})!=sub["operation"]:
            raise Denied("operation identity mismatch")
        _proof(db,kernel,effect,"submit","broker",lambda s,b,r:s==sub["broker"] and b=={"effect":effect})
        _proof(db,kernel,effect,"receipt","receiver",lambda s,b,r:r==receipt and s==sub["receiver"])
        body=receipt["body"]
        if (body["store"],body["effect"],body["operation"],body["receiver_instance"],body["submission"],body["evidence"])!=(
            c["store"],effect,sub["operation"],sub["receiver_instance"],digest(sub),decision["evidence"]):
            raise Denied("receiver evidence mismatch")
        if kernel.anchor is None or not kernel.anchor.receiver_reservation(kernel.ledger.store_id,sub["operation"],sub["receiver"],sub["receiver_instance"],digest(sub)):
            raise Denied("missing receiver reservation")
    if c["oracle_suite"] is not None:
        try:
            check_decision(decision,c["source"],c["oracle_suite"],c["oracle_runner"])
        except (ValueError,TypeError,KeyError) as exc:
            raise Denied("artifact oracle mismatch") from exc
    return c,p,receipt,decision


def _identity(c):
    return digest({k:c[k] for k in ("store","tenant","project","capability","target","source")})


def promote(kernel,envelope):
    owner,request,signed=kernel._signed(envelope,"owner","memory-promote")
    exact(request,"store effect receipt decision expires previous")
    for key in ("store","effect","receipt","decision"):hex_digest(request[key])
    if request["previous"] is not None:hex_digest(request["previous"])
    integer(request["expires"])
    if request["store"]!=kernel.ledger.store_id or kernel.anchor is None:
        raise Denied("memory requires exact anchored store")
    admissions=[]
    with kernel._transaction(admissions=admissions) as db:
        c,p,receipt,decision=_terminal(kernel,db,request["effect"])
        if c["owner"]!=owner or request["receipt"]!=digest(receipt) or request["decision"]!=digest(decision):
            raise Denied("memory evidence binding")
        if not kernel._now()<request["expires"]<=min(c["expires"],p["expires"]):
            raise Denied("memory expiry outside active evidence context")
        deadlines=[]
        denial=kernel._active(db,c,p,deadlines)
        if denial is None:
            admissions.append((c["issuer"],p["id"],min(deadlines[0],request["expires"]),c.get("graph")))
            mid=_identity(c)
            prior=_latest(db,"MEMORY_CONFIRMED",mid)
            request_hash=digest(signed)
            if prior is not None and prior["request"]==request_hash:
                return prior
            if request["previous"]!=(None if prior is None else prior["digest"]):
                raise Denied("memory predecessor mismatch")
            record={"memory_id":mid,"version":1 if prior is None else prior["version"]+1,
                    "previous":request["previous"],"store":c["store"],"tenant":c["tenant"],
                    "project":c["project"],"capability":c["capability"],"target":c["target"],
                    "source":c["source"],"effect":request["effect"],"contract":p["contract"],
                    "receipt":request["receipt"],"decision":request["decision"],
                    "result":"PASS","classification":"CONFIRMED_EVIDENCE","authority":"NONE",
                    "expires":request["expires"],"request":request_hash}
            record["digest"]=digest(record)
            kernel._proof(db,mid,"memory-promote",signed)
            kernel._event(db,"MEMORY_CONFIRMED",mid,record)
            return record
    raise denial


def retrieve(kernel,envelope):
    worker,request,signed=kernel._signed(envelope,"worker","memory-read")
    exact(request,"store memory_id contract permit")
    for key in ("store","memory_id","contract"):hex_digest(request[key])
    identifier(request["permit"])
    if request["store"]!=kernel.ledger.store_id or kernel.anchor is None:
        raise Denied("memory requires exact anchored store")
    admissions=[]
    with kernel._transaction(admissions=admissions) as db:
        c=kernel._load(db,request["contract"])
        if c["worker"]!=worker or digest(c)!=request["contract"]:
            raise Denied("reader scope mismatch")
        r=db.execute("SELECT body FROM permits WHERE id=?",(request["permit"],)).fetchone()
        if r is None:
            raise Denied("missing reader permit")
        p=json.loads(r["body"])
        if (p["contract"],p["worker"])!=(request["contract"],worker):
            raise Denied("reader permit mismatch")
        _proof(db,kernel,p["id"],"permit","issuer",lambda s,b,raw:s==c["issuer"] and b==p)
        if _identity(c)!=request["memory_id"]:
            raise Denied("memory scope mismatch")
        record=_latest(db,"MEMORY_CONFIRMED",request["memory_id"])
        if record is None or record["expires"]<=kernel._now():
            raise Denied("memory absent or stale")
        body={k:v for k,v in record.items() if k!="digest"}
        if digest(body)!=record.get("digest"):
            raise Denied("memory record digest mismatch")
        source,source_p,receipt,decision=_terminal(kernel,db,record["effect"])
        _proof(db,kernel,record["memory_id"],"memory-promote","owner",
               lambda signer,b,raw:signer==source["owner"] and digest(raw)==record["request"] and
               b=={"store":record["store"],"effect":record["effect"],"receipt":record["receipt"],
                   "decision":record["decision"],"expires":record["expires"],"previous":record["previous"]})
        if (_identity(source)!=record["memory_id"] or record["receipt"]!=digest(receipt) or
                record["decision"]!=digest(decision) or any(record[k]!=source[k] for k in ("store","tenant","project","capability","target","source"))):
            raise Denied("memory evidence mismatch")
        checked=[]
        for subject,permit in ((c,p),(source,source_p)):
            deadlines=[]
            denial=kernel._active(db,subject,permit,deadlines)
            if denial is not None:
                break
            checked.append((subject["issuer"],permit["id"],min(deadlines[0],record["expires"]),subject.get("graph")))
        else:
            admissions.extend(checked)
            kernel._proof(db,record["memory_id"],"memory-read",signed)
            kernel._event(db,"MEMORY_READ",record["memory_id"],{"read":digest(signed),"record":record["digest"],"authority":"NONE"})
            return {**record,"authority":"NONE"}
    raise denial


def import_history(kernel,envelope):
    owner,b,signed=kernel._signed(envelope,"owner","legacy-history")
    exact(b,"store tenant project source raw_sha256 raw")
    for k in ("store","raw_sha256"):hex_digest(b[k])
    for k in ("tenant","project","source"):identifier(b[k])
    if b["store"]!=kernel.ledger.store_id or kernel.anchor is None:
        raise Denied("history requires exact anchored store")
    try:raw=decode(b["raw"],MAX_HISTORY)
    except ValueError as exc:raise Denied(str(exc)) from exc
    if sha(raw)!=b["raw_sha256"]:
        raise Denied("history bytes mismatch")
    hid=digest({k:b[k] for k in ("store","tenant","project","source","raw_sha256")})
    record={"history_id":hid,"owner":owner,"tenant":b["tenant"],"project":b["project"],
            "source":b["source"],"raw_sha256":b["raw_sha256"],"classification":"ADVISORY_UNVERIFIED","authority":"NONE"}
    with kernel._transaction() as db:
        prior=_latest(db,"LEGACY_HISTORY_IMPORTED",hid)
        if prior is not None:return prior
        kernel._proof(db,hid,"legacy-history",signed)
        kernel._event(db,"LEGACY_HISTORY_IMPORTED",hid,record)
        return record


def history(kernel,envelope):
    owner,b,_=kernel._signed(envelope,"owner","legacy-history-read")
    exact(b,"store history_id")
    hex_digest(b["store"]);hex_digest(b["history_id"])
    if b["store"]!=kernel.ledger.store_id or kernel.anchor is None:
        raise Denied("history store mismatch")
    with kernel._transaction() as db:
        record=_latest(db,"LEGACY_HISTORY_IMPORTED",b["history_id"])
        if record is None or record["owner"]!=owner:
            raise Denied("unknown legacy history")
        proof=_proof(db,kernel,b["history_id"],"legacy-history","owner",
                     lambda s,p,r:s==owner and p["raw_sha256"]==record["raw_sha256"] and p["store"]==b["store"])
        try:
            if sha(decode(proof["raw"],MAX_HISTORY))!=record["raw_sha256"]:
                raise Denied("history bytes mismatch")
        except ValueError as exc:
            raise Denied("history bytes mismatch") from exc
        return {**record,"raw":proof["raw"],"authority":"NONE"}


def propose_legacy(kernel,envelope):
    owner,b,signed=kernel._signed(envelope,"owner","legacy-proposal")
    for k in ("tenant","project"):identifier(b.get(k))
    if b.get("store")!=kernel.ledger.store_id or kernel.anchor is None:
        raise Denied("proposal requires exact anchored store")
    try:proposal=verify_proposal(b)
    except ValueError as exc:raise Denied(str(exc)) from exc
    pid=digest({"store":b["store"],"tenant":b["tenant"],"project":b["project"],"workload":b["workload"],"execution":b["execution"]})
    record={**proposal,"proposal_id":pid,"tenant":b["tenant"],"project":b["project"],
            "status":"BLOCKED","classification":"UNMIGRATED_PROPOSAL","authority":"NONE"}
    with kernel._transaction() as db:
        prior=_latest(db,"LEGACY_PROPOSAL",pid)
        if prior is not None:
            if prior!=record:raise Denied("legacy execution identity collision")
            return prior
        kernel._proof(db,pid,"legacy-proposal",signed)
        kernel._event(db,"LEGACY_PROPOSAL",pid,record)
        return record
