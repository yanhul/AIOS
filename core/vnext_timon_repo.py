"""L2 strictly bounded actual public AIOS doc proposal pilot.

Only the selected public document bytes enter a fresh one-file remote-less
workspace. The owner plan and one-shot effect are separate from the B3
synthetic route. The model cannot commit, publish, or obtain a generic shell
authority from this adapter. A trusted local object assembly reconstructs
the exact full-repo proposal, which still requires B7/B8 independent review.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from core.vnext_authority import (Denied,canonical,digest,REPO_DOC_CAPABILITY,
                                 REPO_DOC_PATH,REPO_DOC_TARGET)
from core.vnext_git_capture import Capture,capture
from core.vnext_repo_review import validate_plan
from core.vnext_timon_stage import TimonCLI,TimonProposalReceiver,MODEL

NOTE=b"""
### Inspect the independent review result

After receiving or reconciling the signed observation, query the owner-only
review status using `python -m scripts.dr_reset_operator review-status
--config /absolute/fixture.json < signed-status.json`. A missing reply or
incomplete independent decision is not permission to resend a writer request.
"""
MAX_DOC=64*1024


def sha(data):return hashlib.sha256(data).hexdigest()


def proposed_doc(git_dir,plan):
    validate_plan(plan)
    if plan["repo"]!="yanhul/AIOS" or plan["scope"]!=[{"path":REPO_DOC_PATH,"op":"modify"}]:
        raise Denied("only fixed public AIOS document pilot")
    reader=Capture(git_dir)
    tree,_=reader.commit(plan["base_commit"])
    if tree!=plan["base_tree"]:raise Denied("wrong actual base tree")
    fact=reader.inventory(tree).get(REPO_DOC_PATH)
    if fact is None or fact["mode"]!="100644":raise Denied("missing regular public document")
    before=reader.object(fact["blob"],"blob")
    try:before.decode("utf-8")
    except UnicodeError as exc:raise Denied("expected public UTF-8 document") from exc
    after=before+NOTE
    if not before.endswith(b"\n") or NOTE in before or len(after)>MAX_DOC:
        raise Denied("public doc not eligible for fixed one-time append")
    return before,after


class RepoDocCLI(TimonCLI):
    def __init__(self,repo,state,workspace,private_home,*,git_dir,plan):
        super().__init__(repo,state,workspace,private_home)
        self.plan=validate_plan(plan)
        self.before,self.after=proposed_doc(git_dir,plan)

    def prepare(self,sub):
        self.preflight()
        if (sub["capability"],sub["target"],sub["review_id"],sub["proposal_input"],sub["source"])!=(
                REPO_DOC_CAPABILITY,REPO_DOC_TARGET,digest(self.plan),sha(self.before),sha(self.after)):
            raise Denied("repo doc input or plan mismatch")
        self.workspace.mkdir(mode=0o700,exist_ok=True)
        if list(self.workspace.iterdir()):raise Denied("workspace not fresh")
        self._git("init","-qb","main")
        (self.workspace/"candidate.md").write_bytes(self.before)
        self._git("add","candidate.md")
        self._git("-c","user.name=AIOS public doc fixture","-c","user.email=fixture@example.invalid","commit","-qm","public doc")
        base=self._git("rev-parse","HEAD")
        self.git_metadata=self._git_metadata(base)
        (self.home/"fixture-baseline.json").write_text(canonical({"base":base,"git_metadata":self.git_metadata}))
        self.agent="aios-dr-reset-"+sub["operation"][:12]
        prompt=("Edit only candidate.md: append this exact block including the leading and final newline. "
                "Preserve all existing bytes, and do not alter other files, commit, push, fetch, "
                "call more agents or read outside this workspace. Block follows:\n"+NOTE.decode())
        result=self._run([self.cli,"agent","create",self.agent,"--role","coder","--backend","opencode",
            "--model",MODEL,"--cwd",self.workspace,"--permission-mode","acceptEdits",
            "--no-account-connectors","true","--excluded-mcp-servers","instabox,open-computer-use"],data=prompt.encode())
        self.created=True
        json.loads(result.stdout)
        return base

    def observe(self,mission,base):
        evidence=self._observe_turn(mission)
        p=self.workspace/"candidate.md"
        info=p.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>MAX_DOC:
            raise Denied("unsafe doc proposal artifact")
        if {x.name for x in self.workspace.iterdir()}!={".git","candidate.md"} or self._git_metadata(base)!=self.git_metadata:
            raise Denied("unexpected files or Git metadata changes")
        if self._git("rev-parse","HEAD")!=base or self._git("--no-optional-locks","status","--porcelain","--untracked-files=all")!="M candidate.md" or self._git("remote"):
            raise Denied("unexpected Git or workspace changes")
        data=p.read_bytes()
        if data!=self.after:raise Denied("actual public doc output differs from exact approved append")
        return data,{**evidence,"mission":mission,"review_id":digest(self.plan),
                     "source_base_commit":self.plan["base_commit"],"workspace_base_commit":base,
                     "input_sha256":sha(self.before),"artifact_sha256":sha(data),
                     "git_verification":"exact-inventory+opencode-marker"}

    def recover_stopped_proposal(self,*_):
        raise Denied("repo pilot unknown outcome requires independent reconciliation; no respawn")


class RepoDocReceiver(TimonProposalReceiver):
    capability=REPO_DOC_CAPABILITY

    def launch_gate(self,request):
        return self.kernel.repo_doc_proposal_gate(request,self.receiver,self.instance)

    def _store_proposal(self,sub,data,proof):
        if sha(data)!=sub["source"] or proof["artifact_sha256"]!=sub["source"] or proof["review_id"]!=sub["review_id"]:
            raise Denied("actual repo doc artifact mismatch")
        return self._commit_proposal(sub,data,proof)

    def reconcile_existing(self,*_):
        raise Denied("repo pilot does not replay an uncertain operation")


def assemble_candidate(source_git_dir,output_git_dir,plan,data):
    """Trusted local Git objects only; no checkout, remote ref or model work."""
    before,after=proposed_doc(source_git_dir,plan)
    if data!=after:raise Denied("proposal bytes are not actual approved output")
    return _assemble_single(source_git_dir,output_git_dir,plan,data,REPO_DOC_PATH)


def _assemble_single(source_git_dir,output_git_dir,plan,data,path):
    """Internal object assembly for an already validated single-file proposal."""
    source=Path(source_git_dir);dest=Path(output_git_dir)
    if not source.is_absolute() or source.resolve(strict=True)!=source or not dest.is_absolute() or dest.exists():
        raise Denied("unsafe trusted Git object paths")
    if source==dest or source in dest.parents or dest in source.parents:
        raise Denied("overlapping Git object paths")
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_ALLOW_PROTOCOL":"file",
         "GIT_CONFIG_COUNT":"2","GIT_CONFIG_KEY_0":"maintenance.auto","GIT_CONFIG_VALUE_0":"false",
         "GIT_CONFIG_KEY_1":"gc.auto","GIT_CONFIG_VALUE_1":"0"}
    def git(*args,data=None,extra=None):
        try:return subprocess.run(["/usr/bin/git","--no-replace-objects",*map(str,args)],input=data,
                                  env={**env,**(extra or {})},cwd="/",stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                  timeout=30,check=True).stdout.decode().strip()
        except (OSError,subprocess.SubprocessError) as exc:raise Denied("trusted object assembly failed") from exc
    git("-c","protocol.file.allow=always","clone","--bare","--no-hardlinks","--no-tags","--",source,dest)
    idx=dest.parent/"review-index"
    if idx.exists():raise Denied("review index must be fresh")
    x={"GIT_INDEX_FILE":str(idx)}
    blob=git("--git-dir",dest,"hash-object","-w","--stdin",data=data)
    git("--git-dir",dest,"read-tree",plan["base_commit"],extra=x)
    git("--git-dir",dest,"update-index","--cacheinfo","100644,"+blob+","+path,extra=x)
    tree=git("--git-dir",dest,"write-tree",extra=x)
    candidate=git("--git-dir",dest,"-c","user.name=AIOS review","-c","user.email=review@example.invalid",
                  "-c","commit.gpgSign=false","commit-tree",tree,"-p",plan["base_commit"],
                  data=b"Bounded single-file proposal (review only)\n")
    obs=capture(dest,plan,candidate)
    if len(obs["changes"])!=1 or obs["changes"][0]["path"]!=path or obs["changes"][0]["after"]["sha256"]!=sha(data):
        raise Denied("reconstructed proposal scope mismatch")
    return candidate,obs


def read_stopped_rejection(client,mission,operation):
    """Read exact stopped B9 mission and actual rejected artifact, no launch.

    Uses a trusted controller baseline and the actual persisted Timon result
    after scoped stop. If correlation, strict route, complete turn or
    workspace integrity is absent, reconciliation remains UNKNOWN.
    """
    import re
    import sqlite3
    from core.vnext_timon_stage import MISSION,TIMON_SHA,TIMON_TREE,verify_timon_evidence,read_durable_timon_mission,verify_durable_timon_results
    if type(mission) is not str or not MISSION.fullmatch(mission):
        raise Denied("missing exact stopped mission")
    if not re.fullmatch("[0-9a-f]{64}",operation):raise Denied("invalid operation")
    agent="aios-dr-reset-"+operation[:12]
    # Historical readback: require the exact pinned CLI, never run doctor,
    # create, spawn, wait, stop or provider model discovery.
    if client._git("rev-parse","HEAD",cwd=client.repo)!=TIMON_SHA or client._git("rev-parse","HEAD^{tree}",cwd=client.repo)!=TIMON_TREE:
        raise Denied("wrong pinned Timon CLI")
    client._git("diff","--quiet","HEAD",cwd=client.repo)
    result=json.loads(client._run([client.cli,"status",mission],timeout=20).stdout)
    if result.get("agent_name")!=agent or result.get("backend_override")!="opencode" or result.get("model_override")!=MODEL:
        raise Denied("wrong stopped mission route or agent")
    lines=[];stops=[]
    for log in sorted((client.state/"tmp").glob("daemon-*.log")):
        with log.open(errors="replace") as fh:
            for line in fh:
                if f"[strict-route:{mission[:8]}]" in line:lines.append(line.rstrip("\n"))
                if f"[stop] agent {agent} by daemon:" in line:stops.append(line.rstrip("\n"))
    if len(stops)!=1:raise Denied("missing unique scoped stop")
    with sqlite3.connect((client.state/"timon.db").as_uri()+"?mode=ro",uri=True) as db:
        db.execute("BEGIN")
        row=read_durable_timon_mission(db,mission,agent=agent,phase="historical",result=result)
        evidence=verify_timon_evidence(result,mission,lines,row[0],stopped_after=stops[0],persisted_reason=row[2])
        verify_durable_timon_results(db,mission,result=result,stopped_after=stops[0])
    # Earlier durable turn proof must refer to the same successful live turn,
    # not just the same mission label. Current stopped status is independently
    # evaluated above; the stopped result digest may legitimately differ.
    live=json.loads((client.home/"turn-evidence.json").read_text())
    for k in ("mission","route","route_digest","free_only","turn_complete","total_cost_usd"):
        expected=mission if k=="mission" else evidence[k]
        if live.get(k)!=expected:raise Denied("prior live turn proof mismatch")
    if live.get("turn_proof")!="live-turn-complete" or not re.fullmatch("[0-9a-f]{64}",live.get("result_digest","")):
        raise Denied("missing durable live turn proof")
    baseline=json.loads((client.home/"fixture-baseline.json").read_text())
    base=baseline["base"]
    if not re.fullmatch("[0-9a-f]{40}",base):raise Denied("invalid recorded workspace baseline")
    if {p.name for p in client.workspace.iterdir()}!={".git","candidate.md"} or client._git_metadata(base)!=baseline["git_metadata"]:
        raise Denied("workspace metadata differs from trusted baseline")
    if client._git("rev-parse","HEAD")!=base or client._git("--no-optional-locks","status","--porcelain","--untracked-files=all")!="M candidate.md" or client._git("remote"):
        raise Denied("unexpected workspace or Git state")
    if client._run(["git","-C",client.workspace,"show","HEAD:candidate.md"]).stdout!=client.before:
        raise Denied("wrong actual public input baseline")
    p=client.workspace/"candidate.md"
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>MAX_DOC:
            raise Denied("unsafe rejected artifact")
        with os.fdopen(fd,"rb",closefd=False) as f:data=f.read(MAX_DOC+1)
        if len(data)!=info.st_size:raise Denied("rejected artifact changed during read")
    finally:os.close(fd)
    if data==client.after:raise Denied("not an exact-output rejection")
    proof={**evidence,"mission":mission,"review_id":digest(client.plan),
           "source_base_commit":client.plan["base_commit"],"workspace_base_commit":base,
           "input_sha256":sha(client.before),"expected_sha256":sha(client.after),"actual_sha256":sha(data),
           "live_result_digest":live["result_digest"],"git_verification":"exact-inventory+opencode-marker",
           "reason":"EXACT_OUTPUT_MISMATCH"}
    return data,proof


def reconcile_rejected(receiver,sub,client):
    """Persist a negative artifact in the existing receiver store; no spawn.

    Separate from the success artifact/applied tables. An existing negative
    record is replayable only if the same signed proof and actual bytes match.
    """
    import sqlite3
    from core.vnext_authority import VERSION
    if sub["capability"]!=REPO_DOC_CAPABILITY or sub["receiver_instance"]!=receiver.instance:
        raise Denied("wrong rejected receiver")
    op=sub["operation"]
    with sqlite3.connect(receiver.filename.as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT mission,state FROM timon_attempts WHERE operation=?",(op,)).fetchone()
    if row is None or row[1] not in ("UNKNOWN","REJECTED") or not row[0] or receiver.lookup(op) is not None:
        raise Denied("missing eligible unknown writer operation")
    data,proof=read_stopped_rejection(client,row[0],op)
    if (proof["review_id"],proof["input_sha256"],proof["expected_sha256"],proof["actual_sha256"])!=(
            sub["review_id"],sub["proposal_input"],sub["source"],sha(data)) or sha(data)==sub["source"]:
        raise Denied("rejection differs from exact writer contract")
    body={"store":sub["store"],"effect":sub["effect"],"operation":op,"submission":digest(sub),
          "receiver_instance":receiver.instance,"outcome":"OBSERVED_REJECTED","proposal":proof,
          "evidence":digest({"operation":op,"submission":sub,"proposal":proof,"outcome":"OBSERVED_REJECTED"})}
    env={"signer":receiver.receiver,"kind":"repo-doc-rejected-receipt","body":body}
    receipt={**env,"signature":receiver.key.sign(canonical({"version":VERSION,**env}).encode()).hex()}
    with sqlite3.connect(receiver.filename) as db:
        db.execute("CREATE TABLE IF NOT EXISTS rejected_artifacts(operation TEXT PRIMARY KEY,submission TEXT NOT NULL,data BLOB NOT NULL,receipt TEXT NOT NULL)")
        prior=db.execute("SELECT submission,data,receipt FROM rejected_artifacts WHERE operation=?",(op,)).fetchone()
        if prior is not None:
            if prior!=(canonical(sub),data,canonical(receipt)):raise Denied("conflicting negative artifact evidence")
            return receipt
        changed=db.execute("UPDATE timon_attempts SET state='REJECTED' WHERE operation=? AND mission=? AND state='UNKNOWN'",
                           (op,row[0])).rowcount
        if changed!=1:raise Denied("rejected writer state changed")
        db.execute("INSERT INTO rejected_artifacts VALUES(?,?,?,?)",(op,canonical(sub),data,canonical(receipt)))
    return receipt


def independently_observe_rejection(kernel,receiver_db,sub,receipt,client):
    """Independent reference oracle checks exact signed negative and bytes."""
    import sqlite3
    signer,body,signed=kernel._signed(receipt,"receiver","repo-doc-rejected-receipt")
    if signer!=sub["receiver"] or body["operation"]!=sub["operation"]:
        raise Denied("wrong rejected receiver evidence")
    data,proof=read_stopped_rejection(client,body["proposal"]["mission"],sub["operation"])
    with sqlite3.connect(Path(receiver_db).as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT submission,data,receipt FROM rejected_artifacts WHERE operation=?",(sub["operation"],)).fetchone()
    if row is None or row!=(canonical(sub),data,canonical(signed)) or body["proposal"]!=proof:
        raise Denied("independent rejected artifact evidence mismatch")
    if sha(data)==sub["source"] or sha(data)!=body["proposal"]["actual_sha256"]:
        raise Denied("independent rejected hash mismatch")
    return {"effect":sub["effect"],"rejection":signed,"actual_sha256":sha(data),"result":"FAIL"}
