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
    git("--git-dir",dest,"update-index","--cacheinfo","100644,"+blob+","+REPO_DOC_PATH,extra=x)
    tree=git("--git-dir",dest,"write-tree",extra=x)
    candidate=git("--git-dir",dest,"-c","user.name=AIOS review","-c","user.email=review@example.invalid",
                  "-c","commit.gpgSign=false","commit-tree",tree,"-p",plan["base_commit"],
                  data=b"Bounded public document proposal (review only)\n")
    obs=capture(dest,plan,candidate)
    if len(obs["changes"])!=1 or obs["changes"][0]["after"]["sha256"]!=sha(data):
        raise Denied("reconstructed proposal scope mismatch")
    return candidate,obs
