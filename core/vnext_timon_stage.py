"""L2 bounded proposal-only Timon staging adapter.

One synthetic public file, pinned deployed strict-free Timon, one launch.
This is not a cooperative remote-model acceptance fence and cannot authorize
arbitrary code, real repo changes, publish, or production effects.
"""
from pathlib import Path
import json
import os
import re
import sqlite3
import stat
import subprocess
import time
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,TIMON_CAPABILITY,canonical,digest
from core.vnext_oracle_contract import artifact_tree,hash_bytes
from core.vnext_receiver import FixtureReceiver

TIMON_SHA="0a185945df9a5fbd0956e4729d1c4bb1de8f26ac"
TIMON_TREE="2ac0faccf0738076a714295283b28286b58381a2"
MODEL="opencode/deepseek-v4.1-flash-free"
ROUTE="opencode-anonymous-free provider=opencode endpoint=opencode-builtin"
BEFORE=b"import sys\na,b=map(int,sys.stdin.read().split())\nprint(a-b)\n"
AFTER=b"import sys\na,b=map(int,sys.stdin.read().split())\nprint(a+b)\n"
MISSION=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
PROMPT=("Edit only candidate.py in the current disposable workspace. Replace the "
        "entire contents with the following exact three lines, including final newline:\n"
        + AFTER.decode() +
        "Do not change other files, commit, push, fetch, call additional agents, "
        "or read outside this workspace.")


class SpawnUncertain(Denied):
    def __init__(self,reason,mission=None):
        super().__init__(reason)
        self.mission=mission


def require_approved_workspace(workspace,roots):
    """Mirror Timon's pinned retaining-route check; require dedicated child."""
    actual=Path(workspace).resolve(strict=True)
    for entry in roots.split(":"):
        root=Path(entry.strip())
        if not entry.strip() or not root.is_absolute():
            continue
        try: approved=root.resolve(strict=True)
        except OSError: continue
        if approved in actual.parents:
            return
    raise Denied("workspace outside operator-approved retaining-route roots")


def verify_timon_evidence(result,mission,lines,free_only):
    if (result.get("id")!=mission or result.get("interrupted_reason") or
        result.get("status") not in ("completed","running") or
        result.get("turn_complete") is not True or result.get("turn_active") is not False):
        raise Denied("Timon turn not proven complete")
    if type(result.get("total_cost_usd")) not in (int,float) or result["total_cost_usd"]!=0 or free_only!=1:
        raise Denied("unknown/paid or non-free mission")
    outcome=[]
    for e in result.get("events",[]):
        p=e.get("payload") or {}
        if isinstance(p,str):
            try:p=json.loads(p)
            except ValueError:p={"text":p}
        if "free usage limit reached" in json.dumps(p).lower():
            raise Denied("free quota refused")
        if e.get("type")=="result":
            if not isinstance(p,dict) or p.get("is_error") is not False:
                raise Denied("Timon provider returned error")
            outcome.append(p)
    if not outcome or not any(p.get("stop_reason")=="end_turn" and
        type(p.get("total_cost_usd")) in (int,float) and p["total_cost_usd"]==0 for p in outcome):
        raise Denied("missing successful zero-cost end_turn")
    if not lines or any(ROUTE not in line or f"model={MODEL} credential=anonymous cost=no-billable-credential" not in line for line in lines):
        raise Denied("missing or conflicting strict route")
    return {"route":MODEL,"route_digest":digest(lines),"result_digest":digest(result),
            "total_cost_usd":0,"free_only":True,"turn_complete":True}


class TimonCLI:
    """Trusted operator wiring, fixed model/path/prompt; no worker-chosen commands."""
    def __init__(self,repo,state,workspace,private_home,*,unit="timon-free-0a18594.service"):
        self.repo=Path(repo).resolve();self.state=Path(state).resolve()
        self.workspace=Path(workspace).resolve();self.home=Path(private_home).resolve()
        self.unit=unit
        self.cli=self.repo/"orchestrator/bin/timon"
        self.agent=None;self.created=False;self.git_metadata=None
        self.env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(self.home),
                  "LANG":"C.UTF-8","TIMON_HOME":str(self.state),"TIMON_API":"http://127.0.0.1:33001",
                  "GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1"}
        self.home.mkdir(mode=0o700,exist_ok=True)
        if self.workspace in (self.repo,self.state,self.home) or any(
                self.workspace in p.parents or p in self.workspace.parents for p in (self.repo,self.state,self.home)):
            raise Denied("workspace must be isolated from Timon service and private home")

    def _run(self,args,*,timeout=25,data=None,cwd=None,allow_fail=False):
        p=subprocess.run([str(a) for a in args],input=data,capture_output=True,timeout=timeout,
                         env=self.env,cwd=cwd)
        if p.returncode and not allow_fail:
            raise Denied("trusted CLI command failed: "+str(args[1] if len(args)>1 else args[0]))
        return p

    def _git(self,*args,cwd=None):
        return self._run(["git","-C",str(cwd or self.workspace),*args]).stdout.decode().strip()

    def _git_metadata(self):
        root=self.workspace/".git"
        if not stat.S_ISDIR(root.lstat().st_mode) or root.is_symlink():
            raise Denied("unexpected Git metadata path")
        items=[]
        for path in sorted(root.rglob("*")):
            st=path.lstat()
            if path.is_symlink() or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise Denied("unsafe Git metadata entry")
            if stat.S_ISREG(st.st_mode):
                if st.st_nlink!=1 or st.st_size>2_000_000:
                    raise Denied("unexpected Git metadata file")
                items.append((str(path.relative_to(root)),stat.S_IMODE(st.st_mode),hash_bytes(path.read_bytes())))
        return digest(items)

    def _manager_pid(self):
        # The trusted operator's local systemd manager needs its user bus.
        # Supply only the verified socket path for this one command; never
        # inherit the operator environment or pass the bus to agent commands.
        runtime=Path(f"/run/user/{os.getuid()}")
        bus=runtime/"bus"
        info=bus.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
            raise Denied("user manager bus not owned by operator")
        manager_env={**self.env,"XDG_RUNTIME_DIR":str(runtime),
                     "DBUS_SESSION_BUS_ADDRESS":"unix:path="+str(bus)}
        p=subprocess.run(["/usr/bin/systemctl","--user","show",self.unit,"-p","MainPID","--value"],
                         capture_output=True,timeout=20,env=manager_env)
        if p.returncode!=0:
            raise Denied("trusted local user manager unavailable")
        return int(p.stdout.strip())

    def preflight(self):
        if self._git("rev-parse","HEAD",cwd=self.repo)!=TIMON_SHA or self._git("rev-parse","HEAD^{tree}",cwd=self.repo)!=TIMON_TREE:
            raise Denied("Timon exact source mismatch")
        self._git("diff","--quiet","HEAD",cwd=self.repo)
        # Explicitly verify the deployed user-service, not old port 3000.
        pid=self._manager_pid()
        if pid<=0:
            raise Denied("Timon service inactive")
        env=dict(x.split(b"=",1) for x in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in x)
        if env.get(b"TIMON_STRICT_FREE_ONLY")!=b"1" or env.get(b"TIMON_MCP_HARD_ALLOWLIST")!=b"1" or env.get(b"TIMON_HOME")!=str(self.state).encode():
            raise Denied("wrong strict Timon service")
        if any(any(fragment in key for fragment in (b"API_KEY",b"ACCESS_TOKEN",b"PASSWORD",b"GITHUB_TOKEN",b"GH_TOKEN")) for key in env):
            raise Denied("ambient credential variables")
        require_approved_workspace(self.workspace,env.get(b"TIMON_STRICT_RETAINING_ROUTE_ROOTS",b"").decode())
        token=self.state/"daemon-token"
        if not token.is_file() or stat.S_IMODE(token.stat().st_mode)!=0o600:
            raise Denied("operator auth file not private")
        doctor=json.loads(self._run([self.cli,"doctor","--json"],timeout=45).stdout)
        strict=doctor.get("strictHostPreflight",{})
        host=strict.get("host",{})
        if strict.get("enabled") is not True or host.get("fence")!="verified" or host.get("mechanism")!="landlock" or host.get("abi",0)<3:
            raise Denied("strict native fence unavailable")
        if self.workspace.stat().st_dev!=self.home.stat().st_dev:
            raise Denied("unexpected staging filesystem")
        if os.statvfs(self.workspace).f_bavail*os.statvfs(self.workspace).f_frsize<1024**3:
            raise Denied("less than 1 GiB staging reserve")

    def prepare(self,sub):
        self.preflight()
        if sub["proposal_input"]!=artifact_tree(BEFORE) or sub["source"]!=artifact_tree(AFTER):
            raise Denied("only exact public fixture is supported")
        self.workspace.mkdir(mode=0o700,exist_ok=True)
        if list(self.workspace.iterdir()):
            raise Denied("workspace not fresh")
        self._git("init","-qb","main")
        (self.workspace/"candidate.py").write_bytes(BEFORE)
        self._git("add","candidate.py")
        self._git("-c","user.name=AIOS fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture")
        base=self._git("rev-parse","HEAD")
        self.git_metadata=self._git_metadata()
        self.agent="aios-dr-reset-"+sub["operation"][:12]
        result=self._run([self.cli,"agent","create",self.agent,"--role","coder","--backend","opencode",
                           "--model",MODEL,"--cwd",self.workspace,"--permission-mode","acceptEdits",
                           "--no-account-connectors","true","--excluded-mcp-servers","instabox,open-computer-use"],
                          data=PROMPT.encode())
        self.created=True
        json.loads(result.stdout)
        return base

    def launch(self,sub):
        if not self.created:
            raise Denied("not prepared")
        # Caller holds AIOS's local one-shot gate until this process is launched.
        # No remote acceptance fence is claimed; never send a second spawn.
        self.launch_started_ms=int(time.time()*1000)
        return subprocess.Popen([str(self.cli),"spawn",self.agent,"Perform the exact one-file correction now.",
            "--preamble","minimal","--idempotency-key",sub["operation"],"--backend","opencode","--model",MODEL],
            env=self.env,cwd=self.workspace,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

    def _correlate_read_only(self):
        # The unique staging agent is created anew for the operation. Never
        # call spawn again to recover an ID. Conflicting/missing rows stay unknown.
        try:
            with sqlite3.connect((self.state/"timon.db").as_uri()+"?mode=ro",uri=True) as db:
                rows=db.execute("SELECT id FROM missions WHERE agent_name=? AND started_at>=? AND backend_override=? AND model_override=? AND free_only=1",
                               (self.agent,self.launch_started_ms-1000,"opencode",MODEL)).fetchall()
        except sqlite3.Error:
            return None
        return rows[0][0] if len(rows)==1 and MISSION.fullmatch(rows[0][0]) else None

    def mission_id(self,proc):
        try: out,err=proc.communicate(timeout=30)
        except subprocess.TimeoutExpired as exc:
            proc.kill();out,err=proc.communicate()
            raise SpawnUncertain("spawn response unknown; stderr_sha="+hash_bytes(err),
                                 self._correlate_read_only()) from exc
        if proc.returncode!=0:
            # Keep a typed diagnostic without exposing transcript, headers,
            # prompts or credentials. Never infer no execution from exit code.
            lower=err.decode(errors="replace").lower()
            category=next((label for label,needle in (
                ("retaining-route-refused","retaining_route_roots"),
                ("quota-refused","free usage limit reached"),
                ("model-not-found","model not found"),
                ("fence-refused","fence refused"),
                ("strict-preflight-refused","strict mission preflight refused"))
                if needle in lower),"spawn-refused-or-unknown")
            raise SpawnUncertain(category+"; stderr_sha="+hash_bytes(err),
                                 self._correlate_read_only())
        try: mission=json.loads(out).get("mission_id")
        except (ValueError,AttributeError):mission=None
        if type(mission) is not str or not MISSION.fullmatch(mission):
            raise SpawnUncertain("missing mission identity",self._correlate_read_only())
        return mission

    def observe(self,mission,base):
        # Actual CLI polls ?view=status; its one full result remains local only.
        res=self._run([self.cli,"wait",mission,"--timeout=120","--json"],timeout=145,allow_fail=True)
        if res.returncode==3:
            raise Denied("poll timeout; observe existing mission, never respawn")
        if res.returncode:
            raise Denied("mission observer failed")
        result=json.loads(res.stdout)
        tag=f"[strict-route:{mission[:8]}]"
        lines=[]
        for log in sorted((self.state/"tmp").glob("daemon-*.log")):
            with log.open(errors="replace") as fh:
                lines.extend(line.rstrip("\n") for line in fh if tag in line)
        dbpath=(self.state/"timon.db").as_uri()+"?mode=ro"
        with sqlite3.connect(dbpath,uri=True) as db:
            row=db.execute("SELECT free_only FROM missions WHERE id=?",(mission,)).fetchone()
        evidence=verify_timon_evidence(result,mission,lines,None if row is None else row[0])
        # Stop the scoped agent before inspecting mutable output.
        self.stop()
        path=self.workspace/"candidate.py"
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
            raise Denied("candidate is not a single regular file")
        if {p.name for p in self.workspace.iterdir()}!={".git","candidate.py"} or self._git_metadata()!=self.git_metadata:
            raise Denied("unexpected files or Git metadata changes")
        if self._git("rev-parse","HEAD")!=base or self._git("--no-optional-locks","status","--porcelain","--untracked-files=all")!="M candidate.py" or self._git("remote"):
            raise Denied("unexpected Git or workspace changes")
        data=path.read_bytes()
        if data!=AFTER:
            raise Denied("candidate exact bytes not accepted")
        return data,{**evidence,"mission":mission,"input_tree":artifact_tree(BEFORE),
                     "candidate_tree":artifact_tree(data),"base_commit":base}

    def stop(self):
        if self.created:
            p=self._run([self.cli,"stop","agent",self.agent],timeout=25,allow_fail=True)
            self.created=False
            if p.returncode:
                raise Denied("scoped agent stop not confirmed")


class TimonProposalReceiver(FixtureReceiver):
    """Receiver evidence for proposal-only staging; no generic external effects."""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        with sqlite3.connect(self.filename) as db:
            db.execute("CREATE TABLE IF NOT EXISTS timon_attempts(operation TEXT PRIMARY KEY,mission TEXT,state TEXT NOT NULL,diagnostic TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS proposal_artifacts(operation TEXT PRIMARY KEY,data BLOB NOT NULL,proof TEXT NOT NULL)")

    def run(self,request,sub,client):
        if sub["capability"]!=TIMON_CAPABILITY or sub["receiver_instance"]!=self.instance:
            raise Denied("wrong proposal receiver")
        op=sub["operation"]
        with sqlite3.connect(self.filename) as db:
            if not db.execute("INSERT OR IGNORE INTO timon_attempts(operation,mission,state) VALUES(?,NULL,'PREPARING')",(op,)).rowcount:
                raise Denied("operation already attempted; no respawn")
        try:
            base=client.prepare(sub)
            with self.kernel.stage_proposal_gate(request,self.receiver,self.instance) as (actual,deadline):
                if actual!=sub:
                    raise Denied("proposal binding mismatch")
                self.kernel.check_receiver_deadline(deadline)
                with sqlite3.connect(self.filename) as db:
                    db.execute("UPDATE timon_attempts SET state='LAUNCH_UNKNOWN' WHERE operation=?",(op,))
                proc=client.launch(actual)
            # Both authority locks are released. We do not pretend that a
            # local Popen is atomic with Timon's remote model acceptance.
            mission=client.mission_id(proc)
            with sqlite3.connect(self.filename) as db:
                db.execute("UPDATE timon_attempts SET mission=?,state='OBSERVING' WHERE operation=?",(mission,op))
            data,proof=client.observe(mission,base)
            if artifact_tree(data)!=sub["source"]:
                raise Denied("actual proposal tree differs")
            body={"store":sub["store"],"effect":sub["effect"],"operation":op,
                  "submission":digest(sub),"receiver_instance":self.instance,
                  "evidence":digest({"operation":op,"submission":sub,"proposal":proof}),
                  "outcome":"OBSERVED_SUCCESS","proposal":proof}
            payload={"version":VERSION,"signer":self.receiver,"kind":"receipt","body":body}
            receipt={"signer":self.receiver,"kind":"receipt","body":body,
                     "signature":self.key.sign(canonical(payload).encode()).hex()}
            with sqlite3.connect(self.filename) as db:
                db.execute("INSERT INTO applied VALUES(?,?,?)",(op,canonical(sub),canonical(receipt)))
                db.execute("INSERT INTO proposal_artifacts VALUES(?,?,?)",(op,data,canonical(proof)))
                db.execute("UPDATE timon_attempts SET state='OBSERVED' WHERE operation=?",(op,))
            return receipt
        except BaseException as exc:
            with sqlite3.connect(self.filename) as db:
                if isinstance(exc,SpawnUncertain):
                    db.execute("UPDATE timon_attempts SET state='UNKNOWN',mission=coalesce(mission,?),diagnostic=? WHERE operation=?",
                               (exc.mission,str(exc),op))
                else:
                    db.execute("UPDATE timon_attempts SET state='UNKNOWN' WHERE operation=?",(op,))
            raise
        finally:
            client.stop()
