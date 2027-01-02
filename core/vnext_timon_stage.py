"""L2 bounded proposal-only Timon staging adapter.

One synthetic public file, pinned deployed strict-free Timon, one launch.
This is not a cooperative remote-model acceptance fence and cannot authorize
arbitrary code, real repo changes, publish, or production effects.
"""
from pathlib import Path
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import time
from datetime import datetime
import configparser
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


FREE_ROUTE_STOPS = ("free_route_quota", "free_route_unknown")


def require_no_durable_free_stop(reason):
    """A persisted Timon negative diagnostic can veto, never grant, a proposal."""
    if reason in FREE_ROUTE_STOPS:
        raise Denied("Timon durable free-route stop; no proposal or replay")


def require_durable_timon_state(status, reason, *, phase):
    """The DB state is an independent negative veto, not a completion grant.

    A valid turn may remain running until the controller requests its scoped
    stop. Only a clean completed row or the exact killed termination is
    admissible after that stop; a failure is never proof of quiescent success.
    Historical readback requires the latter and independently matches timing.
    """
    require_no_durable_free_stop(reason)
    live = status in ("running", "completed") and reason is None
    stopped = status == "terminated" and reason == "killed"
    if phase == "live" and live:
        return
    if phase == "historical" and stopped:
        return
    if phase == "scope" and (live or stopped or (status == "running" and reason == "killed")):
        return
    raise Denied("Timon durable mission state contradicts successful observation")


def read_durable_timon_mission(db, mission, *, agent=None, phase, result=None):
    """Read a pinned mission row under a SQLite snapshot and affirm its phase."""
    sql = "SELECT free_only,status,interrupted_reason,ended_at FROM missions WHERE id=?"
    args = (mission,)
    if agent is not None:
        sql += " AND agent_name=?"
        args += (agent,)
    row = db.execute(sql, args).fetchone()
    if row is None:
        raise Denied("missing exact durable mission state")
    free_only,status,reason,ended = row
    require_durable_timon_state(status,reason,phase=phase)
    if type(free_only) is not int or free_only != 1:
        raise Denied("unknown/paid or non-free durable mission")
    if phase == "historical" and (result is None or type(ended) is not int or
                                  type(result.get("ended_at")) is not int or ended != result["ended_at"]):
        raise Denied("Timon durable mission state stop timestamp mismatch")
    return free_only,status,reason,ended


def verify_timon_result_events(events, *, stop_ms=None):
    """Shared strict result predicate for both the CLI and SQLite projection."""
    def unique_pairs(pairs):
        obj={}
        for key,value in pairs:
            if key in obj:raise ValueError("duplicate result key")
            obj[key]=value
        return obj

    def nonfinite_constant(_):
        raise ValueError("nonfinite result constant")

    def finite_float(raw):
        value=float(raw)
        if not -float("inf")<value<float("inf"):
            raise ValueError("nonfinite result number")
        return value

    outcome=[]
    for e in events:
        p=e.get("payload") or {}
        if isinstance(p,str):
            if e.get("type")=="result":
                try:p=json.loads(p,object_pairs_hook=unique_pairs,parse_constant=nonfinite_constant,parse_float=finite_float)
                except (ValueError,RecursionError) as exc:raise Denied("invalid serialized Timon result") from exc
            else:
                try:p=json.loads(p)
                except ValueError:p={"text":p}
        if "free usage limit reached" in json.dumps(p).lower():
            raise Denied("free quota refused")
        if e.get("type")=="result":
            if not isinstance(p,dict) or p.get("is_error") is not False:
                raise Denied("Timon provider returned error")
            # A zero-cost end_turn cannot hide a paid/unknown earlier or later result.
            if type(p.get("total_cost_usd")) not in (int,float) or p["total_cost_usd"]!=0:
                raise Denied("unknown/paid Timon result event")
            if stop_ms is not None and (type(e.get("timestamp")) is not int or e["timestamp"]>stop_ms):
                raise Denied("result not before scoped stop")
            outcome.append(p)
    # A preceding end_turn cannot prove completion of a later result.
    # All result events have already been verified as successful and zero-cost.
    if not outcome or outcome[-1].get("stop_reason")!="end_turn":
        raise Denied("missing final successful zero-cost end_turn")
    return len(outcome)


def verify_durable_timon_results(db, mission, *, result=None, stopped_after=None, stop_requested_ms=None):
    """A stale CLI snapshot cannot override missing, failed or newer DB results."""
    rows=db.execute("""SELECT id,timestamp,CASE WHEN length(payload)<=1048576 THEN payload END
        FROM events WHERE mission_id=? AND type='result' ORDER BY id LIMIT 129""",(mission,)).fetchall()
    if not rows or len(rows)>128:
        raise Denied("missing or excessive durable result events")
    try:
        stop_ms=stop_requested_ms if stopped_after is None else int(datetime.fromisoformat(stopped_after.split()[0].replace("Z","+00:00")).timestamp()*1000)
        durable=[{"type":"result","timestamp":ts,"payload":payload} for _,ts,payload in rows]
        count=verify_timon_result_events(durable,stop_ms=stop_ms)
        if result is not None:
            cli_events=[e for e in result.get("events",[]) if e.get("type")=="result"]
            if count!=len(cli_events):
                raise Denied("result count differs from CLI observation")
            # The pinned CLI returns DB event id, timestamp, and parsed payload.
            # Compare exact canonical result rows, not merely their count or
            # selected success fields; never retain the extra raw transcript.
            for (event_id,ts,payload),event in zip(rows,cli_events):
                value=event.get("payload")
                if isinstance(value,str):value=json.loads(value)
                if type(event.get("id")) is not int or type(event.get("timestamp")) is not int or (event["id"],event["timestamp"])!=(event_id,ts) or canonical(value)!=canonical(json.loads(payload)):
                    raise Denied("result identity or payload differs from durable observation")
    except (ValueError,TypeError,Denied) as exc:
        raise Denied("Timon durable result evidence contradicts successful observation") from exc
    return digest(rows)


LATE_TIMON_EVENTS=("result","backend_failed","spawn_failed","fence_refused","rate_limit_event","turn_interrupted")


def capture_timon_turn_snapshot(db,mission,*,result=None):
    verified=verify_durable_timon_results(db,mission,result=result)
    watermark=db.execute("SELECT coalesce(max(id),0) FROM events WHERE mission_id=?",(mission,)).fetchone()[0]
    if type(watermark) is not int or watermark<=0:
        raise Denied("missing durable event watermark")
    return {"watermark":watermark,"results":verified}


def verify_post_stop_snapshot(db,mission,agent,snapshot,*,result=None):
    row=read_durable_timon_mission(db,mission,agent=agent,phase="scope")
    if row[1] not in ("completed","terminated") or type(row[3]) is not int:
        raise Denied("post-stop durable mission state is not terminal")
    if db.execute("SELECT 1 FROM events WHERE mission_id=? AND id>? AND type IN ("+
                  ",".join("?" for _ in LATE_TIMON_EVENTS)+") LIMIT 1",
                  (mission,snapshot["watermark"],*LATE_TIMON_EVENTS)).fetchone():
        raise Denied("late durable result or diagnostic after live snapshot")
    if verify_durable_timon_results(db,mission,result=result)!=snapshot["results"]:
        raise Denied("durable result changed after live snapshot")
    return row


def verify_timon_evidence(result,mission,lines,free_only,*,stopped_after=None,persisted_reason=None,stop_requested_ms=None):
    require_no_durable_free_stop(persisted_reason)
    if result.get("id")!=mission or result.get("turn_active") is not False:
        raise Denied("Timon turn not proven complete")
    historical=stopped_after is not None or stop_requested_ms is not None
    if not historical:
        if result.get("interrupted_reason") or result.get("status") not in ("completed","running") or result.get("turn_complete") is not True:
            raise Denied("Timon turn not proven complete")
        turn_proof="live-turn-complete"
    else:
        if result.get("status")!="terminated" or result.get("interrupted_reason")!="killed" or result.get("turn_complete") is not True:
            raise Denied("not a confirmed scoped post-turn stop")
        try:
            stop_ms=stop_requested_ms if stopped_after is None else int(datetime.fromisoformat(stopped_after.split()[0].replace("Z","+00:00")).timestamp()*1000)
            ended=int(result["ended_at"])
        except (ValueError,TypeError,KeyError) as exc:
            raise Denied("missing stop timing evidence") from exc
        if (ended<stop_ms if stopped_after is None else abs(ended-stop_ms)>5000):
            raise Denied("stop timestamp mismatch")
        turn_proof="result-before-scoped-stop"
    if type(result.get("total_cost_usd")) not in (int,float) or result["total_cost_usd"]!=0 or free_only!=1:
        raise Denied("unknown/paid or non-free mission")
    verify_timon_result_events(result.get("events",[]),stop_ms=stop_ms if historical else None)
    if not lines or any(ROUTE not in line or f"model={MODEL} credential=anonymous cost=no-billable-credential" not in line for line in lines):
        raise Denied("missing or conflicting strict route")
    return {"route":MODEL,"route_digest":digest(lines),"result_digest":digest(result),
            "total_cost_usd":0,"free_only":True,"turn_complete":True,"turn_proof":turn_proof}


# Verified names from the isolated Timon unit (not values or ambient host
# families), plus the explicit source-only native profile/config switches.
DAEMON_ENV_KEYS=frozenset(b"""HOME LOGNAME PATH PORT TIMON_API TIMON_HOME
    TIMON_MCP_HARD_ALLOWLIST TIMON_STRICT_FREE_ONLY TIMON_STRICT_RETAINING_ROUTE_ROOTS
    TIMON_TELEMETRY USER LANG LC_ALL LC_CTYPE TMPDIR TIMON_ORCH_URL
    XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
    TIMON_AIOS_PUBLIC_FENCE_PROFILE TIMON_RESOURCE_GUARD_ENABLED
    TIMON_DISK_MIN_FREE_MB TIMON_MAX_PARALLEL TIMON_MAX_LIVE_MISSIONS
    TIMON_HARD_MAX_LIVE_MISSIONS TIMON_DAY_MAX_PARALLEL TIMON_DAY_MAX_LIVE_MISSIONS""".split())


def parse_daemon_environment(raw):
    env={}
    for entry in raw.split(b"\0"):
        if not entry:continue
        key,sep,value=entry.partition(b"=")
        if not sep or key in env or key not in DAEMON_ENV_KEYS:
            raise Denied("ambient credential or unapproved daemon environment variable")
        env[key]=value
    # The daemon itself may use its own systemd-user bus for the qualified
    # scope. No arbitrary socket or bus address, and never pass it to shim.
    if b"XDG_RUNTIME_DIR" in env or b"DBUS_SESSION_BUS_ADDRESS" in env:
        runtime=f"/run/user/{os.getuid()}".encode()
        if env.get(b"XDG_RUNTIME_DIR")!=runtime or env.get(b"DBUS_SESSION_BUS_ADDRESS")!=b"unix:path="+runtime+b"/bus":
            raise Denied("unapproved daemon manager bus environment")
    return env


def native_cli_path(raw):
    """Reuse only the exact checked daemon's root-controlled executable path.

    A native receiver must see the same installed tools as its daemon. Never
    import ambient PATH, accept relative search entries, or use a search path
    containing a non-root/writable parent or selected executable.
    """
    stage="format"
    try:
        if not isinstance(raw,bytes) or not 0<len(raw)<=4096:raise ValueError
        path=raw.decode("utf-8")
        entries=path.split(":")
        if len(entries)>32:raise ValueError
        def controlled(location,executable=False):
            # Resolve every symlink hop, not just its final destination.
            # A root-owned link through a writable alias is also unsafe.
            if location.anchor!="/":raise ValueError
            current=Path("/")
            pending=list(location.parts[1:]);links=0
            root=current.lstat()
            if root.st_uid!=0 or not stat.S_ISDIR(root.st_mode) or root.st_mode&0o022:raise ValueError("root")
            while pending:
                part=pending.pop(0)
                if part=="..":
                    current=current.parent
                    continue
                candidate=current/part
                st=candidate.lstat()
                if st.st_uid!=0:raise ValueError("owner")
                if stat.S_ISLNK(st.st_mode):
                    links+=1
                    if links>40:raise ValueError("link-limit")
                    target=candidate.readlink()
                    if target.is_absolute():
                        if target.anchor!="/":raise ValueError
                        current=Path("/")
                        parts=target.parts[1:]
                    else:parts=target.parts
                    pending=list(parts)+pending
                    if len(pending)>512:raise ValueError
                    continue
                if executable and not pending:
                    if not stat.S_ISREG(st.st_mode) or st.st_mode&0o022 or not st.st_mode&0o111:raise ValueError("file-mode")
                elif not stat.S_ISDIR(st.st_mode) or st.st_mode&0o022:raise ValueError("directory-mode")
                current=candidate
            if executable and not stat.S_ISREG(current.lstat().st_mode):raise ValueError
        for index,entry in enumerate(entries):
            stage="entry-"+str(index)
            directory=Path(entry)
            if not entry or not directory.is_absolute() or str(directory)!=entry or ".." in directory.parts or directory==Path("/"):
                raise ValueError
            controlled(directory)
        for executable in ("node","opencode","git"):
            stage="tool-"+executable
            selected=shutil.which(executable,path=path)
            if not selected:raise ValueError("not-found")
            controlled(Path(selected),executable=True)
        return path
    except (OSError,ValueError,UnicodeError,RuntimeError) as exc:
        reason=exc.args[0] if type(exc) is ValueError and exc.args and exc.args[0] in ("root","owner","directory-mode","file-mode","link-limit","not-found") else "invalid"
        # Only bounded labels, never a caller-controlled path or OS error text.
        raise Denied("native executable path missing or mutable: "+stage+"/"+reason) from exc


# Derived from the pinned Timon anonymousFreeProcessEnv, missionIdentityEnv
# and strict OpenCode route. The local Timon token is never forwarded from
# this one-file native writer to its external provider.
OPENCODE_ENV_FIXED={
    "OPENCODE_DISABLE_PROJECT_CONFIG":"1","OPENCODE_PURE":"1",
    "OPENCODE_DISABLE_CLAUDE_CODE":"1","OPENCODE_DISABLE_EXTERNAL_SKILLS":"1",
    "OPENCODE_DISABLE_AUTOUPDATE":"1","OPENCODE_DISABLE_LSP_DOWNLOAD":"1",
    "OPENCODE_AUTH_CONTENT":"{}",
}
NATIVE_ENV_KEYS=frozenset("""PATH HOME LANG LC_ALL LC_CTYPE TMPDIR
    TIMON_MISSION_ID TIMON_TRACE_ID TIMON_WORKFLOW_RUN_ID TIMON_WORKFLOW_NODE_ID
    TIMON_AGENT TIMON_API TIMON_PROJECT TIMON_API_TOKEN
    OPENCODE_CONFIG_CONTENT XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME""".split())|OPENCODE_ENV_FIXED.keys()


def native_provider_environment(source,*,required=False):
    if set(source)-NATIVE_ENV_KEYS:
        raise Denied("ambient credential or unapproved native launcher environment variable")
    for key,value in OPENCODE_ENV_FIXED.items():
        if (required or key in source) and source.get(key)!=value:
            raise Denied("native anonymous route flag differs")
    config=None
    if required or "OPENCODE_CONFIG_CONTENT" in source:
        def unique(pairs):
            out={}
            for key,value in pairs:
                if key in out:raise ValueError("duplicate native route config key")
                out[key]=value
            return out
        try:config=json.loads(source["OPENCODE_CONFIG_CONTENT"],object_pairs_hook=unique)
        except (KeyError,ValueError,TypeError) as exc:raise Denied("native anonymous route config unavailable") from exc
        if config!={"model":MODEL,"small_model":MODEL,"enabled_providers":["opencode"],
                   "share":"disabled","autoupdate":False,"mcp":{}}:
            raise Denied("native anonymous route config differs")
    if required and any(not source.get(k) for k in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_CACHE_HOME","XDG_STATE_HOME")):
        raise Denied("native anonymous route home missing")
    clean={k:v for k,v in source.items() if k!="TIMON_API_TOKEN"}
    if config is not None:clean["OPENCODE_CONFIG_CONTENT"]=canonical(config)
    return clean


def record_stop_intent(home,operation,mission,agent,snapshot,evidence,*,requested_ms=None):
    if not isinstance(operation,str) or not re.fullmatch("[0-9a-f]{64}",operation) or not MISSION.fullmatch(mission) or not isinstance(agent,str):
        raise Denied("stop intent missing exact operation/mission/agent")
    if agent not in ("aios-dr-reset-"+operation[:12],"aios-fenced-"+operation[:24]):
        raise Denied("stop intent agent binding")
    body={"operation":operation,"mission":mission,"agent":agent,
          "requested_ms":time.time_ns()//1_000_000 if requested_ms is None else requested_ms,
          "snapshot":snapshot,"route_digest":evidence["route_digest"],"live_result_digest":evidence["result_digest"]}
    write_stop_record(home,"stop-intent.json",body)
    return body


def write_stop_record(home,name,body):
    path=Path(home)/name
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(canonical(body).encode());f.flush();os.fsync(f.fileno())
        dfd=os.open(Path(home),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    except OSError as exc:raise Denied("controller stop record unavailable or already consumed") from exc


def read_stop_record(home,name):
    path=Path(home)/name
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
                raise Denied("invalid controller stop record ownership")
            raw=f.read(4097)
            after=os.fstat(f.fileno())
            if (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns):
                raise Denied("controller stop record changed during read")
        if len(raw)>4096:raise Denied("oversize controller stop record")
        body=json.loads(raw)
        if type(body) is not dict or canonical(body).encode()!=raw:raise Denied("malformed controller stop record")
        return body
    except (OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
        raise Denied("missing or malformed controller stop record") from exc


def record_stop_confirmation(home,intent,terminal):
    body={"intent_digest":digest(intent),"terminal":list(terminal)}
    write_stop_record(home,"stop-confirmed.json",body)



def read_stop_intent(home,operation,mission,agent):
    try:
        body=read_stop_record(home,"stop-intent.json")
        if set(body)!={"operation","mission","agent","requested_ms","snapshot","route_digest","live_result_digest"}:
            raise Denied("malformed controller stop intent")
        if (body["operation"],body["mission"],body["agent"])!=(operation,mission,agent):
            raise Denied("wrong controller stop intent binding")
        snapshot=body["snapshot"]
        if set(snapshot)!={"watermark","results"} or type(snapshot["watermark"]) is not int or snapshot["watermark"]<=0 or type(body["requested_ms"]) is not int or body["requested_ms"]<=0:
            raise Denied("invalid controller stop intent facts")
        if not all(isinstance(x,str) and re.fullmatch("[0-9a-f]{64}",x) for x in (snapshot["results"],body["route_digest"],body["live_result_digest"])):
            raise Denied("invalid controller stop commitment")
        return body
    except (OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
        raise Denied("missing or malformed controller stop intent") from exc


def verify_historical_timon_readback(client,mission,agent,operation,result,lines):
    """Historical stop proof comes only from controller intent, never log text."""
    intent=read_stop_intent(client.home,operation,mission,agent)
    confirmed=read_stop_record(client.home,"stop-confirmed.json")
    with sqlite3.connect((client.state/"timon.db").as_uri()+"?mode=ro",uri=True) as db:
        db.execute("BEGIN")
        row=read_durable_timon_mission(db,mission,agent=agent,phase="historical",result=result)
        if confirmed!={"intent_digest":digest(intent),"terminal":list(row)}:
            raise Denied("controller stop confirmation does not bind current terminal state")
        evidence=verify_timon_evidence(result,mission,lines,row[0],persisted_reason=row[2],
                                       stop_requested_ms=intent["requested_ms"])
        verify_post_stop_snapshot(db,mission,agent,intent["snapshot"],result=result)
        verify_durable_timon_results(db,mission,result=result,stop_requested_ms=intent["requested_ms"])
    if evidence["route_digest"]!=intent["route_digest"]:
        raise Denied("historical route changed since controller stop intent")
    evidence={**evidence,"result_digest":digest({"cli":evidence["result_digest"],"durable":intent["snapshot"]})}
    return evidence,intent


class TimonCLI:
    """Trusted operator wiring, fixed model/path/prompt; no worker-chosen commands."""
    def __init__(self,repo,state,workspace,private_home,*,unit="timon-free-0a18594.service"):
        self.repo=Path(repo).resolve();self.state=Path(state).resolve()
        self.workspace=Path(workspace).resolve();self.home=Path(private_home).resolve()
        self.unit=unit
        self.cli=self.repo/"orchestrator/bin/timon"
        self.agent=None;self.operation=None;self.created=False;self.git_metadata=None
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
        # The trusted fixture commit must not launch asynchronous Git
        # maintenance that mutates the metadata while it is measured.
        # Per-command flags do not alter the stored fixture Git config.
        # Native profile packages are root-owned and immutable; permit only
        # the exact operator-pinned Git checkout, never arbitrary safe dirs.
        trusted=["--no-optional-locks","-c","safe.directory="+str(self.repo)] if getattr(self,"backend_profile",None) is not None and cwd==self.repo else []
        return self._run(["git","-c","maintenance.auto=false","-c","gc.auto=0",*trusted,
                          "-C",str(cwd or self.workspace),*args]).stdout.decode().strip()

    def _git_metadata(self,base=None):
        root=self.workspace/".git"
        if not stat.S_ISDIR(root.lstat().st_mode) or root.is_symlink():
            raise Denied("unexpected Git metadata path")
        items=[]
        for path in sorted(root.rglob("*")):
            try:st=path.lstat()
            except FileNotFoundError as exc:raise Denied("Git metadata changed during scan") from exc
            if path.is_symlink() or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise Denied("unsafe Git metadata entry")
            if stat.S_ISREG(st.st_mode):
                if st.st_nlink!=1 or st.st_size>2_000_000:
                    raise Denied("unexpected Git metadata file")
                rel=str(path.relative_to(root))
                data=path.read_bytes()
                if rel=="opencode":
                    # OpenCode v1.19.5 writes the Git project ID here (root
                    # commit in an otherwise remote-less single-commit fixture).
                    # Do not allow any other cache file or unexpected content.
                    if base is None or data!=base.encode():
                        raise Denied("unexpected OpenCode project marker")
                    continue
                items.append((rel,stat.S_IMODE(st.st_mode),hash_bytes(data)))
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
        # Explicitly verify the deployed user-service, not old port 3000.
        pid=self._manager_pid()
        if pid<=0:
            raise Denied("Timon service inactive")
        env=parse_daemon_environment(Path(f"/proc/{pid}/environ").read_bytes())
        if env.get(b"TIMON_STRICT_FREE_ONLY")!=b"1" or env.get(b"TIMON_MCP_HARD_ALLOWLIST")!=b"1" or env.get(b"TIMON_HOME")!=str(self.state).encode():
            raise Denied("wrong strict Timon service")
        if getattr(self,"backend_profile",None) is not None and (env.get(b"TIMON_AIOS_PUBLIC_FENCE_PROFILE")!=str(self.backend_profile).encode() or env.get(b"TIMON_RESOURCE_GUARD_ENABLED")==b"0"):
            raise Denied("Timon daemon lacks exact native profile or scope guard")
        if getattr(self,"backend_profile",None) is not None:
            # Timon's missionIdentityEnv uses apiBaseUrl(), which reads
            # TIMON_ORCH_URL (not TIMON_API) and otherwise emits localhost.
            # The native profile allows the exact 127.0.0.1 URL only. Never
            # consume a one-shot request when the explicit daemon URL differs.
            expected=self.env["TIMON_API"].encode()
            if env.get(b"TIMON_ORCH_URL")!=expected:
                raise Denied("native Timon orchestrator URL not explicitly bound")
            # The authenticated daemon's immutable tools (especially OpenCode)
            # may not be on the ordinary system PATH used for legacy clients.
            self.env["PATH"]=native_cli_path(env.get(b"PATH",b""))
        source_pin=getattr(self,"source_pin",(TIMON_SHA,TIMON_TREE))
        if self._git("rev-parse","HEAD",cwd=self.repo)!=source_pin[0] or self._git("rev-parse","HEAD^{tree}",cwd=self.repo)!=source_pin[1]:
            raise Denied("Timon exact source mismatch")
        self._git("diff","--quiet","HEAD",cwd=self.repo)
        require_approved_workspace(self.workspace,env.get(b"TIMON_STRICT_RETAINING_ROUTE_ROOTS",b"").decode())
        token=self.state/"daemon-token"
        if not token.is_file() or stat.S_IMODE(token.stat().st_mode)!=0o600:
            raise Denied("operator auth file not private")
        doctor=json.loads(self._run([self.cli,"doctor","--json"],timeout=45).stdout)
        strict=doctor.get("strictHostPreflight",{})
        host=strict.get("host",{})
        if strict.get("enabled") is not True or host.get("fence")!="verified" or host.get("mechanism")!="landlock" or host.get("abi",0)<3:
            raise Denied("strict native fence unavailable")
        if getattr(self,"backend_profile",None) is not None and host.get("systemd")!="verified":
            raise Denied("operational proposal requires verified systemd scope support")
        if self.workspace.stat().st_dev!=self.home.stat().st_dev:
            raise Denied("unexpected staging filesystem")
        if os.statvfs(self.workspace).f_bavail*os.statvfs(self.workspace).f_frsize<1024**3:
            raise Denied("less than 1 GiB staging reserve")

    def prepare(self,sub):
        self.operation=sub["operation"]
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
        self.git_metadata=self._git_metadata(base)
        (self.home/"fixture-baseline.json").write_text(canonical({"base":base,"git_metadata":self.git_metadata}))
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
            env=self.env,cwd=self.workspace,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)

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
        watch=getattr(self,"watch",None)
        try:
            if watch is None:out,err=proc.communicate(timeout=30)
            else:
                end=time.monotonic()+30
                while True:
                    watch()
                    remaining=end-time.monotonic()
                    if remaining<=0:raise subprocess.TimeoutExpired(proc.args,30)
                    try:out,err=proc.communicate(timeout=min(2,remaining));break
                    except subprocess.TimeoutExpired:continue
                watch()
        except subprocess.TimeoutExpired as exc:
            proc.kill();out,err=proc.communicate()
            raise SpawnUncertain("spawn response unknown; stderr_sha="+hash_bytes(err),
                                 self._correlate_read_only()) from exc
        except BaseException as exc:
            if proc.poll() is None:proc.kill()
            proc.communicate()
            raise SpawnUncertain("local spawn observation interrupted; remote acceptance unknown",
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

    def _observation_snapshot(self,mission):
        """Diagnostic only. Never elevate event presence into provider acceptance."""
        dbpath=(self.state/"timon.db").as_uri()+"?mode=ro"
        empty={"session_ready":False,"events":{},"result_error":None,"failure_category":None,"backend_exit_code":None}
        try:
            with sqlite3.connect(dbpath,uri=True,timeout=1) as db:
                row=db.execute("SELECT status,interrupted_reason FROM missions WHERE id=?",(mission,)).fetchone()
                events=db.execute("""SELECT type,count(*),min(timestamp),max(timestamp)
                    FROM events WHERE mission_id=? AND typeof(timestamp)='integer' AND type IN ('system','assistant','result','tool_use','tool_result',
                        'backend_failed','spawn_failed','fence_refused','rate_limit_event','turn_interrupted')
                    GROUP BY type""",(mission,)).fetchall()
                ready=db.execute("""SELECT 1 FROM events WHERE mission_id=? AND type='system'
                    AND CASE WHEN json_valid(payload) THEN
                    json_extract(payload,'$.subtype')='init' AND json_extract(payload,'$.backend')='opencode'
                    AND json_extract(payload,'$.model')=? ELSE 0 END LIMIT 1""",(mission,MODEL)).fetchone()
                result=db.execute("""SELECT CASE WHEN json_valid(payload) THEN
                    CASE WHEN json_extract(payload,'$.is_error')=1 THEN
                      CASE WHEN instr(lower(substr(json_extract(payload,'$.error'),1,500)),'free usage limit reached')>0 THEN 'FREE_LIMIT_REPORTED'
                           WHEN instr(lower(substr(json_extract(payload,'$.error'),1,500)),'produced nothing for too long')>0 THEN 'ACP_IDLE_TIMEOUT'
                           ELSE 'PROVIDER_OR_SESSION_ERROR' END END END
                    FROM events WHERE mission_id=? AND type='result' ORDER BY id DESC LIMIT 1""",(mission,)).fetchone()
                # A process can exit without any result. The daemon persists a
                # backend_failed event carrying stderr; only retain its bounded
                # numeric exit code, never text, session IDs or paths.
                exit_row=db.execute("""SELECT CASE WHEN json_valid(payload) THEN
                    CASE WHEN json_type(payload,'$.exitCode')='integer'
                         AND json_extract(payload,'$.exitCode') BETWEEN -255 AND 255
                         THEN json_extract(payload,'$.exitCode') END END
                    FROM events WHERE mission_id=? AND type='backend_failed' ORDER BY id DESC LIMIT 1""",(mission,)).fetchone()
            statuses=("queued","running","completed","failed","terminated")
            reasons=("rate_limit","exhausted","backend_unavailable","overloaded","request_refused",
                     "permission_denied","killed","stopped","timeout","turn_budget","tool_loop",
                     "step_limit","token_budget","crash","unknown",*FREE_ROUTE_STOPS)
            reason=row[1] if row and row[1] in reasons else None
            counts={x[0]:{"count":x[1],"first_ms":x[2],"last_ms":x[3]} for x in events}
            error=result[0] if result else None
            category=error or next((label for kind,label in (
                ("spawn_failed","BACKEND_SPAWN_FAILED"),("fence_refused","FENCE_REFUSAL_REPORTED"),
                ("backend_failed","BACKEND_EXIT_REPORTED"),("rate_limit_event","RATE_LIMIT_EVENT_REPORTED"),
                ("turn_interrupted","TURN_INTERRUPTED_REPORTED")) if kind in counts),None)
            # The new durable stop diagnostic is emitted by the trusted daemon,
            # not inferred from arbitrary provider text. It outranks a generic
            # result or a stale/contradictory textual quota classification.
            if reason=="free_route_quota":category="FREE_LIMIT_REPORTED"
            elif reason=="free_route_unknown":
                category="MISSION_FREE_ROUTE_UNKNOWN"
                if error=="FREE_LIMIT_REPORTED":error="UNCONFIRMED_FREE_LIMIT_TEXT"
            elif category is None and reason is not None:category="MISSION_"+reason.upper()
            return {"session_ready":ready is not None,
                    "status":row[0] if row and row[0] in statuses else None,
                    "interrupted_reason":reason,
                    "events":counts,"result_error":error,"failure_category":category,
                    "backend_exit_code":exit_row[0] if exit_row else None}
        except (sqlite3.Error,OSError):
            return {**empty,"unavailable":True}

    def _observe_turn(self,mission):
        # Only the native one-shot lane gets a distinct bounded observation
        # budget. ACP itself owns 120s request/idle timers and 10s cancel
        # grace; the outer observer must not preempt those at the same 120s.
        # A session init proves local setup, NOT that an upstream call occurred.
        watch=getattr(self,"watch",None)
        native=watch is not None and getattr(self,"backend_profile",None) is not None
        phase="SESSION_OPEN" if native else "OBSERVATION"
        end=time.monotonic()+(270 if native else 120)
        phase_end=min(end,time.monotonic()+135) if native else end
        try:
            if watch is None:
                res=self._run([self.cli,"wait",mission,"--timeout=120","--json"],timeout=145,allow_fail=True)
            else:
                while True:
                    watch()
                    now=time.monotonic()
                    if native and phase=="SESSION_OPEN" and self._observation_snapshot(mission)["session_ready"] and now<phase_end:
                        phase="TURN_OBSERVATION"
                        phase_end=min(end,now+135)
                    now=time.monotonic()
                    remaining=min(end,phase_end)-now
                    if remaining<1:raise Denied("poll timeout "+phase+"; observe existing mission, never respawn")
                    window=max(1,min(5,int(remaining)))
                    # Never let a hung local CLI extend the hard/phase budget.
                    try:
                        res=self._run([self.cli,"wait",mission,"--timeout="+str(window),"--json"],
                                      timeout=min(window+10,remaining),allow_fail=True)
                    except subprocess.TimeoutExpired as exc:
                        raise Denied("local observer timeout; never respawn") from exc
                    watch()
                    if time.monotonic()>min(end,phase_end):
                        raise Denied("poll timeout "+phase+"; observe existing mission, never respawn")
                    if res.returncode!=3:break
            if res.returncode==3:
                raise Denied("poll timeout; observe existing mission, never respawn")
            if res.returncode:
                raise Denied("mission observer failed")
            result=json.loads(res.stdout)
        except Denied as exc:
            if native:
                category=self._observation_snapshot(mission)["failure_category"]
                if category:raise Denied(str(exc)+"; diagnostic="+category) from exc
            raise
        finally:
            if native:
                # Retain only fixed labels/counts/timestamps, no prompt,
                # transcript, error body, credential, or session ID.
                diagnostic={"mission":mission,"phase":phase,**self._observation_snapshot(mission)}
                (self.home/"observation-diagnostic.json").write_text(canonical(diagnostic))
        tag=f"[strict-route:{mission[:8]}]"
        lines=[]
        for log in sorted((self.state/"tmp").glob("daemon-*.log")):
            with log.open(errors="replace") as fh:
                lines.extend(line.rstrip("\n") for line in fh if tag in line)
        dbpath=(self.state/"timon.db").as_uri()+"?mode=ro"
        try:
            with sqlite3.connect(dbpath,uri=True) as db:
                db.execute("BEGIN")
                row=read_durable_timon_mission(db,mission,agent=self.agent,phase="live")
                evidence=verify_timon_evidence(result,mission,lines,row[0],persisted_reason=row[2])
                snapshot=capture_timon_turn_snapshot(db,mission,result=result)
                evidence={**evidence,"result_digest":digest({"cli":evidence["result_digest"],"durable":snapshot})}
        except Denied as exc:
            if native:
                category=diagnostic["failure_category"]
                if category:raise Denied(str(exc)+"; diagnostic="+category) from exc
            raise
        # Stop the scoped agent before inspecting mutable output. On the
        # operational lane additionally require actual retained kernel zero;
        # only AFTER this do we take the final independent durable snapshot.
        intent=record_stop_intent(self.home,self.operation,mission,self.agent,snapshot,evidence)
        self.stop()
        quiescence=getattr(self,"quiescence",None)
        if quiescence is not None:
            evidence={**evidence,"local_stop":quiescence(mission)}
        with sqlite3.connect(dbpath,uri=True) as db:
            db.execute("BEGIN")
            terminal=verify_post_stop_snapshot(db,mission,self.agent,snapshot,result=result)
            verify_durable_timon_results(db,mission,result=result,stop_requested_ms=intent["requested_ms"])
            if terminal[1]=="terminated" and terminal[3]<intent["requested_ms"]:
                raise Denied("mission terminated before controller stop intent")
        record_stop_confirmation(self.home,intent,terminal)
        (self.home/"turn-evidence.json").write_text(canonical({"mission":mission,**evidence}))
        return evidence

    def observe(self,mission,base):
        evidence=self._observe_turn(mission)
        path=self.workspace/"candidate.py"
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
            raise Denied("candidate is not a single regular file")
        if {p.name for p in self.workspace.iterdir()}!={".git","candidate.py"} or self._git_metadata(base)!=self.git_metadata:
            raise Denied("unexpected files or Git metadata changes")
        if self._git("rev-parse","HEAD")!=base or self._git("--no-optional-locks","status","--porcelain","--untracked-files=all")!="M candidate.py" or self._git("remote"):
            raise Denied("unexpected Git or workspace changes")
        data=path.read_bytes()
        if data!=AFTER:
            raise Denied("candidate exact bytes not accepted")
        return data,{**evidence,"mission":mission,"input_tree":artifact_tree(BEFORE),
                     "candidate_tree":artifact_tree(data),"base_commit":base,
                     "git_verification":"exact-inventory+opencode-marker"}

    def recover_stopped_proposal(self,mission,agent,operation):
        """Read-only recovery of the SAME completed turn, no spawn or model.

        Earlier staging builds retained the initial Git inventory digest only
        in memory. Where that digest was lost, independently prove semantic
        single-commit state and name that weaker mode explicitly in the receipt.
        """
        self.preflight()
        if not MISSION.fullmatch(mission) or agent!="aios-dr-reset-"+operation[:12]:
            raise Denied("wrong recovery mission identity")
        result=json.loads(self._run([self.cli,"status",mission],timeout=20).stdout)
        if result.get("agent_name")!=agent or result.get("backend_override")!="opencode" or result.get("model_override")!=MODEL:
            raise Denied("wrong recovery route/agent")
        lines=[]
        for log in sorted((self.state/"tmp").glob("daemon-*.log")):
            with log.open(errors="replace") as fh:
                for line in fh:
                    if f"[strict-route:{mission[:8]}]" in line:lines.append(line.rstrip("\n"))
        evidence,_=verify_historical_timon_readback(self,mission,agent,operation,result,lines)
        base=self._semantic_git()
        baseline=self.home/"fixture-baseline.json"
        if not baseline.exists():raise Denied("missing exact persisted workspace baseline")
        saved=json.loads(baseline.read_text())
        if saved!={"base":base,"git_metadata":self._git_metadata(base)}:
            raise Denied("persisted baseline metadata differs")
        mode="exact-inventory+opencode-marker"
        data=(self.workspace/"candidate.py").read_bytes()
        if data!=AFTER:
            raise Denied("recovered artifact differs")
        return data,{**evidence,"mission":mission,"input_tree":artifact_tree(BEFORE),
                     "candidate_tree":artifact_tree(data),"base_commit":base,"git_verification":mode}

    def _semantic_git(self):
        if {p.name for p in self.workspace.iterdir()}!={".git","candidate.py"}:
            raise Denied("unexpected workspace entries")
        git=self.workspace/".git"; candidate=self.workspace/"candidate.py"
        if git.is_symlink() or not git.is_dir() or candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_nlink!=1:
            raise Denied("unsafe workspace paths")
        # Check config and hooks *before* invoking Git on agent-owned metadata.
        for p in git.rglob("*"):
            if p.is_symlink() or (p.is_file() and p.stat().st_nlink!=1):
                raise Denied("unsafe Git metadata")
        cfg=configparser.RawConfigParser()
        cfg.read_string((git/"config").read_text())
        if cfg.sections()!=["core"] or dict(cfg["core"])!={"repositoryformatversion":"0","filemode":"true","bare":"false","logallrefupdates":"true"}:
            raise Denied("unexpected Git config")
        if any(not f.name.endswith(".sample") or not f.is_file() for f in (git/"hooks").iterdir()):
            raise Denied("unexpected Git hook")
        # Only normal initial repository metadata, three loose objects and
        # exact project marker. No custom refs, hooks, worktrees or alternates.
        fixed={"COMMIT_EDITMSG","HEAD","config","description","index","info/exclude",
               "logs/HEAD","logs/refs/heads/main","refs/heads/main","opencode"}
        meta={str(p.relative_to(git)) for p in git.rglob("*") if p.is_file()}
        extra={p for p in meta-fixed if not re.fullmatch(r"hooks/[a-zA-Z0-9_-]+\.sample|objects/[0-9a-f]{2}/[0-9a-f]{38}",p)}
        if extra or not fixed<=meta:
            raise Denied("unexpected Git metadata path")
        base=self._git("rev-parse","HEAD")
        if not re.fullmatch("[0-9a-f]{40}",base) or (git/"opencode").read_bytes()!=base.encode():
            raise Denied("invalid OpenCode project marker")
        if self._git("rev-list","--all","--count")!="1" or self._git("for-each-ref","--format=%(refname) %(objectname)")!=f"refs/heads/main {base}":
            raise Denied("unexpected history or refs")
        tree=self._git("ls-tree","-r","HEAD")
        if not re.fullmatch(r"100644 blob [0-9a-f]{40}\tcandidate\.py",tree):
            raise Denied("unexpected baseline tree")
        if self._run(["git","-C",self.workspace,"show","HEAD:candidate.py"]).stdout!=BEFORE:
            raise Denied("unexpected baseline bytes")
        objects=dict(line.split(": ",1) for line in self._git("count-objects","-v").splitlines())
        if any(objects.get(k)!=v for k,v in {"count":"3","in-pack":"0","packs":"0","garbage":"0"}.items()):
            raise Denied("unexpected Git objects")
        self._git("fsck","--full","--no-reflogs")
        self._git("diff","--cached","--quiet")
        if self._git("--no-optional-locks","status","--porcelain","--untracked-files=all")!="M candidate.py" or self._git("remote"):
            raise Denied("unexpected Git status or remotes")
        return base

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

    capability=TIMON_CAPABILITY

    def launch_gate(self,request):
        return self.kernel.stage_proposal_gate(request,self.receiver,self.instance)

    def run(self,request,sub,client):
        if sub["capability"]!=self.capability or sub["receiver_instance"]!=self.instance:
            raise Denied("wrong proposal receiver")
        op=sub["operation"]
        with sqlite3.connect(self.filename) as db:
            if not db.execute("INSERT OR IGNORE INTO timon_attempts(operation,mission,state) VALUES(?,NULL,'PREPARING')",(op,)).rowcount:
                raise Denied("operation already attempted; no respawn")
        try:
            base=client.prepare(sub)
            with self.launch_gate(request) as (actual,deadline):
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
            return self._store_proposal(sub,data,proof)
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


    def _store_proposal(self,sub,data,proof):
        op=sub["operation"]
        if artifact_tree(data)!=sub["source"]:
            raise Denied("actual proposal tree differs")
        return self._commit_proposal(sub,data,proof)

    def _commit_proposal(self,sub,data,proof):
        op=sub["operation"]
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

    def reconcile_existing(self,sub,client):
        op=sub["operation"]
        if sub["capability"]!=TIMON_CAPABILITY or sub["receiver_instance"]!=self.instance:
            raise Denied("wrong reconciliation receiver")
        prior=self.lookup(op)
        if prior is not None:
            return prior
        with sqlite3.connect(self.filename.as_uri()+"?mode=ro",uri=True) as db:
            row=db.execute("SELECT mission,state FROM timon_attempts WHERE operation=?",(op,)).fetchone()
        if row is None or row[1]!="UNKNOWN" or not isinstance(row[0],str):
            raise Denied("no correlated unknown existing mission")
        data,proof=client.recover_stopped_proposal(row[0],"aios-dr-reset-"+op[:12],op)
        return self._store_proposal(sub,data,proof)
