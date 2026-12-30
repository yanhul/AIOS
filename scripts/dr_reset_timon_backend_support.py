"""Source-only root-owned Timon local backend profile and attempt bindings."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import select
import threading

from core.vnext_authority import Denied,exact,hex_digest,identifier
from core.vnext_ipc import _object,_nonfinite
from core.vnext_timon_stage import require_no_durable_free_stop

PREFIX="aios-fenced-"


def root_dir(path):
    p=Path(path)
    if not p.is_absolute() or p.resolve(strict=True)!=p:raise Denied("noncanonical trusted directory")
    for d in (p,*p.parents):
        st=d.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:raise Denied("mutable trusted parent")
    return p


def root_file(path,limit):
    p=Path(path);root_dir(p.parent)
    if p.resolve(strict=True)!=p:raise Denied("noncanonical trusted file")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        i=os.fstat(fd)
        if not stat.S_ISREG(i.st_mode) or i.st_uid!=0 or i.st_mode&0o022 or i.st_nlink!=1 or not 0<i.st_size<=limit:
            raise Denied("mutable or oversized trusted file")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(limit+1)
        if len(raw)!=i.st_size:raise Denied("trusted file changed")
        return raw
    finally:os.close(fd)


def load_profile(path):
    raw=root_file(path,8192);v=json.loads(raw,object_pairs_hook=_object,parse_constant=_nonfinite)
    exact(v,"version operation agent workspace review effect shim shim_sha256 receiver_config receiver_state receiver_key receiver plan native_fence_sha256 timon_commit timon_tree timon_state timon_repo timon_unit timon_api")
    for n in ("operation","review","effect","shim_sha256","native_fence_sha256"):hex_digest(v[n])
    if v["version"]!="aios.timon-backend-fence.v1" or v["agent"]!=PREFIX+v["operation"][:24]:raise Denied("profile identity")
    for n in ("workspace","shim","receiver_config","receiver_state","receiver_key","plan","timon_state","timon_repo"):
        p=Path(v[n])
        if not p.is_absolute() or str(p)!=v[n] or p.resolve(strict=True)!=p:raise Denied("noncanonical profile path")
    for n in ("timon_commit","timon_tree"):
        if type(v[n]) is not str or not re.fullmatch("[0-9a-f]{40}",v[n]):raise Denied("Timon exact pin")
    if type(v["timon_unit"]) is not str or not re.fullmatch(r"timon-[a-zA-Z0-9_.-]+\.service",v["timon_unit"]):raise Denied("Timon exact unit")
    if type(v["timon_api"]) is not str or not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}",v["timon_api"]) or not 1<=int(v["timon_api"].rsplit(":",1)[1])<=65535:raise Denied("Timon loopback only")
    identifier(v["receiver"])
    root_dir(v["timon_repo"])
    if hashlib.sha256(root_file(v["shim"],262144)).hexdigest()!=v["shim_sha256"]:raise Denied("shim digest")
    return v


def process_start(pid):
    if type(pid) is not int or pid<=0:raise Denied("invalid controller PID")
    p=Path(f"/proc/{pid}")
    if p.stat().st_uid!=os.getuid():raise Denied("controller UID differs")
    raw=(p/"stat").read_text()
    fields=raw[raw.rfind(")")+2:].split()
    if len(fields)<20 or fields[0] in ("Z","X","x"):raise Denied("controller has exited")
    return fields[19]


def controller_start(path,op,*,require_scope=True):
    if type(require_scope) is not bool:raise Denied("invalid controller qualification")
    pid=os.getpid()
    with sqlite3.connect(path,timeout=5) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS public_timon_controllers(operation TEXT PRIMARY KEY,pid INTEGER NOT NULL,start TEXT NOT NULL,require_scope INTEGER NOT NULL DEFAULT 1)")
        if "require_scope" not in {r[1] for r in db.execute("PRAGMA table_info(public_timon_controllers)")}:
            db.execute("ALTER TABLE public_timon_controllers ADD COLUMN require_scope INTEGER NOT NULL DEFAULT 1")
        db.execute("INSERT INTO public_timon_controllers VALUES(?,?,?,?)",(op,pid,process_start(pid),int(require_scope)))


def controller_live(path,op):
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT pid,start,require_scope FROM public_timon_controllers WHERE operation=?",(op,)).fetchone()
    if row is None or process_start(row[0])!=row[1] or row[2] not in (0,1):raise Denied("controller no longer owns this operation")
    return bool(row[2])


def require_request(db,op,mission):
    row=db.execute("SELECT state,mission FROM public_timon_attempts WHERE operation=?",(op,)).fetchone()
    if row is None or row[0] not in ("CLI_REQUEST_UNKNOWN","CLI_REQUEST_RETURNED","OBSERVING") or row[1] not in (None,mission):
        raise Denied("no matching active local CLI request")


def claim_backend(path,op,mission,policy,argv_digest,*,scope=None):
    required=controller_live(path,op)
    if required and (scope is None or scope.get("mission")!=mission):
        raise Denied("operational native attempt requires exact scoped process")
    with sqlite3.connect(path,timeout=5) as db:
        db.execute("PRAGMA synchronous=FULL");db.execute("BEGIN IMMEDIATE")
        require_request(db,op,mission)
        db.execute("CREATE TABLE IF NOT EXISTS public_timon_backend_attempts(operation TEXT PRIMARY KEY,mission TEXT NOT NULL,policy TEXT NOT NULL,argv TEXT NOT NULL,state TEXT NOT NULL,scope TEXT)")
        if "scope" not in {r[1] for r in db.execute("PRAGMA table_info(public_timon_backend_attempts)")}:
            db.execute("ALTER TABLE public_timon_backend_attempts ADD COLUMN scope TEXT")
        db.execute("INSERT INTO public_timon_backend_attempts VALUES(?,?,?,?,?,?)",(op,mission,policy,argv_digest,"ADMISSION_UNKNOWN",None if scope is None else json.dumps(scope,sort_keys=True,separators=(",",":"))))


def require_cgroup2(root):
    if root==Path("/sys/fs/cgroup"):
        matches=[]
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            before,sep,after=line.partition(" - ")
            fields=before.split()
            if sep and len(fields)>4 and fields[4]==str(root):matches.append(after.split()[0])
        if matches!=["cgroup2"]:raise Denied("unverified unified cgroup mount")


def capture_scope(mission,*,proc=Path("/proc/self/cgroup"),root=Path("/sys/fs/cgroup"),pid=None):
    """Record actual membership in a specific cgroup-v2 mission scope."""
    from core.vnext_timon_stage import MISSION
    if not MISSION.fullmatch(mission):raise Denied("invalid scope mission")
    require_cgroup2(root)
    lines=proc.read_text().splitlines()
    rows=[line[3:] for line in lines if line.startswith("0::")]
    if len(rows)!=1:raise Denied("no unambiguous unified cgroup")
    relative=Path(rows[0])
    if not relative.is_absolute() or str(relative)!=rows[0] or ".." in relative.parts or not re.fullmatch(r"[a-zA-Z0-9_.-]+-mission-"+mission[:8]+r"-[a-z0-9]+\.scope",relative.name):
        raise Denied("not this mission's systemd scope")
    directory=root.joinpath(*relative.parts[1:])
    if root.resolve()!=root or directory.resolve(strict=True)!=directory:
        raise Denied("noncanonical mission scope")
    info=directory.stat();base=root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_dev!=base.st_dev:
        raise Denied("wrong cgroup hierarchy")
    with (directory/"cgroup.procs").open() as f:members=f.read(65536).split()
    if str(os.getpid() if pid is None else pid) not in members:raise Denied("shim not in recorded scope")
    with (directory/"cgroup.events").open() as f:raw=f.read(4097)
    if len(raw)>4096:raise Denied("unbounded scope events")
    events=dict(line.split() for line in raw.splitlines())
    if events.get("populated")!="1":raise Denied("scope not populated at admission")
    return {"mission":mission,"path":str(relative),"root_dev":base.st_dev,"root_ino":base.st_ino,
            "scope_dev":info.st_dev,"scope_ino":info.st_ino}


def scope_empty(fact,*,root=Path("/sys/fs/cgroup")):
    from core.vnext_timon_stage import MISSION
    exact(fact,"mission path root_dev root_ino scope_dev scope_ino")
    if not MISSION.fullmatch(fact["mission"]):raise Denied("invalid recorded scope mission")
    relative=Path(fact["path"])
    if not relative.is_absolute() or str(relative)!=fact["path"] or ".." in relative.parts or not re.fullmatch(r"[a-zA-Z0-9_.-]+-mission-"+fact["mission"][:8]+r"-[a-z0-9]+\.scope",relative.name):
        raise Denied("invalid recorded scope path")
    require_cgroup2(root)
    base=root.stat()
    if root.resolve()!=root or (base.st_dev,base.st_ino)!=(fact["root_dev"],fact["root_ino"]):
        raise Denied("cgroup hierarchy changed")
    directory=root.joinpath(*relative.parts[1:])
    try:
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except FileNotFoundError:
        # Disappearance alone is not proof: a hierarchy may be renamed.
        raise Denied("scope disappeared before observed emptiness")
    try:
        info=os.fstat(fd)
        if directory.resolve(strict=True)!=directory or (info.st_dev,info.st_ino)!=(fact["scope_dev"],fact["scope_ino"]):
            raise Denied("recorded scope identity changed")
        e=os.open("cgroup.events",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=fd)
        try:raw=os.read(e,4097)
        finally:os.close(e)
        if len(raw)>4096:raise Denied("unbounded scope events")
        vals=dict(line.split() for line in raw.decode("ascii").splitlines())
        if vals.get("populated") not in ("0","1"):raise Denied("unknown cgroup population")
        return "populated_zero" if vals["populated"]=="0" else None
    finally:os.close(fd)


class ScopeObserver:
    """Retain the exact kernel events descriptor while the backend is live.
    No inference from a disappeared or renamed directory alone."""
    def __init__(self,receiver_db,op,timon_state,agent):
        self.db=receiver_db;self.op=op;self.state=timon_state;self.agent=agent
        self.fact=None;self.fd=None;self.empty=False
        self.lock=threading.Lock();self.stopped=threading.Event();self.thread=None;self.error=None

    def refresh(self):
        if self.fd is None:
            with sqlite3.connect(self.db.as_uri()+"?mode=ro",uri=True) as db:
                if not db.execute("SELECT 1 FROM sqlite_master WHERE name='public_timon_backend_attempts'").fetchone():return
                row=db.execute("SELECT scope FROM public_timon_backend_attempts WHERE operation=?",(self.op,)).fetchone()
            if row is None:return
            if row[0] is None:raise Denied("native operational attempt has no scoped process proof")
            fact=json.loads(row[0],object_pairs_hook=_object,parse_constant=_nonfinite)
            # Validate exact hierarchy/path before retaining the fd.
            scope_empty(fact)
            directory=Path("/sys/fs/cgroup").joinpath(*Path(fact["path"]).parts[1:])
            d=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(d)
                if (st.st_dev,st.st_ino)!=(fact["scope_dev"],fact["scope_ino"]):raise Denied("native scope identity changed")
                self.fd=os.open("cgroup.events",os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
                self.fact=fact
            finally:os.close(d)
            # A cgroup can empty and be collected between CLI polls. Watch
            # the retained kernel events file continuously, out of process
            # from the candidate, so the terminal zero can be observed.
            with self.lock:self._read()
            self.thread=threading.Thread(target=self._watch,daemon=True)
            self.thread.start()
        with self.lock:
            if self.error is not None:raise Denied("kernel scope observer failed") from self.error
            self._read()

    def _read(self):
        try:
            os.lseek(self.fd,0,os.SEEK_SET);raw=os.read(self.fd,4097)
        except OSError:
            if self.empty:return False # prior actual populated=0 remains evidence
            raise
        if not raw and self.empty:return False
        if len(raw)>4096 or not raw:raise Denied("scope event evidence unavailable")
        vals=dict(line.split() for line in raw.decode("ascii").splitlines())
        if vals.get("populated") not in ("0","1"):raise Denied("unknown scope population")
        if self.empty and vals["populated"]!="0":raise Denied("protected scope repopulated")
        self.empty=vals["populated"]=="0"
        return True

    def _watch(self):
        try:
            poll=select.poll();poll.register(self.fd,select.POLLPRI|select.POLLERR)
            while not self.stopped.is_set():
                if poll.poll(100):
                    with self.lock:
                        if not self._read():return
        except BaseException as exc:
            with self.lock:self.error=exc

    def wait(self,mission,*,timeout=20):
        import time
        from core.vnext_authority import digest
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            self.refresh()
            with sqlite3.connect((Path(self.state)/"timon.db").as_uri()+"?mode=ro",uri=True) as db:
                status=db.execute("SELECT agent_name,status,interrupted_reason FROM missions WHERE id=?",(mission,)).fetchone()
            if status is None or status[0]!=self.agent:raise Denied("missing exact stopped mission")
            require_no_durable_free_stop(status[2])
            if self.empty and self.fact and self.fact["mission"]==mission and status[1] in ("completed","terminated","failed"):
                return {"status":"LOCAL_SCOPE_EMPTY","mission":mission,"scope_digest":digest(self.fact),"method":"populated_zero"}
            time.sleep(.05)
        raise Denied("local scope termination uncertain; no artifact receipt")

    def close(self):
        self.stopped.set()
        if self.thread is not None:self.thread.join(timeout=1)
        with self.lock:
            if self.fd is not None:os.close(self.fd);self.fd=None
