"""Source-only root-owned Timon local backend profile and attempt bindings."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

from core.vnext_authority import Denied,exact,hex_digest,identifier
from core.vnext_ipc import _object,_nonfinite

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


def controller_start(path,op):
    pid=os.getpid()
    with sqlite3.connect(path,timeout=5) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS public_timon_controllers(operation TEXT PRIMARY KEY,pid INTEGER NOT NULL,start TEXT NOT NULL)")
        db.execute("INSERT INTO public_timon_controllers VALUES(?,?,?)",(op,pid,process_start(pid)))


def controller_live(path,op):
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT pid,start FROM public_timon_controllers WHERE operation=?",(op,)).fetchone()
    if row is None or process_start(row[0])!=row[1]:raise Denied("controller no longer owns this operation")


def require_request(db,op,mission):
    row=db.execute("SELECT state,mission FROM public_timon_attempts WHERE operation=?",(op,)).fetchone()
    if row is None or row[0] not in ("CLI_REQUEST_UNKNOWN","CLI_REQUEST_RETURNED","OBSERVING") or row[1] not in (None,mission):
        raise Denied("no matching active local CLI request")


def claim_backend(path,op,mission,policy,argv_digest):
    controller_live(path,op)
    with sqlite3.connect(path,timeout=5) as db:
        db.execute("PRAGMA synchronous=FULL");db.execute("BEGIN IMMEDIATE")
        require_request(db,op,mission)
        db.execute("CREATE TABLE IF NOT EXISTS public_timon_backend_attempts(operation TEXT PRIMARY KEY,mission TEXT NOT NULL,policy TEXT NOT NULL,argv TEXT NOT NULL,state TEXT NOT NULL)")
        db.execute("INSERT INTO public_timon_backend_attempts VALUES(?,?,?,?,?)",(op,mission,policy,argv_digest,"ADMISSION_UNKNOWN"))
