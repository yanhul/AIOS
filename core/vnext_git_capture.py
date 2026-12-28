"""L6 independent read-only Git object observation.

The Git directory is provisioned by the trusted reviewer, not a writer
workspace or a caller-supplied path from a signed envelope. No checkout,
candidate execution, network, hooks, ref update, or publication.
"""
import hashlib
from pathlib import Path
import subprocess
from core.vnext_authority import Denied,digest
from core.vnext_repo_review import (MAX_FILE_BYTES,MAX_FILES,MAX_TREE_BYTES,MODES,
                                   oid,path,validate_plan,validate_observation)

GIT="/usr/bin/git"
MAX_OBJECTS=MAX_FILES*3
MAX_TREE_OBJECT=1024*1024


class Capture:
    def __init__(self,git_dir):
        p=Path(git_dir)
        if not p.is_absolute() or p.resolve(strict=True)!=p or not p.is_dir():
            raise Denied("trusted Git directory must be absolute and non-symlink")
        self.git_dir=p
        self.cache={}
        self.total=0
        self.env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C",
            "HOME":"/nonexistent","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
            "GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1",
            "GIT_ALLOW_PROTOCOL":"","GIT_PROTOCOL_FROM_USER":"0"}

    def _git(self,*args,data=None):
        try:
            p=subprocess.run([GIT,"--no-replace-objects","--git-dir="+str(self.git_dir),
                "-c","safe.directory="+str(self.git_dir),"-c","safe.directory="+str(self.git_dir.parent),
                "-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false",*args],
                input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=self.env,
                cwd="/",timeout=10,check=True)
        except (OSError,subprocess.SubprocessError) as exc:
            raise Denied("Git object unavailable") from exc
        return p.stdout

    def object(self,sha,kind):
        oid(sha)
        cached=self.cache.get(sha)
        if cached is not None:
            if cached[0]!=kind:raise Denied("Git object type mismatch")
            return cached[1]
        if len(self.cache)>=MAX_OBJECTS:raise Denied("too many Git objects")
        meta=self._git("cat-file","--batch-check=%(objecttype) %(objectsize)",data=(sha+"\n").encode())
        try:
            typ,size=meta.decode("ascii").strip().split()
            size=int(size)
        except (ValueError,UnicodeError) as exc:
            raise Denied("invalid Git object metadata") from exc
        limit=MAX_FILE_BYTES if kind=="blob" else MAX_TREE_OBJECT
        if typ!=kind or not 0<=size<=limit or self.total+size>MAX_TREE_BYTES:
            raise Denied("Git object type or size exceeds review budget")
        raw=self._git("cat-file",kind,sha)
        h=hashlib.sha1((kind+" "+str(len(raw))+"\0").encode()+raw).hexdigest()
        if len(raw)!=size or h!=sha:raise Denied("Git object bytes mismatch")
        self.total+=size
        self.cache[sha]=(kind,raw)
        return raw

    def commit(self,sha):
        raw=self.object(sha,"commit")
        header,sep,_=raw.partition(b"\n\n")
        if not sep:raise Denied("invalid Git commit")
        lines=header.split(b"\n")
        def ids(prefix):
            try:return [x[len(prefix):].decode("ascii") for x in lines if x.startswith(prefix)]
            except UnicodeError as exc:raise Denied("invalid Git commit identity") from exc
        trees=ids(b"tree ");parents=ids(b"parent ")
        if len(trees)!=1:raise Denied("invalid Git commit tree")
        for sha in trees+parents:oid(sha)
        return trees[0],parents

    def inventory(self,tree):
        files={};entries=0;expanded=0
        def walk(sha,prefix,depth):
            nonlocal entries,expanded
            if depth>32:raise Denied("Git tree depth limit")
            raw=self.object(sha,"tree")
            if not raw:raise Denied("empty Git subtree not supported")
            offset=0;names=set()
            while offset<len(raw):
                end=raw.find(b"\0",offset)
                if end<0 or end+21>len(raw):raise Denied("invalid Git tree entry")
                try:mode,name=raw[offset:end].decode("ascii").split(" ",1)
                except (ValueError,UnicodeError) as exc:raise Denied("invalid Git tree entry") from exc
                child=raw[end+1:end+21].hex()
                offset=end+21
                entries+=1
                if entries>MAX_OBJECTS or "/" in name or name.casefold() in names:
                    raise Denied("Git entry limit or invalid duplicate path")
                names.add(name.casefold())
                full=prefix+name;path(full)
                if mode=="40000":
                    walk(child,full+"/",depth+1)
                elif mode in MODES:
                    if full in files or len(files)>=MAX_FILES:raise Denied("Git inventory limit")
                    data=self.object(child,"blob")
                    expanded+=len(data)
                    if expanded>MAX_TREE_BYTES:raise Denied("Git inventory byte limit")
                    files[full]={"mode":mode,"blob":child,"sha256":hashlib.sha256(data).hexdigest(),"bytes":len(data)}
                else:
                    # No symlinks, gitlinks, special modes or silently ignored paths.
                    raise Denied("unsupported Git tree mode")
        walk(tree,"",0)
        return files


def capture(git_dir,plan,candidate):
    validate_plan(plan);oid(candidate)
    reader=Capture(git_dir)
    base_tree,_=reader.commit(plan["base_commit"])
    tree,parents=reader.commit(candidate)
    if base_tree!=plan["base_tree"] or parents!=[plan["base_commit"]]:
        raise Denied("candidate is not a direct child of the exact planned base")
    base=reader.inventory(base_tree);after=reader.inventory(tree)
    changes=[]
    for name in sorted(set(base)|set(after)):
        a,b=base.get(name),after.get(name)
        if a==b:continue
        if b is None:raise Denied("file deletion not supported")
        changes.append({"path":name,"op":"add" if a is None else "modify","before":a,"after":b})
    observation={"store":plan["store"],"plan":digest(plan),"repo":plan["repo"],
        "base_commit":plan["base_commit"],"base_tree":base_tree,"candidate_commit":candidate,
        "candidate_tree":tree,"base_inventory":digest(base),"candidate_inventory":digest(after),"changes":changes}
    return validate_observation(observation,plan)
