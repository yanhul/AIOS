#!/usr/bin/env python3
"""Build the exact isolated vNext reference distribution. No deployment.

A deterministic ZIP containing only reviewed vNext module/entrypoint source and
docs/contract files; no legacy imports, git metadata, keys, user data or tests.
B5 will qualify a separate production package, full dependency lock and service.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[1]
NATIVE_STAGING_FILES=(
    "scripts/dr_reset_timon_backend_shim.py",
    "scripts/dr_reset_timon_backend_support.py",
    "scripts/dr_reset_timon_receiver.py",
)


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _read(root,relative):
    path=root/relative
    if path.is_symlink() or not path.is_file() or path.resolve()!=path or root not in path.parents:
        raise ValueError("unsafe bundle source: "+relative)
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size>2_000_000:
        raise ValueError("unsafe bundle source size/type")
    return path.read_bytes()


def _verify_imports(relative,data,allowed_modules):
    tree=ast.parse(data,filename=relative)
    for node in ast.walk(tree):
        if isinstance(node,ast.ImportFrom):
            if node.level:
                raise ValueError("relative import requires explicit review")
            if node.module in ("core","scripts","cli"):
                names=[node.module+"."+a.name for a in node.names]
            elif node.module and node.module.startswith(("core.","scripts.","cli.","research.","adapters.","tests.")):
                names=[node.module]
            else:names=[]
        elif isinstance(node,ast.Import):
            names=[a.name for a in node.names if a.name in ("core","scripts","cli") or a.name.startswith(("core.","scripts.","cli.","research.","adapters.","tests."))]
        else:names=[]
        if isinstance(node,ast.Call):
            f=node.func
            if (isinstance(f,ast.Name) and f.id in ("__import__","eval","exec")) or (
                    isinstance(f,ast.Attribute) and f.attr in ("import_module","run_path","run_module")):
                raise ValueError("dynamic source loading not allowed: "+relative)
        if any(name not in allowed_modules for name in names):
            raise ValueError("legacy/unlisted import: "+relative+":"+str(names))


def build(root: Path,output: Path,*,native_staging=False):
    root=Path(root).resolve(strict=True)
    if output.exists() or output.is_symlink():
        raise ValueError("bundle output must be fresh")
    registry=json.loads(_read(root,"contracts/vnext/ROUTES.json"))
    files=registry["reference_bundle_files"]
    if type(native_staging) is not bool:
        raise ValueError("invalid bundle mode")
    if native_staging:
        files=[*files,*NATIVE_STAGING_FILES]
    if (type(files) is not list or len(files)!=len(set(files)) or
            any(not isinstance(p,str) or not (p.startswith("core/vnext_") or p=="core/__init__.py" or
                p.startswith("scripts/dr_reset_") or p=="scripts/__init__.py" or p.startswith("contracts/vnext/") or
                p.startswith("docs/dr-reset/") or p in ("cli/__init__.py","cli/vnext.py")) for p in files)):
        raise ValueError("reference package allowlist invalid")
    if set(files)&set(registry["historical_modules_excluded"]):
        raise ValueError("legacy source embedded")
    modules={p[:-3].replace("/",".") for p in files if p.endswith(".py")}
    data={}
    for p in sorted(files):
        path=Path(p)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("unsafe package path")
        raw=_read(root,p)
        if p.endswith(".py"):
            _verify_imports(p,raw,modules)
        data[p]=raw
    manifest={"classification":"NATIVE_STAGING_ONLY" if native_staging else "MODEL_FREE_REFERENCE_ONLY","production":"HOLD",
              "files":{p:{"sha256":_hash(raw),"bytes":len(raw)} for p,raw in data.items()}}
    data["MANIFEST.json"]=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
    # Build and hash in a private sibling directory; readers of the final path
    # must never see a partially written ZIP. Publish atomically without
    # replacing a file created concurrently by another build.
    with tempfile.TemporaryDirectory(prefix=".reference-bundle-",dir=output.parent) as work:
        archive=Path(work)/"archive.zip"
        # ZIP's deterministic timestamp and mode avoid archive build-time drift.
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for p,raw in sorted(data.items()):
                info=zipfile.ZipInfo(p,(1980,1,1,0,0,0))
                info.create_system=3
                info.external_attr=0o100644<<16
                info.compress_type=zipfile.ZIP_DEFLATED
                z.writestr(info,raw,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
        checksum=_hash(archive.read_bytes())
        os.link(archive,output)
    return {"status":"PASS_NATIVE_STAGING_BUNDLE" if native_staging else "PASS_REFERENCE_BUNDLE","production":"HOLD","files":len(files),"sha256":checksum}


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--native-staging",action="store_true",help="Include the reviewed native staging entrypoints; production remains HOLD.")
    args=ap.parse_args()
    print(json.dumps(build(ROOT,args.output,native_staging=args.native_staging),sort_keys=True))
