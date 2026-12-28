"""B7 model-free real Git object capture and signed review-only lifecycle."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_git_capture import capture
from tests.dr_reset.test_reference_kernel import Harness


def git(repo,*args):
    return subprocess.check_output(["git","-C",str(repo),*args],stderr=subprocess.DEVNULL,
                                   env={**os.environ,"GIT_CONFIG_NOSYSTEM":"1",
                                        "GIT_CONFIG_GLOBAL":"/dev/null"}).decode().strip()


def commit(repo):
    git(repo,"add","-A")
    git(repo,"-c","user.name=review fixture","-c","user.email=review@example.invalid",
        "commit","-m","fixture")
    return git(repo,"rev-parse","HEAD")


@pytest.fixture
def fixture(tmp_path):
    repo=tmp_path/"repo";repo.mkdir()
    git(repo,"init","-q")
    (repo/"README.md").write_text("old\n")
    (repo/"keep.txt").write_text("not in scope\n")
    base=commit(repo);tree=git(repo,"rev-parse","HEAD^{tree}")
    p=tmp_path/"kernel";p.mkdir()
    h=Harness(p,anchored=True)
    plan={"store":h.ledger.store_id,"tenant":"t","project":"review","repo":"yanhul/AIOS",
          "base_commit":base,"base_tree":tree,"scope":[{"path":"README.md","op":"modify"}],
          "max_changed_bytes":1024,"oracle":"oracle","suite":"a"*64,"runner":"b"*64,"expires":170}
    return repo,h,plan


def call(h,who,kind,b):
    return ReferenceEndpoint(h.kernel).handle(json.dumps({"request":h.sign(who,kind,b)}).encode())


def make_candidate(repo,data="new\n"):
    (repo/"README.md").write_text(data)
    return commit(repo)


def test_exact_signed_lifecycle_and_read_only_status(fixture):
    repo,h,p=fixture
    candidate=make_candidate(repo)
    (repo/"README.md").write_text("wrong mutable worktree")
    obs=capture(repo/".git",p,candidate)
    assert obs["changes"][0]["after"]["sha256"]==hashlib.sha256(b"new\n").hexdigest()
    assert obs["changes"][0]["before"]["sha256"]==hashlib.sha256(b"old\n").hexdigest()
    a=call(h,"owner","repo-review-plan",p)
    status={"store":p["store"],"plan":digest(p)}
    assert a["status"]=="AWAITING_OBSERVATION" and a["authority"]=="NONE"
    assert call(h,"owner","repo-review-status",status)==a
    r=call(h,"oracle","repo-review-observation",obs)
    assert r["status"]=="OBSERVED_REVIEW_ONLY" and r["verification"]=="NOT_RUN" and r["authority"]=="NONE"
    assert call(h,"oracle","repo-review-observation",obs)==r
    h.kernel=h.new_kernel()
    assert call(h,"owner","repo-review-status",status)==r
    assert h.sql("SELECT count(*) FROM events WHERE kind='REPO_REVIEW_OBSERVED'")[0][0]==1
    assert h.sql("SELECT count(*) FROM effects")[0][0]==0


@pytest.mark.parametrize("change",["extra","delete","symlink","mode","empty","wrongparent","overbudget"])
def test_capture_denies_out_of_scope_and_nonactual_changes(fixture,change):
    repo,_,p=fixture
    if change=="extra":
        (repo/"keep.txt").write_text("unauthorized\n");c=make_candidate(repo)
    elif change=="delete":
        (repo/"keep.txt").unlink();c=make_candidate(repo)
    elif change=="symlink":
        (repo/"README.md").unlink();(repo/"README.md").symlink_to("keep.txt");c=commit(repo)
    elif change=="mode":
        (repo/"README.md").chmod(0o755);c=make_candidate(repo)
    elif change=="empty":
        git(repo,"-c","user.name=review","-c","user.email=r@e.invalid","commit","--allow-empty","-m","none")
        c=git(repo,"rev-parse","HEAD")
    elif change=="wrongparent":
        make_candidate(repo);c=make_candidate(repo,"second\n")
    else:c=make_candidate(repo,"x"*2048)
    with pytest.raises(Denied):capture(repo/".git",p,c)


def test_new_regular_file_explicit_scope(fixture):
    repo,_,p=fixture
    p["scope"]=[{"path":"new.py","op":"add"}]
    (repo/"new.py").write_text("print(1)\n")
    c=commit(repo);r=capture(repo/".git",p,c)
    assert r["changes"][0]["before"] is None and r["changes"][0]["after"]["mode"]=="100644"


@pytest.mark.parametrize("who,kind",[
    ("worker","repo-review-plan"),("oracle","repo-review-plan"),
    ("worker","repo-review-observation"),("owner","repo-review-observation"),
    ("worker","repo-review-status"),("oracle","repo-review-status")])
def test_role_gate(fixture,who,kind):
    repo,h,p=fixture
    obs=capture(repo/".git",p,make_candidate(repo))
    call(h,"owner","repo-review-plan",p)
    bodies={"repo-review-plan":p,"repo-review-observation":obs,
            "repo-review-status":{"store":p["store"],"plan":digest(p)}}
    with pytest.raises(Denied):call(h,who,kind,bodies[kind])


def test_observation_scope_and_binding_no_self_pass(fixture):
    repo,h,p=fixture
    c=make_candidate(repo);obs=capture(repo/".git",p,c)
    call(h,"owner","repo-review-plan",p)
    for bad in ({**obs,"status":"PASS"},{**obs,"store":"a"*64},{**obs,"repo":"other/repo"},
                {**obs,"base_tree":"b"*40},{**obs,"candidate_tree":obs["base_tree"]},
                {**obs,"changes":[{**obs["changes"][0],"path":"keep.txt"}]},{**obs,"changes":[]}):
        with pytest.raises(Denied):call(h,"oracle","repo-review-observation",bad)
    r=call(h,"oracle","repo-review-observation",obs)
    with pytest.raises(Denied):call(h,"oracle","repo-review-observation",{**obs,"candidate_commit":"c"*40})
    # No advisory proposal may become a verified effect or confirmed memory.
    with pytest.raises(Denied):
        call(h,"owner","memory-promote",{"store":p["store"],"effect":r["review_id"],
             "receipt":r["proof"],"decision":r["proof"],"expires":160,"previous":None})


def test_expired_or_unanchored_plan_blocks_new_observation(fixture):
    repo,h,p=fixture
    obs=capture(repo/".git",p,make_candidate(repo))
    call(h,"owner","repo-review-plan",p)
    h.time=p["expires"]
    with pytest.raises(Denied,match="expired"):call(h,"oracle","repo-review-observation",obs)
    h.kernel.anchor=None
    with pytest.raises(Denied):call(h,"owner","repo-review-status",{"store":p["store"],"plan":digest(p)})


@pytest.mark.parametrize("scope",[
    [{"path":"../README.md","op":"modify"}],[{"path":".git/config","op":"modify"}],
    [{"path":"README.md","op":"delete"}],[{"path":"README.md","op":"modify"}]*2,
    [{"path":"keep.txt","op":"modify"},{"path":"README.md","op":"modify"}]])
def test_invalid_scope(fixture,scope):
    _,h,p=fixture
    with pytest.raises(Denied):call(h,"owner","repo-review-plan",{**p,"scope":scope})


def test_replacement_ref_cannot_change_capture(fixture):
    repo,_,p=fixture
    candidate=make_candidate(repo)
    expected=capture(repo/".git",p,candidate)
    other=make_candidate(repo,"wrong replacement bytes\n")
    git(repo,"replace",candidate,other)
    assert capture(repo/".git",p,candidate)==expected


def test_actual_object_bytes_cannot_be_swapped_under_same_oid(fixture):
    import zlib
    repo,_,p=fixture
    candidate=make_candidate(repo)
    obs=capture(repo/".git",p,candidate)
    sha=obs["changes"][0]["after"]["blob"]
    loose=repo/".git"/"objects"/sha[:2]/sha[2:]
    loose.chmod(0o600)
    loose.write_bytes(zlib.compress(b"blob 4\x00bad\n"))
    with pytest.raises(Denied):capture(repo/".git",p,candidate)


def test_explicit_git_subtree_without_files_is_not_silently_ignored(fixture):
    repo,_,p=fixture
    c=make_candidate(repo)
    tree=git(repo,"rev-parse","HEAD^{tree}")
    env={**os.environ,"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"}
    def create(args,data):
        return subprocess.check_output(["git","-C",str(repo),*args],input=data,env=env).decode().strip()
    empty=create(["mktree"],b"")
    listing=subprocess.check_output(["git","-C",str(repo),"ls-tree",tree],env=env)
    new=create(["mktree"],listing+f"040000 tree {empty}\textra\n".encode())
    candidate=create(["-c","user.name=r","-c","user.email=r@e.invalid","commit-tree",new,"-p",p["base_commit"]],b"hidden tree\n")
    with pytest.raises(Denied,match="empty Git subtree"):capture(repo/".git",p,candidate)


def test_wrong_oracle_key_fails_before_signing(fixture,tmp_path,monkeypatch):
    from scripts import dr_reset_repo_observe as cli
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    import time
    repo,h,p=fixture
    p["expires"]=int(time.time())+60
    roles={n:{"role":role.role,"key":role.key.hex(),"uid":100+i}
           for i,(n,role) in enumerate(h.principals.items())}
    cfg={"store":p["store"],"principals":roles,"kernel_uid":999}
    monkeypatch.setattr(cli.os,"getuid",lambda:roles["oracle"]["uid"])
    # Real stat UID cannot be forged: the caller cannot use another role's file.
    key=tmp_path/"key";key.write_text("00"*32);key.chmod(0o600)
    with pytest.raises(Denied):cli.sign_observation(cfg,h.sign("owner","repo-review-plan",p),
                                                    repo/".git",make_candidate(repo),key)
