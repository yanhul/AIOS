"""Portable observation does not mint authority and fails closed on drift."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from core.vnext_authority import Denied,canonical
from core.vnext_environment import (ROLE,ROLES,issue,observe_host,sign_observation,evaluate)
from scripts.dr_reset_environment import checkout_pin,records


def setup(transport="local",expected_boot=None):
    pins={k:{"commit":str(i+1)*40,"tree":str(i+4)*40} for i,k in enumerate(ROLES)}
    key=Ed25519PrivateKey.generate()
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    c=issue("worker-a",transport,pins,"a"*64,1024,now=100,ttl=30,expected_boot=expected_boot)
    host={"platform":"linux","architecture":"x86_64","kernel":"6.18","boot_digest":"b"*64,
          "uid_class":"nonroot","unix_peer":"PASS","procfs":"PASS","disk_free_bytes":2048}
    roles={k:{"release":pins[k],"report":{"schema":ROLE,"component":k,"status":"PASS","profile":"native-strict",
                 "checks":{check:"PASS" for check in ROLES[k]},"authority":"NONE"}} for k in ROLES}
    return c,key,public,host,roles


def envelope(c,key,host,roles):
    return sign_observation(c,target=c["target"],transport=c["transport"],host=host,records=roles,key=key,now=101)


@pytest.mark.parametrize("carrier",["local","ssh","cloud-exec"])
def test_signed_registered_carriers_only_ready_to_recheck(carrier):
    c,key,public,h,r=setup(carrier)
    d=evaluate(c,envelope(c,key,h,r),registered_key=public,now=102)
    assert d["status"]=="READY_FOR_NATIVE_RECHECK" and d["authority"]=="NONE" and d["production"]=="HOLD"
    assert not d["missing"] and d["transport"]==carrier


@pytest.mark.parametrize("field,value",[
 ("platform","windows"),("platform","darwin"),("uid_class","root"),("unix_peer","FAIL"),
 ("unix_peer","UNKNOWN"),("procfs","FAIL"),("boot_digest",None),("disk_free_bytes",None),("disk_free_bytes",100)])
def test_label_cannot_upgrade_missing_actual_host_capability(field,value):
    c,key,public,h,r=setup();h[field]=value
    d=evaluate(c,envelope(c,key,h,r),registered_key=public,now=102)
    assert d["status"]=="HOLD" and d["authority"]=="NONE" and d["missing"]


@pytest.mark.parametrize("role",list(ROLES))
def test_role_unknown_or_missing_blocks_without_fallback(role):
    c,key,public,h,r=setup();r[role]=None
    assert role+".missing" in evaluate(c,envelope(c,key,h,r),registered_key=public,now=102)["missing"]
    c,key,public,h,r=setup();report=r[role]["report"]
    report["status"]="UNKNOWN";report["checks"][next(iter(ROLES[role]))]="UNKNOWN"
    assert role+".native_preflight_unqualified" in evaluate(c,envelope(c,key,h,r),registered_key=public,now=102)["missing"]
    report["status"]="PASS"
    with pytest.raises(Denied,match="required checks"):envelope(c,key,h,r)


def test_lab_or_dev_cannot_claim_native_pass():
    c,key,public,h,r=setup();r["orchestra"]["report"]["profile"]="lab"
    with pytest.raises(Denied,match="required checks"):envelope(c,key,h,r)
    r["orchestra"]["report"]["status"]="UNKNOWN"
    assert evaluate(c,envelope(c,key,h,r),registered_key=public,now=102)["status"]=="HOLD"


def test_challenge_replay_rebind_forgery_and_stale():
    c,key,public,h,r=setup("ssh");e=envelope(c,key,h,r)
    for change in ("nonce","target","transport","policy_sha256","pins"):
        wrong=copy.deepcopy(c)
        wrong[change]={"nonce":"f"*64,"target":"worker-b","transport":"cloud-exec","policy_sha256":"e"*64,
                       "pins":{k:{"commit":"a"*40,"tree":"b"*40} for k in ROLES}}[change]
        with pytest.raises(Denied):evaluate(wrong,e,registered_key=public,now=102)
    with pytest.raises(Denied):evaluate(c,e,registered_key=public,now=131)
    with pytest.raises(Denied):evaluate(c,e,registered_key=public,now=100)
    with pytest.raises(Denied):evaluate(c,e,registered_key=b"c"*32,now=102)
    forged=copy.deepcopy(e);forged["body"]["host"]["uid_class"]="root"
    with pytest.raises(Denied):evaluate(c,forged,registered_key=public,now=102)
    with pytest.raises(Denied):sign_observation(c,target="worker-b",transport="ssh",host=h,records=r,key=key,now=101)


def test_boot_drift_and_release_drift_denied():
    c,key,public,h,r=setup(expected_boot="c"*64)
    with pytest.raises(Denied,match="boot changed"):evaluate(c,envelope(c,key,h,r),registered_key=public,now=102)
    r["timon"]["release"]={"commit":"f"*40,"tree":"f"*40}
    with pytest.raises(Denied,match="release mismatch"):envelope(c,key,h,r)


def test_no_permit_command_or_credentials_in_schema():
    c,key,public,h,r=setup()
    r["timon"]["report"]["token"]="secret"
    with pytest.raises(Denied,match="fields"):envelope(c,key,h,r)
    r["timon"]["report"].pop("token");r["timon"]["report"]["authority"]="ACTIVE"
    with pytest.raises(Denied):envelope(c,key,h,r)


def test_bounded_stdio_real_local_host_signed_by_separate_process(tmp_path):
    key=Ed25519PrivateKey.generate()
    priv=tmp_path/"host-key";priv.write_text(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex());priv.chmod(0o600)
    pub=tmp_path/"host-pub";pub.write_text(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex());pub.chmod(0o600)
    pins={k:{"commit":str(i+1)*40,"tree":str(i+4)*40} for i,k in enumerate(ROLES)}
    p=tmp_path/"pins";p.write_text(json.dumps(pins));p.chmod(0o600)
    base=[sys.executable,"-m","scripts.dr_reset_environment"]
    issue_args=base+["issue","--target","worker-a","--transport","cloud-exec","--pins-file",str(p),
                    "--policy-sha256","a"*64,"--minimum-free-bytes","1"]
    q=subprocess.run(issue_args,capture_output=True,timeout=15,check=True)
    challenge=tmp_path/"challenge";challenge.write_bytes(q.stdout);challenge.chmod(0o600)
    measure_args=base+["measure","--target","worker-a","--transport","cloud-exec","--workspace",str(tmp_path),
                     "--key-file",str(priv)]
    r=subprocess.run(measure_args,input=q.stdout,capture_output=True,timeout=15,check=True)
    actual=json.loads(r.stdout)["body"]["host"]
    local=observe_host("worker-a",tmp_path)
    for k in ("platform","boot_digest","uid_class","procfs","unix_peer"):assert actual[k]==local[k]
    assert str(tmp_path) not in r.stdout.decode() and priv.read_text() not in r.stdout.decode()
    verify_args=base+["evaluate","--challenge-file",str(challenge),"--key-file",str(pub)]
    v=subprocess.run(verify_args,input=r.stdout,capture_output=True,timeout=15)
    assert v.returncode==3 and json.loads(v.stdout)["status"]=="HOLD"
    assert all(k+".missing" in json.loads(v.stdout)["missing"] for k in ROLES)
    bad=subprocess.run(verify_args,input=b'{"body":1,"body":2}',capture_output=True,timeout=15)
    assert bad.returncode==2 and json.loads(bad.stdout)["authority"]=="NONE"
    pub.chmod(0o644)
    bad_key=subprocess.run(verify_args,input=r.stdout,capture_output=True,timeout=15)
    assert bad_key.returncode==2 and json.loads(bad_key.stdout)["status"]=="DENIED"
    priv.chmod(0o644)
    denied=subprocess.run(measure_args,input=q.stdout,capture_output=True,timeout=15)
    assert denied.returncode==2 and json.loads(denied.stdout)["status"]=="DENIED"


def test_operator_role_source_and_report_digest_pins(tmp_path):
    repo=tmp_path/"repo";repo.mkdir()
    subprocess.run(["git","-C",str(repo),"init","-q"],check=True)
    (repo/"source").write_text("hello")
    subprocess.run(["git","-C",str(repo),"add","source"],check=True)
    subprocess.run(["git","-C",str(repo),"-c","user.email=a@example.invalid","-c","user.name=fixture","commit","-qm","fixture"],check=True)
    c,key,pub,h,r=setup()
    c["pins"]["timon"]=checkout_pin(repo)
    report=tmp_path/"role.json";report.write_text(json.dumps(r["timon"]["report"]));report.chmod(0o600)
    config=tmp_path/"roles.json";config.write_text(json.dumps({"timon":{"checkout":str(repo),"report_file":str(report),
                 "report_sha256":hashlib.sha256(report.read_bytes()).hexdigest()}}));config.chmod(0o600)
    assert records(config,c)["timon"]["release"]==c["pins"]["timon"]
    original=report.read_bytes();report.write_text("{}")
    with pytest.raises(Denied,match="diagnostic digest"):records(config,c)
    report.write_bytes(original);(repo/"source").write_text("mutated")
    with pytest.raises(Denied,match="cleanliness"):records(config,c)
