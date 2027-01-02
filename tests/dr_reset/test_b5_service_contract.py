import io
import json
import struct
from pathlib import Path
import pytest
from core.vnext_authority import Denied, Principal, VERSION, canonical
from core.vnext_anchor import AnchorDenied
from core.vnext_ipc import IPCError, MAX_FRAME, recv_frame, send_frame
from core.vnext_service import registry, load_config
from core.vnext_witness_ipc import RemoteAnchor, verify_envelope
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

class Stream:
    def __init__(self,data=b""):self.data=io.BytesIO(data);self.out=b""
    def recv(self,n):return self.data.read(n)
    def sendall(self,data):self.out+=data

@pytest.mark.parametrize("raw",[b'{"x":1,"x":2}',b'{"x":NaN}',b'\xff',b'{'])
def test_invalid_frames(raw):
    with pytest.raises(IPCError):recv_frame(Stream(struct.pack("!I",len(raw))+raw))

def test_frame_bounds_and_roundtrip():
    for n in (0,MAX_FRAME+1):
        with pytest.raises(IPCError):recv_frame(Stream(struct.pack("!I",n)))
    with pytest.raises(IPCError):recv_frame(Stream(struct.pack("!I",3)+b'{'))
    s=Stream();send_frame(s,{"x":[1,2]});assert recv_frame(Stream(s.out))=={"x":[1,2]}

@pytest.mark.parametrize("uids,kernel",[((1,1),3),((0,2),3),((True,2),3),((1,2),2),((1,2),0)])
def test_registry_rejects_shared_root_or_invalid_uids(uids,kernel):
    cfg={"principals":{str(i):{"role":"owner","key":"ab"*32,"uid":uid} for i,uid in enumerate(uids)},"kernel_uid":kernel}
    with pytest.raises(Denied):registry(cfg)

def test_config_blocks_production_and_writable_config(tmp_path):
    p=tmp_path/"fixture.json";p.write_text('{"mode":"production"}');p.chmod(0o600)
    with pytest.raises(Denied):load_config(p)
    p.write_text('{"mode":"B5_ISOLATED_FIXTURE"}');assert load_config(p)["mode"]=="B5_ISOLATED_FIXTURE"
    p.chmod(0o666)
    with pytest.raises(Denied):load_config(p)

def test_witness_signature_roles_and_tamper():
    k=Ed25519PrivateKey.generate()
    principals={"owner":Principal("owner",k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))}
    b={"domain":"permit","subject":"p"}
    e={"signer":"owner","kind":"revoke","body":b}
    e["signature"]=k.sign(canonical({"version":VERSION,**e}).encode()).hex()
    assert verify_envelope(principals,e,{"owner"},"revoke")==b
    with pytest.raises(AnchorDenied):verify_envelope(principals,e,{"witness"},"revoke")
    with pytest.raises(AnchorDenied):verify_envelope(principals,{**e,"body":{"domain":"permit","subject":"q"}},{"owner"},"revoke")
    with pytest.raises(AnchorDenied):verify_envelope(principals,{**e,"signature":"xx"},{"owner"},"revoke")

def test_remote_witness_failure_does_not_fallback(monkeypatch):
    def fail(*a,**kw):raise OSError("unreachable")
    monkeypatch.setattr("core.vnext_witness_ipc.connect",fail)
    a=RemoteAnchor("/missing.sock",1)
    with pytest.raises(AnchorDenied):a.verify("a"*64,"b"*64)
    with pytest.raises(AnchorDenied):
        with a.fence("a"*64,"b"*64,"c"*64,[]):pytest.fail("unfenced commit")

def test_qualification_job_is_reference_only():
    root=Path(__file__).resolve().parents[2]
    y=(root/".github/workflows/ci.yml").read_text()
    import re, yaml
    workflow=yaml.safe_load(y)
    jobs=workflow["jobs"]
    # B52 adds an independently gated manual qualification; the original
    # reference job remains push-only with no live provider entrypoint.
    assert set(jobs)=={"full-suite","minimind-key-isolation","minimind-capability-readiness",
                       "vnext-os-qualification","b52-live-public-writer"}
    assert jobs["vnext-os-qualification"]["if"] == (
        "${{ github.event_name == 'push' && "
        "(github.ref == 'refs/heads/main' || github.ref == 'refs/heads/dot/aios-dr-reset') }}"
    )
    manual=jobs["b52-live-public-writer"]
    assert manual["if"] == (
        "${{ github.event_name == 'workflow_dispatch' && "
        "github.ref == 'refs/heads/dot/aios-dr-reset' && "
        "github.run_attempt == '1' && inputs.b52_live_public_writer == true }}"
    )
    # PyYAML treats the YAML 1.1 bare `on` key as True. GitHub treats it as `on`.
    triggers=workflow.get("on",workflow.get(True))
    flag=triggers["workflow_dispatch"]["inputs"]["b52_live_public_writer"]
    assert flag["type"]=="boolean" and flag["default"] is False
    assert manual["permissions"]=={"contents":"read"}
    assert sum("--live-only" in step.get("run", "") for step in manual["steps"])==1
    assert all("--live-only" not in step.get("run", "")
               for name,job in jobs.items() if name!="b52-live-public-writer" for step in job["steps"])
    assert all(re.fullmatch(r"[a-f0-9]{40}",s) for s in re.findall(r"uses: [^@]+@([^\s]+)",y))
    assert "persist-credentials: false" in y
    assert "--require-hashes --only-binary=:all:" in y

@pytest.mark.parametrize("message,expected",[
    ("independent revocation","REVOKED"),("revoked","REVOKED"),
    ("independent revocation journal unavailable","ANCHOR_DENIED"),
    ("independent anchor unavailable or divergent","ANCHOR_DENIED"),
    ("witness mismatch or revoked","DENIED"),("receiver fence unavailable or revoked","DENIED"),
])
def test_denial_classification(message,expected):
    from core.vnext_service import denial_reason
    assert denial_reason(message)==expected
