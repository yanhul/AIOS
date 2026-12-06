"""Subprocess death/restart tests; not power-loss tests."""
import os, subprocess, sys, textwrap
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core import r5c_vstore as vs

SEAL = b"process-crash-test-seal-key-0001"

def test_real_process_death_at_commit_boundaries(tmp_path):
    for step in ("S6a", "S6b"):
        root = str(tmp_path / step)
        key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        record = vs.canonical({"type": vs.EPOCH_TYPE, "epoch": 3})
        sig = key.sign(record)
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        script = textwrap.dedent(f"""
            import os
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from core import r5c_vstore as vs
            key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex({raw.hex()!r}))
            record=bytes.fromhex({record.hex()!r}); sig=bytes.fromhex({sig.hex()!r})
            root={root!r}; seal={SEAL!r}
            vs.provision_store(root, seal_key=seal, epoch_record=record, epoch_signature=sig, ka_public_key=key.public_key(), hwm_ms=1000)
            st=vs.startup_recover(root, seal_key=seal, epoch_record=record, epoch_signature=sig, ka_public_key=key.public_key())
            def die(name):
                if name == {step!r}: os._exit(91)
            st.step_hook=die
            st.commit([{{"crash_at": {step!r}}}], 2000)
            os._exit(92)
        """)
        env=dict(os.environ); env["PYTHONPATH"]=os.getcwd()
        proc=subprocess.run([sys.executable,"-c",script],env=env,capture_output=True)
        assert proc.returncode == 91, (step, proc.returncode, proc.stderr.decode(errors="replace"))
        st=vs.startup_recover(root,seal_key=SEAL,epoch_record=record,epoch_signature=sig,ka_public_key=key.public_key())
        assert st.base.seq == 1
        assert os.listdir(st.layout.pending) == []
        assert os.listdir(st.layout.committed) == ["seg.3.1"]
        st.close()
