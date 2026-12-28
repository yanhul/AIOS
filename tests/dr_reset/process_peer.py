"""Test-only subprocess broker; stdin contains ephemeral fixture keys, not secrets."""
import json
import os
import signal
from contextlib import contextmanager
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.vnext_authority import VERSION, Kernel, Principal, canonical
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_ledger import Ledger
from core.vnext_anchor import FixtureAnchor
from core.vnext_receiver import FixtureReceiver


def main():
    config=json.loads(sys.stdin.readline())
    principals={name: Principal(role,bytes.fromhex(key))
                for name,(role,key) in config["principals"].items()}
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config["fixture_witness_key"]))

    def witness(issuer,permit,challenge):
        body={**config["checkpoint"],"issuer":issuer,"permit":permit,"challenge":challenge}
        payload={"version":VERSION,"kind":"checkpoint","signer":"witness","body":body}
        return {"kind":"checkpoint","signer":"witness","body":body,
                "signature":key.sign(canonical(payload).encode()).hex()}

    anchor=None
    if "anchor" in config:
        class CrashAnchor(FixtureAnchor):
            def reserve(self,*args):
                result=super().reserve(*args)
                if config.get("fault")=="after_reserve":
                    os.kill(os.getpid(),signal.SIGKILL)
                return result
            @contextmanager
            def fence(self,*args):
                with super().fence(*args):
                    yield
                    if config.get("fault")=="before_finish":
                        os.kill(os.getpid(),signal.SIGKILL)
        anchor=CrashAnchor(Path(config["anchor"]))
    kernel=Kernel(Ledger(Path(config["ledger"])),principals,witness,
                  clock=lambda:config["time"],anchor=anchor)
    if config.get("fault") in ("receiver_after_commit","receiver_before_commit"):
        receiver=FixtureReceiver(kernel,Path(config["receiver"]),"receiver",
                                 Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config["receiver_key"])))
        if config.get("fault")=="receiver_before_commit":
            def kill_before_commit(_):
                os.kill(os.getpid(),signal.SIGKILL)
            receiver._receipt=kill_before_commit
        receiver.send(config["request"])
        os.kill(os.getpid(),signal.SIGKILL)
    endpoint=ReferenceEndpoint(kernel)
    print(endpoint.handle(canonical({"request":config["request"]}).encode()))


if __name__=="__main__":
    main()
