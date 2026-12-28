"""Test-only subprocess broker; stdin contains ephemeral fixture keys, not secrets."""
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.vnext_authority import VERSION, Kernel, Principal, canonical
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_ledger import Ledger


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

    endpoint=ReferenceEndpoint(Kernel(Ledger(Path(config["ledger"])),principals,witness,
                                       clock=lambda:config["time"]))
    print(endpoint.handle(canonical({"request":config["request"]}).encode()))


if __name__=="__main__":
    main()
