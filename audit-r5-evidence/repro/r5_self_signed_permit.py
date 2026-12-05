import sys; sys.path.insert(0,'.')
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import core.gateway_retry_permit as g
from core.gateway_retry_permit import *
signer_cls=[c for n,c in vars(g).items() if isinstance(c,type) and hasattr(c,'from_env')][0]
s=signer_cls(Ed25519PrivateKey.generate())          # attacker-generated key
now=g.authority_now()
f={k:"x" for k in set(g.PERMIT_FIELDS)-{"key_id","type","algorithm","permit_id"}}
f.update(issued_at=now-1, expires_at=now+60)
try: p=s.sign(f)
except Exception as e: print("issue:",e); raise
v=s.verifier() if hasattr(s,'verifier') else g.GatewayRetryPermitVerifier(s.public_key_hex,s.key_id)
pinned=g.GatewayRetryPermitVerifier(v.public_key_hex,v.key_id)   # same as L6 'rebuild'
print("ACCEPTED, now=",pinned.check(p))
