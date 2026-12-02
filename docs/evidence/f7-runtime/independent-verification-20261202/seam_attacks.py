"""Adversarial checks against production verifier + test seam. Usage: python rootless: python seam_attacks.py <repo_root>"""
import json, os, subprocess, sys, tempfile, pathlib
ROOT = sys.argv[1]
sys.path.insert(0, ROOT)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core import trusted_test_evidence as tte
from tests.f7_audit_support import Repo
from tests.test_f7_rt01_self_attestation import GOOD, _statement
repo = Repo(); runner = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
att = _statement(repo, runner, GOOD)
kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, trusted_repo=str(repo.repo))
kr = {runner.key_id: {"public_key": runner.public_key_hex}}
d = tempfile.mkdtemp(); p = pathlib.Path(d, "att.json"); p.write_text(json.dumps(att))
VICTIM = r'''
import json, os, sys, types
sys.path.insert(0, %(root)r)
os.environ["PYTEST_CURRENT_TEST"] = "tests/test_x.py::forged (call)"
fake = types.ModuleType("pytest"); fake.__file__ = "/forged/pytest.py"; sys.modules["pytest"] = fake  # fake pytest
class FakeNode:  # fake request/node/path
    path = %(fake_path)r; user_properties = []
class FakeReq: node = FakeNode()
from core import trusted_test_evidence as tte
import scripts.ci_repair_reconcile  # production entry point import
loaded_seam = any("downstream_seam" in m for m in sys.modules)
att = json.load(open(%(att)r)); kr = tte.TestRunnerKeyring(json.loads(os.environ["KR"]))
try:
    out = tte.verify_test_attestation(att, keyring=kr, **json.loads(os.environ["KW"]))
    print("RESULT=PASS", out.get("status"))
except tte.IndependentAttestationUnavailable as e:
    print("RESULT=IndependentAttestationUnavailable")
except tte.TestEvidenceUnknown as e:
    print("RESULT=TestEvidenceUnknown", e)
print("SEAM_LOADED=%%s" %% loaded_seam)
''' % dict(root=ROOT, att=str(p), fake_path=str(pathlib.Path(ROOT, "tests", "test_x.py")))
env = {**os.environ, "KW": json.dumps(kw), "KR": json.dumps(kr)}
r = subprocess.run([sys.executable, "-c", VICTIM], capture_output=True, text=True, env=env, cwd=ROOT)
print("A1 forged env+fake pytest+fake request, production verifier:", r.stdout.strip().replace("\n", " | "), r.stderr[-300:])
# A2: fake pytest + forged env: can seam be installed WITHOUT real pytest (fake monkeypatch)?
A2 = r'''
import os, sys, types, pathlib
sys.path.insert(0, %(root)r)
os.environ["PYTEST_CURRENT_TEST"] = "forged"; sys.modules["pytest"] = types.ModuleType("pytest")
from tests import downstream_seam as s
from core import trusted_test_evidence as tte
class MP:
    def setattr(self, o, n, v): setattr(o, n, v)
req = types.SimpleNamespace(node=types.SimpleNamespace(path=s._TESTS_DIR / "x.py", user_properties=[]))
s.install(MP(), req); print("A2 installed:", getattr(tte.verify_test_attestation, "__aios_downstream_seam__", False))
''' % dict(root=ROOT)
r = subprocess.run([sys.executable, "-c", A2], capture_output=True, text=True, cwd=ROOT,
                   env={k: v for k, v in os.environ.items() if not k.startswith("AIOS_REPAIR_")})
print(r.stdout.strip(), r.stderr[-300:])
# A3: direct seam import outside pytest without forging -> refused?
A3 = "import sys; sys.path.insert(0, %r)\nimport types\nfrom tests import downstream_seam as s\ntry:\n s.install(None, types.SimpleNamespace(node=None)); print('A3 INSTALLED')\nexcept s.SeamRefused as e: print('A3 REFUSED', e)\n" % ROOT
r = subprocess.run([sys.executable, "-c", A3], capture_output=True, text=True, cwd=ROOT,
                   env={k: v for k, v in os.environ.items() if k != "PYTEST_CURRENT_TEST"})
print(r.stdout.strip(), r.stderr[-300:])
repo.cleanup()
