import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "architecture_boundary_check",
    Path(__file__).resolve().parents[1] / "scripts" / "architecture_boundary_check.py",
)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def test_l5_boundary_checker_rejects_provider_dependency(tmp_path):
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "mutation.py").write_text(
        "import json\nfrom adapters.foo import Provider\n", encoding="utf-8"
    )
    findings = CHECK.inspect_file(tmp_path, "core/mutation.py")
    assert len(findings) == 1
    assert findings[0]["rule"] == "L5-NO-EXECUTION-DEPENDENCY"
    assert "adapters.foo" in findings[0]["detail"]


def test_l5_boundary_checker_accepts_persistence_only_module(tmp_path):
    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "mutation.py").write_text(
        "import json\nfrom pathlib import Path\n", encoding="utf-8"
    )
    assert CHECK.inspect_file(tmp_path, "core/mutation.py") == []


def test_l5_boundary_checker_reports_missing_file_fail_closed(tmp_path):
    (tmp_path / "core").mkdir()
    findings = CHECK.inspect_file(tmp_path, "core/mutation.py")
    assert len(findings) == 1
    assert findings[0]["rule"] == "L5-SOURCE-READ"


import json
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]


def _tree(tmp_path, files, layers=None):
    (tmp_path / "contracts").mkdir(exist_ok=True)
    (tmp_path / "contracts" / "LAYERS.json").write_text(json.dumps({"layers": layers or {
        "6": ["core.authority", "core.effect_authority"],
        "5": ["core.mutation", "core.durable_wal", "core.wal_state_store",
              "core.capability_store", "core.authority_store"],
        "4": ["core.orchestrator"], "3": ["core.durable_loop"],
        "2": ["core.runtime", "adapters.*"], "X": ["core", "adapters"],
    }}), encoding="utf-8")
    for rel, src in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    for rel in ("core/__init__.py", "adapters/__init__.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).touch()
    return tmp_path


@pytest.mark.parametrize("src", [
    "from .runtime import execute_attempt\n",
    "from . import effect_authority\n",
    "from core import runtime\n",
    "import importlib\nimportlib.import_module('subprocess')\n",
    "x = __import__('socket')\n",
    "import http.client\n",
    "from google.cloud import firestore\n",
    "import os\nos.system('id')\n",
    "import os\nos.popen('id')\n",
])
def test_l5_gate_detects_every_import_spelling(tmp_path, src):
    root = _tree(tmp_path, {"core/wal_state_store.py": src})
    rules = {f["rule"] for f in CHECK.inspect_file(root, "core/wal_state_store.py")}
    assert rules & {"L5-NO-EXECUTION-DEPENDENCY", "L5-NO-UPWARD-DEPENDENCY",
                    "L5-NO-DYNAMIC-EXECUTION"}, (src, rules)


def test_l5_sibling_persistence_import_is_allowed(tmp_path):
    root = _tree(tmp_path, {"core/wal_state_store.py": "from .durable_wal import DurableTransitionLog\n"})
    assert CHECK.inspect_file(root, "core/wal_state_store.py") == []


@pytest.mark.parametrize("rel,src,rule", [
    ("adapters/x.py", "from core.authority import issue_permit\n", "NO-AUTHORITY-MINT"),
    ("core/runtime.py", "from .effect_authority import ReceiptSigner\n", "NO-AUTHORITY-MINT"),
    ("core/orchestrator.py", "from .authority import persist_attestation\n", "NO-AUTHORITY-MINT"),
    ("core/runtime.py", "from .effect_authority import _validate\n", "NO-PRIVATE-L6"),
    ("core/runtime.py", "from .durable_loop import run\n", "NO-UPWARD-ORCHESTRATION"),
    ("core/durable_loop.py", "from .orchestrator import go\n", "NO-UPWARD-ORCHESTRATION"),
])
def test_lower_layers_cannot_mint_or_reach_upward(tmp_path, rel, src, rule):
    root = _tree(tmp_path, {rel: src})
    assert rule in {f["rule"] for f in CHECK.inspect_file(root, rel)}


def test_l6_may_use_its_own_signers(tmp_path):
    root = _tree(tmp_path, {"core/authority.py": "from .effect_authority import issue_x, _private\n"})
    assert CHECK.inspect_file(root, "core/authority.py") == []


def test_unmapped_module_is_reported(tmp_path):
    root = _tree(tmp_path, {"core/brand_new.py": "x = 1\n"})
    assert [f["rule"] for f in CHECK.inspect_file(root, "core/brand_new.py")] == ["UNMAPPED-MODULE"]


def test_strict_fails_on_new_and_on_stale_baseline(tmp_path):
    files = {rel: "" for rel in CHECK.L5_MODULES}
    files["adapters/x.py"] = "from core.authority import issue_permit\n"
    root = _tree(tmp_path, files)
    script = str(REPO / "scripts" / "architecture_boundary_check.py")
    run = lambda: subprocess.run([sys.executable, script, "--root", str(root), "--strict"],
                                 capture_output=True, text=True)
    assert run().returncode == 1                                   # new finding
    finding = json.loads(run().stdout)["findings"][0]
    base = root / "contracts" / "ARCHITECTURE_BASELINE.json"
    base.write_text(json.dumps({"accepted": {CHECK.finding_key(finding): "reviewed"}}))
    assert run().returncode == 0                                   # baselined
    (root / "adapters/x.py").write_text("x = 1\n")
    assert run().returncode == 1                                   # stale entry must be removed


def test_real_repository_passes_strict_gate():
    proc = subprocess.run([sys.executable, str(REPO / "scripts" / "architecture_boundary_check.py"),
                           "--root", str(REPO), "--strict"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout[-3000:]
