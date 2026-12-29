"""Actual public route refusal and a physically separate reference package."""
import json
from pathlib import Path
import subprocess
import sys
import zipfile
import pytest
import yaml
from core.vnext_retirement import RETIRED_SCRIPTS,RETIRED_WORKFLOWS
from scripts.dr_reset_build_bundle import build

ROOT=Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("route",sorted(RETIRED_SCRIPTS))
def test_public_legacy_commands_fail_before_operational_inputs(tmp_path,route):
    if route=="aios.py:snapshot":
        cmd=[sys.executable,str(ROOT/"aios.py"),"snapshot","nonexistent"]
    else:
        cmd=[sys.executable,str(ROOT/route),"--arbitrary-effect","must-not-run"]
    p=subprocess.run(cmd,cwd=tmp_path,capture_output=True,text=True,timeout=10)
    assert p.returncode==2,p.stderr
    body=json.loads(p.stdout)
    assert body["route"]==route and body["status"]=="BLOCKED" and body["authority"]=="NONE"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("name",sorted(RETIRED_WORKFLOWS))
def test_retired_workflow_only_reports_blocked_no_automatic_or_privileged_steps(name):
    raw=(ROOT/".github/workflows"/name).read_text()
    d=yaml.safe_load(raw)
    assert d["permissions"]=={}
    assert set(d.get("on",d.get(True)))=={"workflow_dispatch"}
    assert set(d["jobs"])=={"migration-gate"}
    steps=d["jobs"]["migration-gate"]["steps"]
    assert len(steps)==1 and "exit 2" in steps[0]["run"]
    assert "BLOCKED:" in steps[0]["run"]
    assert "uses:" not in raw and "secrets." not in raw and "gh api" not in raw


def test_actual_reference_bundle_excludes_legacy_and_runs_headless_fixture(tmp_path):
    a=tmp_path/"first.zip";b=tmp_path/"second.zip"
    out=build(ROOT,a);second=build(ROOT,b)
    assert out==second and out["production"]=="HOLD"
    src=tmp_path/"isolated";src.mkdir()
    registry=json.loads((ROOT/"contracts/vnext/ROUTES.json").read_text())
    assert set(registry["retired_operational_scripts"])==RETIRED_SCRIPTS
    assert set(registry["retired_operational_workflows"])==RETIRED_WORKFLOWS
    with zipfile.ZipFile(a) as z:
        assert set(z.namelist())==set(registry["reference_bundle_files"])|{"MANIFEST.json"}
        for p in registry["historical_modules_excluded"]:
            assert p not in z.namelist()
        assert not any(p.startswith(("tests/","research/","adapters/",".github/")) for p in z.namelist())
        assert "core/vnext_horde_contract.py" in z.namelist()
        assert {"cli/__init__.py","cli/vnext.py"}<=set(z.namelist())
        assert "cli/aios.py" not in z.namelist()
        assert not {"core/vnext_horde_http.py","core/vnext_horde_stage.py","scripts/dr_reset_horde_stage.py"}&set(z.namelist())
        z.extractall(src)
    code="import sys,importlib.util;sys.path.insert(0,sys.argv[1]);import core.vnext_endpoint;assert importlib.util.find_spec('core.runtime') is None;assert importlib.util.find_spec('core.governed_memory') is None;from scripts.dr_reset_reference_demo import main;main()"
    p=subprocess.run([sys.executable,"-I","-c",code,str(src)],cwd=tmp_path,capture_output=True,text=True,timeout=20)
    assert p.returncode==0,p.stderr
    assert json.loads(p.stdout)["terminal"]=="PASS"
    product=subprocess.run([sys.executable,"-I","-c","import sys;sys.path.insert(0,sys.argv[1]);from cli.vnext import main;raise SystemExit(main(['routes']))",str(src)],cwd=tmp_path,capture_output=True,text=True,timeout=10)
    assert product.returncode==0,product.stderr
    assert json.loads(product.stdout)["production"]=="HOLD"


def test_product_fixture_gate_does_not_promote_unmigrated_domains():
    wf=yaml.safe_load((ROOT/".github/workflows/product-e2e.yml").read_text())
    jobs=wf["jobs"]
    assert "tests/dr_reset" in jobs["vnext-model-free"]["steps"][-1]["run"]
    assert "exit 2" in jobs["registered-domain-qualification"]["steps"][0]["run"]


def test_native_staging_package_is_explicit_complete_and_nonproduction(tmp_path):
    default=tmp_path/"reference.zip";first=tmp_path/"native.zip";second=tmp_path/"native2.zip"
    build(ROOT,default)
    assert build(ROOT,first,native_staging=True)==build(ROOT,second,native_staging=True)
    expected={"scripts/dr_reset_timon_backend_shim.py","scripts/dr_reset_timon_backend_support.py","scripts/dr_reset_timon_receiver.py"}
    with zipfile.ZipFile(default) as z:assert expected.isdisjoint(z.namelist())
    with zipfile.ZipFile(first) as z:
        manifest=json.loads(z.read("MANIFEST.json"))
        assert manifest["classification"]=="NATIVE_STAGING_ONLY" and manifest["production"]=="HOLD"
        assert expected<=set(z.namelist())
        assert set(manifest["files"])==set(z.namelist())-{"MANIFEST.json"}
        assert all(z.read(name)==(ROOT/name).read_bytes() for name in expected)
        src=tmp_path/"native";z.extractall(src)
    # Import only; no daemon, provider, authority or tool dispatch.
    code="import sys;sys.path.insert(0,sys.argv[1]);import scripts.dr_reset_timon_receiver,scripts.dr_reset_timon_backend_shim,scripts.dr_reset_timon_backend_support"
    p=subprocess.run([sys.executable,"-I","-c",code,str(src)],cwd=tmp_path,capture_output=True,text=True,timeout=20)
    assert p.returncode==0,p.stderr
