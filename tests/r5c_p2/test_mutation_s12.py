"""Apply supplied SV-6b mutants in isolated copies and require the regression oracle to kill them."""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
MUTANTS=("M_S12_a.diff","M_S12_b.diff")

def test_both_sv6b_mutants_are_killed():
    with tempfile.TemporaryDirectory(prefix="r5c-mutants-") as tmp:
        base=Path(tmp)
        for name in MUTANTS:
            work=base/name.removesuffix(".diff"); work.mkdir()
            (work/"core").mkdir(); (work/"tests").mkdir()
            shutil.copy2(ROOT/"core/r5c_vstore.py",work/"core/r5c_vstore.py")
            shutil.copy2(ROOT/"tests/test_r5c_vstore.py",work/"tests/test_r5c_vstore.py")
            lines=(ROOT/"tests/r5c_p2"/name).read_text().splitlines(keepends=True)
            lines[0]="--- core/r5c_vstore.py\n"; lines[1]="+++ core/r5c_vstore.py\n"
            patch=subprocess.run(["patch","--batch","--forward","-p0"],cwd=work,input="".join(lines),text=True,capture_output=True)
            assert patch.returncode == 0, f"{name}: patch failed\\n{patch.stdout}\\n{patch.stderr}"
            env=dict(os.environ); env["PYTHONPATH"]=str(work)
            run=subprocess.run([sys.executable,"-m","pytest","-q",str(work/"tests/test_r5c_vstore.py"),"-k","sv6b"],cwd=work,env=env,text=True,capture_output=True)
            output=run.stdout+run.stderr
            assert run.returncode != 0, f"SURVIVED: {name}\\n{output}"
            assert "failed" in output or "error" in output, f"INCONCLUSIVE: {name}\\n{output}"
