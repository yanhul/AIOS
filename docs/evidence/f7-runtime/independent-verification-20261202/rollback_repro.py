"""Reproducers for scripts/f7_runtime_mutation.py apply() rollback. Usage: python -I rollback_repro.py <repo_root>"""
import os, pathlib, runpy, sys, tempfile
root = pathlib.Path(sys.argv[1])
def load(tmp):
    g = runpy.run_path(str(root / "scripts/f7_runtime_mutation.py"), run_name="x")
    g["apply"].__globals__["ROOT"] = tmp
    return g["apply"]
res = {}
# R1: CRLF / exact bytes + mode after rollback
with tempfile.TemporaryDirectory() as d:
    t = pathlib.Path(d); a = t / "a.py"; b = t / "b.py"
    a.write_bytes(b"alpha = 1\r\nx = 2\r\n"); os.chmod(a, 0o751); b.write_bytes(b"beta\n")
    try: load(t)([("a.py", "alpha = 1", "alpha = 9"), ("b.py", "missing", "m")])
    except RuntimeError: pass
    res["R1_bytes_preserved"] = a.read_bytes() == b"alpha = 1\r\nx = 2\r\n"
    res["R1_mode_preserved"] = oct(a.stat().st_mode & 0o777) == "0o751"
# R2: BaseException mid-plan
with tempfile.TemporaryDirectory() as d:
    t = pathlib.Path(d); a = t / "a.py"; b = t / "b.py"; a.write_text("alpha = 1\n"); b.write_text("beta = 2\n")
    orig = pathlib.Path.read_text
    def rt(self, *k, **kw):
        if self.name == "b.py": raise KeyboardInterrupt
        return orig(self, *k, **kw)
    pathlib.Path.read_text = rt
    try: load(t)([("a.py", "alpha = 1", "alpha = 9"), ("b.py", "beta", "B")])
    except KeyboardInterrupt: pass
    finally: pathlib.Path.read_text = orig
    res["R2_baseexception_rolled_back"] = a.read_text() == "alpha = 1\n"
# R3: one restore failure aborts restoring the others
with tempfile.TemporaryDirectory() as d:
    t = pathlib.Path(d); fs = [t / f"{n}.py" for n in "abc"]
    for f in fs: f.write_text(f"{f.stem} = 1\n")
    ow, ob = pathlib.Path.write_text, pathlib.Path.write_bytes
    calls = {"b": 0}
    def wt(self, data, *k, **kw):
        if self.name == "b.py":
            calls["b"] += 1
            if calls["b"] == 2: raise OSError("restore of b failed")
        return ow(self, data, *k, **kw)
    def wb(self, data, *k, **kw):
        if self.name == "b.py":
            calls["b"] += 1
            if calls["b"] == 2: raise OSError("restore of b failed")
        return ob(self, data, *k, **kw)
    pathlib.Path.write_text, pathlib.Path.write_bytes = wt, wb
    try: load(t)([("a.py", "a = 1", "a = 9"), ("b.py", "b = 1", "b = 9"), ("c.py", "missing", "m")])
    except BaseException as e: res["R3_raised"] = type(e).__name__
    finally: pathlib.Path.write_text, pathlib.Path.write_bytes = ow, ob
    res["R3_a_restored_despite_b_failure"] = fs[0].read_text() == "a = 1\n"
# R4: concurrent edit between our write and rollback is clobbered
with tempfile.TemporaryDirectory() as d:
    t = pathlib.Path(d); a = t / "a.py"; b = t / "b.py"; a.write_text("alpha = 1\n"); b.write_text("beta\n")
    orig = pathlib.Path.read_text
    def rt(self, *k, **kw):
        if self.name == "b.py": ow(a, "USER EDIT\n")  # someone edits a.py after mutation wrote it
        return orig(self, *k, **kw)
    orb = pathlib.Path.read_bytes
    def rb(self, *k, **kw):
        if self.name == "b.py": ob(a, b"USER EDIT\n")
        return orb(self, *k, **kw)
    pathlib.Path.read_text, pathlib.Path.read_bytes = rt, rb
    try: load(t)([("a.py", "alpha = 1", "alpha = 9"), ("b.py", "missing", "m")])
    except BaseException as e: res["R4_raised"] = type(e).__name__ + ": " + str(e)[:120]
    finally: pathlib.Path.read_text, pathlib.Path.read_bytes = orig, orb
    res["R4_user_edit_preserved"] = a.read_text() == "USER EDIT\n"
for k, v in res.items(): print(k, v)
