"""Every AIOS-owned Git invocation goes through the hardened Git boundary (v4 rules).

Static AST check over production code (GIT-RAW-01):

* No process launch may name ``git`` itself. Git runs only through ``run_git(...)`` or as
  ``subprocess.*(inv.argv, env=inv.env, ...)`` where ``inv`` is bound by
  ``with git_invocation(...) as inv`` (validated argv + AIOS-owned shadow GIT_DIR environment).
* Every ``run_git`` / ``git_invocation`` / ``dirty_paths`` / ``export_tree`` names a registered Git
  caller literally, and a literal argument list must pass the boundary's argument grammar.
* A launch whose program cannot be resolved statically must be listed in DYNAMIC_ARGV with the
  reason it is not an AIOS Git call; anything else fails (unknown call sites fail closed).

The boundary implementation itself (core/process_env.py, core/git_boundary.py) is excluded and is
exercised by the runtime tests.
"""
import ast
import sys
from pathlib import Path

import pytest

from core import process_env as pe
from core.git_boundary import validate_git_args
from core.process_env import CALLERS

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("adapters", "core", "scripts", "research", "cli")
BOUNDARY_MODULES = {"core/process_env.py", "core/git_boundary.py"}
SPAWN_FUNCS = {"run", "Popen", "check_output", "check_call", "call", "getoutput", "getstatusoutput"}
ASYNC_FUNCS = {"create_subprocess_exec", "create_subprocess_shell"}
OS_FUNCS = {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
            "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "posix_spawn",
            "posix_spawnp"}
BOUNDARY_CALLS = ("run_git", "git_invocation", "dirty_paths", "export_tree")
# (file, function) -> why the argv is not an AIOS-owned Git invocation.
DYNAMIC_ARGV = {
    ("adapters/bounded_process.py", "run_bounded"): "generic runner; callers pass fixed non-Git tools / providers",
    # PROC-TREE-01: AgentRepairWorker.test no longer launches; its allowlisted argv is exec'd by the
    # sandbox init (core.worker_containment), so the classification moves with the launch.
    ("core/_worker_containment_init.py", "_init_main"): "repository test commands (worker sandbox init) "
                                                       "under the untrusted profile",
    ("core/worker_containment.py", "_install_id_maps"): "newuidmap/newgidmap at fixed system paths "
                                                        "(worker identity), never Git",
    ("core/trusted_test_evidence.py", "run_pytest_with_oracle"): "sudo/env -i pytest launcher",
    ("scripts/run_workload_adapter.py", "main"): "external workload adapter (untrusted profile)",
}


def _is_git_word(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        word = node.value.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
        return word in ("git", "git.exe") or node.value.strip().startswith("git ")
    return False


def _functions(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _owner(funcs, node, tree):
    best = tree
    for f in funcs:
        if any(c is node for c in ast.walk(f)) and (best is tree or f.lineno > best.lineno):
            best = f
    return best


def _assigned(owner, name):
    return [a.value for a in ast.walk(owner) if isinstance(a, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == name for t in a.targets)]


def _bound_invocation(owner, name):
    return [item.context_expr for w in ast.walk(owner) if isinstance(w, (ast.With, ast.AsyncWith))
            for item in w.items if isinstance(item.optional_vars, ast.Name) and item.optional_vars.id == name
            and isinstance(item.context_expr, ast.Call)
            and ast.unparse(item.context_expr.func).split(".")[-1] == "git_invocation"]


def _argv_heads(argv, owner):
    if isinstance(argv, (ast.List, ast.Tuple)):
        if not argv.elts:
            return set()
        return None if isinstance(argv.elts[0], ast.Starred) else {argv.elts[0]}
    if isinstance(argv, ast.Constant):
        return {argv}
    if isinstance(argv, ast.Call) and ast.unparse(argv.func) in ("list", "tuple") and argv.args:
        return _argv_heads(argv.args[0], owner)
    if isinstance(argv, ast.Name):
        values = _assigned(owner, argv.id)
        if not values:
            return None
        heads = set()
        for v in values:
            h = _argv_heads(v, owner)
            if h is None:
                return None
            heads |= h
        return heads
    return None


def _caller_literal(call):
    return next((kw.value.value for kw in call.keywords if kw.arg == "caller"
                 and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)), None)


def _check_boundary_call(rel, call, problems):
    name = ast.unparse(call.func).split(".")[-1]
    caller = _caller_literal(call)
    if caller not in CALLERS or not CALLERS[caller].git:
        problems.append(f"{rel}:{call.lineno}: {name}() without a registered Git caller ({caller!r})")
    if name in ("run_git", "git_invocation") and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)) \
            and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in call.args[0].elts):
        try:
            validate_git_args([e.value for e in call.args[0].elts])
        except pe.EnvironmentPolicyError as exc:
            problems.append(f"{rel}:{call.lineno}: grammar refuses {name}() arguments: {exc}")


def classify():
    boundary, dynamic, other, problems = [], [], [], []
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if "__pycache__" in rel or rel in BOUNDARY_MODULES:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            funcs = _functions(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if ast.unparse(node.func).split(".")[-1] in BOUNDARY_CALLS:
                    boundary.append(f"{rel}:{node.lineno}")
                    _check_boundary_call(rel, node, problems)
                    continue
                if not isinstance(node.func, ast.Attribute):
                    continue
                base, attr = ast.unparse(node.func.value), node.func.attr
                if not ((base == "subprocess" and attr in SPAWN_FUNCS) or attr in ASYNC_FUNCS
                        or (base == "os" and attr in OS_FUNCS)):
                    continue
                owner = _owner(funcs, node, tree)
                func = getattr(owner, "name", "<module>")
                where = f"{rel}:{node.lineno}"
                argv = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
                env = next((k.value for k in node.keywords if k.arg == "env"), None)
                if isinstance(argv, ast.Attribute) and argv.attr == "argv" and isinstance(argv.value, ast.Name) \
                        and _bound_invocation(owner, argv.value.id):
                    if not (isinstance(env, ast.Attribute) and env.attr == "env"
                            and isinstance(env.value, ast.Name) and env.value.id == argv.value.id):
                        problems.append(f"{where}: git_invocation argv launched without its env")
                    if any(k.arg == "shell" and not (isinstance(k.value, ast.Constant) and k.value.value is False)
                           for k in node.keywords):
                        problems.append(f"{where}: Git through a shell")
                    continue
                heads = _argv_heads(argv, owner) if argv is not None else None
                if heads is None:
                    if DYNAMIC_ARGV.get((rel, func)):
                        dynamic.append(where)
                    else:
                        problems.append(f"{where} ({func}): program not statically resolvable and not classified")
                    continue
                if any(_is_git_word(h) for h in heads) or any(isinstance(h, ast.Name) and h.id == "git" for h in heads):
                    problems.append(f"{where}: direct Git launch (use run_git / git_invocation)")
                else:
                    other.append(where)
    return boundary, dynamic, other, problems


def test_every_git_invocation_uses_the_hardened_boundary():
    boundary, dynamic, other, problems = classify()
    assert not problems, problems
    # v4 inventory: 14 boundary call sites in 10 files (the 15 v2 Git launches; base-tree export now one call).
    assert len(boundary) >= 14, f"expected the known Git boundary call sites, found {boundary}"


def test_shell_and_os_level_launches_are_absent():
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for bad in ("os.system(", "os.popen(", "create_subprocess_shell(", "subprocess.getoutput(",
                        "subprocess.getstatusoutput("):
                assert bad not in text, f"{path}: {bad}"


# --- the detector itself catches regressions -------------------------------------------------------

OK_INVOCATION = ('with git_invocation(["status"], caller="scripts.ci_repair.git") as inv:\n'
                 '        subprocess.run(inv.argv, cwd=inv.cwd, env=inv.env)')


@pytest.mark.parametrize("snippet,expect", [
    ('subprocess.run(["git", "status"], env=child_process_environment(caller="scripts.ci_repair.git"))', "direct Git"),
    ('subprocess.run(["git", "status"])', "direct Git"),
    ('subprocess.check_output(("git", "diff"), env=os.environ.copy())', "direct Git"),
    ('subprocess.Popen(["/usr/bin/git", "log"], env=git_environment(caller="scripts.ci_repair.git"))', "direct Git"),
    ('cmd = ["git", "diff"]\n    subprocess.run(cmd, env={"PATH": "/bin"})', "direct Git"),
    ('asyncio.create_subprocess_exec("git", "status")', "direct Git"),
    ('subprocess.run(argv, env=child_process_environment())', "not statically resolvable"),
    (OK_INVOCATION, None),
    (OK_INVOCATION.replace("scripts.ci_repair.git", "adapters.kicad.cli"), "registered Git caller"),
    (OK_INVOCATION.replace('["status"]', '["-C", "/tmp", "status"]'), "grammar"),
    (OK_INVOCATION.replace("env=inv.env", "env=os.environ.copy()"), "without its env"),
    (OK_INVOCATION.replace("env=inv.env)", "env=inv.env, shell=True)"), "shell"),
    ('run_git(["--git-dir=/x", "status"], caller="scripts.ci_repair.git")', "grammar"),
    ('run_git(["status"], caller="nope")', "registered Git caller"),
    ('run_git(["diff", "--ext", "x"], caller="scripts.ci_repair.git")', "grammar"),
])
def test_detector_flags_new_bypasses(tmp_path, monkeypatch, snippet, expect):
    pkg = tmp_path / "scripts"
    pkg.mkdir()
    (pkg / "new_tool.py").write_text("import asyncio, os, subprocess\n\ndef f():\n    " + snippet + "\n")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    _, _, _, problems = classify()
    if expect is None:
        assert not problems, problems
    else:
        assert any(expect in p for p in problems), (expect, problems)
