"""Every AIOS-owned Git invocation goes through the hardened Git boundary.

Static AST check over production code: a process launch whose program is ``git`` must take its
environment from ``git_environment(...)`` (or be ``run_git``), with a registered Git caller, and
must not pass Git options that re-introduce configuration. A launch whose program cannot be
resolved statically must be listed in DYNAMIC_ARGV with the reason it is not an AIOS Git call;
anything else fails (unknown call sites fail closed).
"""
import ast
import sys
from pathlib import Path

import pytest

from core.process_env import CALLERS, git_forbidden_args

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("adapters", "core", "scripts", "research", "cli")
POLICY_MODULE = "core/process_env.py"
SPAWN_FUNCS = {"run", "Popen", "check_output", "check_call", "call", "getoutput", "getstatusoutput"}
ASYNC_FUNCS = {"create_subprocess_exec", "create_subprocess_shell"}
OS_FUNCS = {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
            "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "posix_spawn",
            "posix_spawnp"}
# (file, function) -> why the argv is not an AIOS-owned Git invocation.
DYNAMIC_ARGV = {
    ("adapters/bounded_process.py", "run_bounded"): "generic runner; callers pass fixed non-Git tools / providers",
    ("core/agent_repair_worker.py", "test"): "repository test commands under the untrusted profile",
    ("core/trusted_test_evidence.py", "run_pytest_with_oracle"): "sudo/env -i pytest launcher",
    ("scripts/run_3_workload_conformance.py", "run_one"): "python run_workload_adapter.py",
    ("scripts/run_workload_adapter.py", "main"): "external workload adapter (untrusted profile)",
    ("scripts/test_audit_gate.py", "git_files"): None,  # resolved: cmd = ["git", ...] (see below)
}


def _is_git_word(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        word = node.value.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
        return word in ("git", "git.exe") or node.value.strip().startswith("git ")
    return False


class Site:
    def __init__(self, rel, call, func):
        self.rel, self.call, self.func = rel, call, func
        self.where = f"{rel}:{call.lineno}"


def _functions(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _owner(funcs, node, tree):
    best = tree
    for f in funcs:
        if any(c is node for c in ast.walk(f)):
            if best is tree or f.lineno > best.lineno:
                best = f
    return best


def _assigned(owner, name):
    return [a.value for a in ast.walk(owner) if isinstance(a, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == name for t in a.targets)]


def _argv_heads(argv, owner):
    """Possible program words for an argv expression; None means unresolvable."""
    if isinstance(argv, (ast.List, ast.Tuple)):
        if not argv.elts:
            return set()
        head = argv.elts[0]
        if isinstance(head, ast.Starred):
            return None
        return {head}
    if isinstance(argv, ast.Constant):  # shell string / single program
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


def _argv_elements(argv, owner):
    if isinstance(argv, (ast.List, ast.Tuple)):
        return list(argv.elts)
    if isinstance(argv, ast.Name):
        return [e for v in _assigned(owner, argv.id) for e in _argv_elements(v, owner)]
    return []


def _sites():
    sites = []
    for top in SCANNED:
        for path in sorted((ROOT / top).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if "__pycache__" in rel or rel == POLICY_MODULE:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            funcs = _functions(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                base = ast.unparse(node.func.value)
                attr = node.func.attr
                if (base == "subprocess" and attr in SPAWN_FUNCS) or attr in ASYNC_FUNCS \
                        or (base == "os" and attr in OS_FUNCS):
                    sites.append(Site(rel, node, _owner(funcs, node, tree)))
    return sites


def _env_is_git_boundary(site):
    env = next((kw.value for kw in site.call.keywords if kw.arg == "env"), None)
    if env is None:
        return False, None
    candidates = [env] if isinstance(env, ast.Call) else (
        _assigned(site.func, env.id) if isinstance(env, ast.Name) else [])
    callers = set()
    for c in candidates:
        if not (isinstance(c, ast.Call) and ast.unparse(c.func).split(".")[-1] == "git_environment"):
            return False, None
        lit = next((kw.value.value for kw in c.keywords if kw.arg == "caller"
                    and isinstance(kw.value, ast.Constant)), None)
        callers.add(lit)
    return bool(candidates), callers


def classify():
    git, dynamic, other, problems = [], [], [], []
    for site in _sites():
        argv = site.call.args[0] if site.call.args else next(
            (kw.value for kw in site.call.keywords if kw.arg == "args"), None)
        func = getattr(site.func, "name", "<module>")
        heads = _argv_heads(argv, site.func) if argv is not None else None
        if heads is None:
            if (site.rel, func) in DYNAMIC_ARGV and DYNAMIC_ARGV[(site.rel, func)]:
                dynamic.append(site)
            else:
                problems.append(f"{site.where} ({func}): program not statically resolvable and not classified")
            continue
        if any(_is_git_word(h) for h in heads) or any(isinstance(h, ast.Name) and h.id == "git" for h in heads):
            git.append(site)
            ok, callers = _env_is_git_boundary(site)
            if not ok:
                problems.append(f"{site.where}: Git launched without git_environment()")
            elif not callers or None in callers or not all(c in CALLERS and CALLERS[c].git for c in callers):
                problems.append(f"{site.where}: git_environment() without a registered Git caller {callers}")
            words = [e.value for e in _argv_elements(argv, site.func)
                     if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if git_forbidden_args(words):
                problems.append(f"{site.where}: Git option(s) {git_forbidden_args(words)} override the policy")
            if any(kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False)
                   for kw in site.call.keywords):
                problems.append(f"{site.where}: Git through a shell")
        else:
            other.append(site)
    return git, dynamic, other, problems


def test_every_git_invocation_uses_the_hardened_boundary():
    git, dynamic, other, problems = classify()
    assert not problems, problems
    assert len(git) >= 15, f"expected the known Git call sites, found {[s.where for s in git]}"


def test_shell_and_os_level_launches_are_absent():
    for site in _sites():
        name = ast.unparse(site.call.func)
        assert not name.startswith("os."), f"{site.where}: {name}"
        assert name.split(".")[-1] not in ("getoutput", "getstatusoutput", "create_subprocess_shell"), site.where


# --- the detector itself catches regressions -------------------------------------------------------

@pytest.mark.parametrize("snippet,expect", [
    ('subprocess.run(["git", "status"], env=child_process_environment(caller="scripts.ci_repair.git"))', "without"),
    ('subprocess.run(["git", "status"])', "without"),
    ('subprocess.check_output(("git", "diff"), env=os.environ.copy())', "without"),
    ('subprocess.Popen(["/usr/bin/git", "log"], env=git_environment(caller="scripts.ci_repair.git"))', None),
    ('subprocess.run(["git", "status"], env=git_environment(caller="adapters.kicad.cli"))', "registered Git caller"),
    ('subprocess.run(["git", "-c", "core.fsmonitor=x", "status"], env=git_environment(caller="scripts.ci_repair.git"))',
     "override"),
    ('cmd = ["git", "diff"]\n    subprocess.run(cmd, env={"PATH": "/bin"})', "without"),
    ('asyncio.create_subprocess_exec("git", "status")', "without"),
    ('subprocess.run(argv, env=child_process_environment())', "not statically resolvable"),
    ('subprocess.run(["git", "status"], env=git_environment(caller="scripts.ci_repair.git"), shell=True)', "shell"),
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
