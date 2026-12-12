"""Static, execution-free derivation of pytest parametrized case ids (F7-03).

The verifier must account for every runtime test node, including each parametrized
case, from the trusted base commit alone. Importing or executing base test code to
collect it would make the inventory depend on the interpreter, installed packages,
environment variables and platform, so this module derives case ids from ``ast`` only
and only for the subset of constructs whose pytest id is fully determined by source:

* ``@pytest.mark.parametrize`` (also stacked) with literal argnames, literal argvalues
  (lists/tuples/dicts/sets, ``sorted``/``list``/``tuple`` of them, ``range`` of int
  literals, ``pytest.param``), literal ``ids`` and names bound exactly once at module
  level to such literals;
* value ids that pytest derives from the value type: ``str``/``bytes`` (ASCII-escaped),
  ``int``/``float``/``bool``/``None``/``complex`` (``str()``), module-level ``def``/``class``
  and ``lambda`` (``__name__``), container displays (``<argname><index>``).

Everything else -- values computed at import time, attribute references, f-strings,
unknown decorators, class-level or ``pytestmark`` parametrization, fixture ``params``,
duplicate ids (pytest's disambiguation is version-specific), empty strings, pytest
configuration that can change id generation -- yields ``UNKNOWN`` with a reason. It is
never guessed. The derivation is cross-checked against real ``pytest --collect-only``
by the test-suite; that runtime collection is a cross-check, not a trust source.
"""
from __future__ import annotations

import ast
import math

CASE_ALGORITHM = "aios.static-pytest-case-ids/v1"
STATIC_VERIFIED = "STATIC_VERIFIED"
UNKNOWN = "UNKNOWN"
NOT_COLLECTED_SHADOWED = "NOT_COLLECTED_SHADOWED"
MAX_STR = 4096
MAX_CASES_PER_TEST = 4096
_NON_PRINTABLE = {i: f"\\x{i:02x}" for i in range(128) if i not in range(32, 127)}
_CONTAINER_BUILTINS = frozenset({"dict", "list", "tuple", "set", "frozenset"})


LONG_STR_ID_LIMIT = 100  # pytest 9.2 parametrize_long_str_id_strategy threshold


class CaseUnknown(Exception):
    """The pytest id of a case cannot be derived from source alone."""


class _Opaque:
    """A value computed at import time: its type, hence its pytest id, is unknown statically."""


class _Container:
    """A value known to be a container (its id is ``<argname><index>`` whatever its content)."""


class _Named:
    def __init__(self, name):
        self.name = name


class _Param:
    def __init__(self, values, pid):
        self.values, self.id = values, pid


def ascii_escaped(val) -> str:
    """pytest's id escaping (``_pytest.compat.ascii_escaped``)."""
    ret = val.decode("ascii", "backslashreplace") if isinstance(val, bytes) else \
        val.encode("unicode_escape").decode("ascii")
    return ret.translate(_NON_PRINTABLE)


def _is_pytest_attr(node, *chain) -> bool:
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return isinstance(node, ast.Name) and node.id == "pytest" and tuple(reversed(names)) == chain


def module_bindings(tree) -> tuple[dict, set]:
    """(name -> value node, all names bound at module level). A name resolves only if it is bound
    exactly once at module level by a plain assignment/def/class and never otherwise touched there."""
    counts, values, poisoned = {}, {}, set()

    def bind(name, value):
        counts[name] = counts.get(name, 0) + 1
        values[name] = value

    star = False
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    bind(t.id, node.value)
                elif isinstance(t, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)) \
                        and len(t.elts) == len(node.value.elts) and len(node.targets) == 1 \
                        and all(isinstance(e, ast.Name) for e in t.elts) \
                        and not any(isinstance(e, ast.Starred) for e in node.value.elts):
                    for e, v in zip(t.elts, node.value.elts):  # A, B = x, y
                        bind(e.id, v)
                else:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name):
                            poisoned.add(n.id)
                            counts[n.id] = counts.get(n.id, 0) + 1
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            bind(node.target.id, node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            poisoned.add(node.target.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bind(node.name, node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if a.name == "*":
                    star = True
                else:
                    bind((a.asname or a.name).split(".")[0], node)
        else:
            # any other module-level statement may rebind or mutate names (X.append(..), X[k]=.., for X in ..)
            for n in ast.walk(node):
                if isinstance(n, ast.Name):
                    poisoned.add(n.id)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            poisoned.update(node.names)
        # a mutating method call or subscript/attribute store on a module name anywhere at import time
        # (decorator arguments, class bodies) is covered by the rule below for module-level statements;
        # inside functions it only runs when called.
    if star:
        poisoned.update(values)  # ``from x import *`` may rebind anything
    resolvable = {k: v for k, v in values.items() if counts.get(k) == 1 and k not in poisoned}
    return resolvable, set(counts) | poisoned | ({"*"} if star else set())


_READ_BUILTINS = frozenset({"len", "sorted", "list", "tuple", "set", "frozenset", "enumerate", "zip", "reversed",
                            "iter", "any", "all", "min", "max", "sum", "repr", "str", "isinstance", "dict"})
_READ_METHODS = frozenset({"items", "keys", "values", "get", "copy", "index", "count"})
_READ_QUALIFIED = frozenset({("copy", "deepcopy"), ("json", "dumps")})


def _in_parametrize_args(node, parents) -> bool:
    """node reaches a ``pytest.mark.parametrize(...)`` argument only through literal displays,
    ``pytest.param`` and read-only builtins: pytest reads it at collection; nothing else does."""
    cur, par = node, parents.get(node)
    while par is not None:
        if isinstance(par, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Starred)) or \
                (isinstance(par, ast.BinOp) and isinstance(par.op, ast.Add)):
            pass
        elif isinstance(par, ast.keyword):
            pass
        elif isinstance(par, ast.Call):
            if _is_pytest_attr(par.func, "mark", "parametrize"):
                return cur is not par.func
            if _is_pytest_attr(par.func, "param") or \
                    (isinstance(par.func, ast.Name) and par.func.id in ("sorted", "list", "tuple", "range")):
                if cur is par.func:
                    return False
            else:
                return False
        else:
            return False
        cur, par = par, parents.get(par)
    return False


def reference_uses(tree) -> dict:
    """name -> {"mutated", "element_read"} over EVERY reference in the file (function bodies included,
    which over-approximates what runs at import time).

    References inside a parametrize argument are reads by pytest and ignored. Otherwise ``mutated``:
    the bound object may change or escape (stored/deleted through, non-read-only method called,
    passed to anything but a known read-only builtin, aliased, returned, put in a container);
    ``element_read``: its elements/attributes are read and may be aliased."""
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    uses: dict = {}

    def mark(name, key):
        uses.setdefault(name, {"mutated": False, "element_read": False})[key] = True

    for node in ast.walk(tree):
        if not isinstance(node, ast.Name) or isinstance(node.ctx, (ast.Store, ast.Del)):
            continue
        if _in_parametrize_args(node, parents):
            continue
        name, cur, par = node.id, node, parents.get(node)
        stored, depth = False, 0
        while isinstance(par, (ast.Attribute, ast.Subscript)) and par.value is cur:
            depth += 1
            if isinstance(par.ctx, (ast.Store, ast.Del)):
                stored = True
                break
            cur, par = par, parents.get(par)
        if stored:
            # X[k] = v / del X[k] / X.a = v change X itself; deeper stores change an element of X
            mark(name, "mutated" if depth == 1 else "element_read")
            continue
        if cur is not node:  # X[..] / X.attr chain consumed by par
            if isinstance(cur, ast.Attribute) and isinstance(par, ast.Call) and par.func is cur:
                if cur.value is not node or cur.attr in _READ_METHODS:
                    mark(name, "element_read")  # a method of an element changes at most that element
                else:
                    mark(name, "mutated")
            else:
                mark(name, "element_read")
            continue
        if isinstance(par, ast.Call) and node in par.args:
            f = par.func
            if (isinstance(f, ast.Name) and f.id in _READ_BUILTINS) or \
                    (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                     and (f.value.id, f.attr) in _READ_QUALIFIED):
                mark(name, "element_read")
            else:
                mark(name, "mutated")
            continue
        if isinstance(par, ast.Call) and par.func is node:
            continue  # calling a name does not change what it is bound to
        if isinstance(par, ast.BinOp) and isinstance(par.op, ast.Add):
            mark(name, "element_read")  # X + Y builds a new object; X is only read
            continue
        if isinstance(par, (ast.comprehension, ast.For, ast.AsyncFor)) and par.iter is node:
            mark(name, "element_read")
            continue
        if isinstance(par, ast.Compare) and node in par.comparators \
                and all(isinstance(o, (ast.In, ast.NotIn)) for o in par.ops):
            continue
        if isinstance(par, (ast.Compare, ast.Expr, ast.Assert, ast.If, ast.IfExp, ast.BoolOp, ast.UnaryOp)) \
                or (isinstance(par, ast.FormattedValue)):
            continue
        mark(name, "mutated")
    return uses


class _Ctx:
    def __init__(self, tree):
        self.binds, self.bound = module_bindings(tree)
        self.uses = reference_uses(tree)


def _immutable(v) -> bool:
    if v is None or isinstance(v, (str, bytes, bool, int, float, complex)):
        return True
    if isinstance(v, tuple):
        return all(_immutable(x) for x in v)
    return False


def _check_name_value(name, value, ctx):
    """A mutable value bound to a name is usable only if nothing can change what pytest will see."""
    if _immutable(value):
        return value
    u = ctx.uses.get(name, {"mutated": False, "element_read": False})
    if isinstance(value, dict):  # only the keys (immutable str/int) are ever used
        if u["mutated"]:
            raise CaseUnknown(f"module-level dict {name} may be mutated or escape")
        return value
    if isinstance(value, (list, tuple)):
        if (u["mutated"] or u["element_read"]) and not all(_immutable(x) for x in value):
            raise CaseUnknown(f"{name} holds mutable elements and is used outside parametrize")
        if isinstance(value, list) and u["mutated"]:
            raise CaseUnknown(f"module-level list {name} may be mutated or escape")
        return value
    if isinstance(value, _Named):
        if u["mutated"]:
            raise CaseUnknown(f"{name} may be modified or wrapped")
        return value
    return value


def _resolve(node, ctx, depth=0):
    if depth > 16:
        raise CaseUnknown("literal resolution too deep")
    if isinstance(node, ast.Name):
        if node.id not in ctx.binds:
            raise CaseUnknown(f"name {node.id} is not bound exactly once at module level")
        target = ctx.binds[node.id]
        if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if target.decorator_list or getattr(target, "keywords", None):
                return _Opaque()  # a decorator/metaclass may return an object with another __name__
            return _check_name_value(node.id, _Named(target.name), ctx)
        if isinstance(target, (ast.Import, ast.ImportFrom)) or target is None:
            return _Opaque()
        return _check_name_value(node.id, _resolve(target, ctx, depth + 1), ctx)
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, (str, bytes)) and len(v) > MAX_STR:
            raise CaseUnknown("literal too large")
        if v is Ellipsis:
            return _Opaque()
        return v
    if isinstance(node, (ast.List, ast.Tuple)):
        if any(isinstance(e, ast.Starred) for e in node.elts):
            return _Container()
        items = [_resolve(e, ctx, depth + 1) for e in node.elts]
        return tuple(items) if isinstance(node, ast.Tuple) else items
    if isinstance(node, ast.Set):
        return _Container()  # iteration order of a set is not stable; only usable as an opaque container
    if isinstance(node, ast.Dict):
        if any(k is None for k in node.keys):
            return _Container()
        try:
            keys = [_resolve(k, ctx, depth + 1) for k in node.keys]
        except CaseUnknown:
            return _Container()
        if all(isinstance(k, (str, int)) and not isinstance(k, bool) for k in keys) and len(set(keys)) == len(keys):
            return {k: _Opaque() for k in keys}  # only the keys are ever used for iteration
        return _Container()
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
        return _Container()
    if isinstance(node, ast.Lambda):
        return _Named("<lambda>")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        v = _resolve(node.operand, ctx, depth + 1)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return -v if isinstance(node.op, ast.USub) else +v
        return _Opaque()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
        a, b = _resolve(node.left, ctx, depth + 1), _resolve(node.right, ctx, depth + 1)
        if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b)):
            out = a - b
            if isinstance(out, float) and not math.isfinite(out) or abs(out) >= 2 ** 62:
                return _Opaque()
            return out
        return _Opaque()
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
        a, b = _resolve(node.left, ctx, depth + 1), _resolve(node.right, ctx, depth + 1)
        if isinstance(node.op, ast.Mult) and isinstance(a, int) and isinstance(b, (str, bytes)):
            a, b = b, a
        if isinstance(node.op, ast.Mult) and isinstance(a, (str, bytes)) and isinstance(b, int) \
                and not isinstance(b, bool) and 0 <= len(a) * b <= MAX_STR:
            return a * b
        if isinstance(node.op, ast.Add) and type(a) is type(b) and isinstance(a, (str, bytes)) \
                and len(a) + len(b) <= MAX_STR:
            return a + b
        if isinstance(node.op, ast.Add) and type(a) is type(b) and isinstance(a, (list, tuple)) \
                and len(a) + len(b) <= MAX_CASES_PER_TEST:
            return a + b
        if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b)) \
                and abs(a) < 2 ** 62 and abs(b) < 2 ** 62:
            out = a + b if isinstance(node.op, ast.Add) else a * b  # IEEE-754: same result at runtime
            if (isinstance(out, float) and not math.isfinite(out)) or abs(out) >= 2 ** 62:
                return _Opaque()
            return out
        return _Opaque()
    if isinstance(node, ast.Call):
        return _resolve_call(node, ctx, depth)
    return _Opaque()


def _builtin(name, ctx):
    return name not in ctx.bound and "*" not in ctx.bound


def _resolve_call(node, ctx, depth):
    f = node.func
    if _is_pytest_attr(f, "param"):
        values = tuple(_resolve(a, ctx, depth + 1) for a in node.args)
        pid = None
        for kw in node.keywords:
            if kw.arg == "id":
                pid = _resolve(kw.value, ctx, depth + 1)
                if pid is not None and not isinstance(pid, str):
                    raise CaseUnknown("pytest.param id is not a literal string")
            elif kw.arg != "marks":
                raise CaseUnknown(f"pytest.param keyword {kw.arg!r}")
        return _Param(values, pid)
    if isinstance(f, ast.Name) and _builtin(f.id, ctx):
        if f.id in ("sorted", "list", "tuple") and len(node.args) == 1 and not node.keywords:
            inner = _resolve(node.args[0], ctx, depth + 1)
            if isinstance(inner, dict):
                inner = list(inner)
            if isinstance(inner, tuple):
                inner = list(inner)
            if isinstance(inner, list) and not any(isinstance(x, (_Opaque, _Container, _Named, _Param)) for x in inner):
                try:
                    return sorted(inner) if f.id == "sorted" else list(inner)
                except TypeError as exc:
                    raise CaseUnknown("sorted() of mixed literal types") from exc
            if f.id in ("list", "tuple") and isinstance(inner, list):
                return list(inner)
            return _Container() if f.id != "sorted" else _Opaque()
        if f.id == "range" and 1 <= len(node.args) <= 3 and not node.keywords:
            args = [_resolve(a, ctx, depth + 1) for a in node.args]
            if all(isinstance(a, int) and not isinstance(a, bool) for a in args):
                r = range(*args)
                if len(r) > MAX_CASES_PER_TEST:
                    raise CaseUnknown("range too large")
                return list(r)
            return _Opaque()
        if f.id == "float" and len(node.args) == 1 and not node.keywords:
            a = _resolve(node.args[0], ctx, depth + 1)
            if isinstance(a, str) and a.strip().lower() in ("nan", "inf", "+inf", "-inf", "infinity", "-infinity"):
                return float(a)
            if isinstance(a, (int, float)) and not isinstance(a, bool):
                return float(a)
            return _Opaque()
        if f.id in _CONTAINER_BUILTINS:
            return _Container()
    return _Opaque()


def _value_id(value, argname, idx) -> str:
    if isinstance(value, _Opaque):
        raise CaseUnknown(f"value {argname}[{idx}] is computed at import time; its pytest id depends on runtime")
    if isinstance(value, _Param):
        raise CaseUnknown("nested pytest.param")
    if isinstance(value, (str, bytes)):
        # pytest >= 9.2 gives str/bytes values over 100 chars an id chosen by the
        # ``parametrize_long_str_id_strategy`` ini option (argname+index, sha256, the full value or an error);
        # older pytest always uses the full value. Which one applies depends on the installed pytest, not on
        # the tree, so such an id cannot be derived statically.
        if len(value) > LONG_STR_ID_LIMIT:
            raise CaseUnknown(f"value {argname}[{idx}] is a string over {LONG_STR_ID_LIMIT} chars; "
                              "its pytest id depends on the pytest version and configuration")
        out = ascii_escaped(value)
        if out == "":
            raise CaseUnknown(f"empty string id for {argname}[{idx}]")
        return out
    if value is None or isinstance(value, (bool, int, float, complex)):
        return str(value)
    if isinstance(value, _Named):
        return value.name
    if isinstance(value, (_Container, list, tuple, dict)):
        return f"{argname}{idx}"
    raise CaseUnknown(f"unsupported value type for {argname}[{idx}]")


def _safe_explicit(i) -> bool:
    return isinstance(i, str) and i != "" and i.isascii() and i.isprintable()


def parametrize_ids(call, ctx) -> list[str]:
    if not isinstance(call, ast.Call) or not call.args:
        raise CaseUnknown("parametrize without arguments")
    kws = {}
    for k in call.keywords:
        if k.arg is None:
            raise CaseUnknown("parametrize **kwargs")
        kws[k.arg] = k.value
    args = list(call.args)
    if len(args) == 1 and "argvalues" in kws:
        args.append(kws.pop("argvalues"))
    if len(args) != 2:
        raise CaseUnknown("unexpected parametrize signature")
    extra = set(kws) - {"ids", "indirect", "scope"}
    if extra:
        raise CaseUnknown(f"parametrize keywords {sorted(extra)}")
    names = _resolve(args[0], ctx)
    if isinstance(names, tuple):
        names = list(names)
    if isinstance(names, str):
        names = [n.strip() for n in names.split(",") if n.strip()]
    if not isinstance(names, list) or not names or not all(isinstance(n, str) and n.isidentifier() for n in names) \
            or len(set(names)) != len(names):
        raise CaseUnknown("argnames are not literal identifiers")
    values = _resolve(args[1], ctx)
    if isinstance(values, (dict, tuple)):
        values = list(values)
    if not isinstance(values, list):
        raise CaseUnknown("argvalues is not a literal sequence")
    if not values:
        raise CaseUnknown("empty argvalues (pytest emits a version-specific skip node)")
    if len(values) > MAX_CASES_PER_TEST:
        raise CaseUnknown("too many argvalues")
    explicit = None
    if "ids" in kws:
        explicit = _resolve(kws["ids"], ctx)
        if isinstance(explicit, tuple):
            explicit = list(explicit)
        if not isinstance(explicit, list) or len(explicit) != len(values) \
                or not all(i is None or _safe_explicit(i) for i in explicit):
            raise CaseUnknown("ids is not a literal list of printable ASCII strings matching argvalues")
    out = []
    for idx, v in enumerate(values):
        pid = None
        if isinstance(v, _Param):
            pid, v = v.id, v.values
            if len(names) == 1:
                if len(v) != 1:
                    raise CaseUnknown("pytest.param arity does not match argnames")
                v = v[0]
        if explicit is not None and explicit[idx] is not None:
            pid = explicit[idx]
        if pid is not None:
            if not _safe_explicit(pid):
                raise CaseUnknown("explicit id is not printable ASCII")
            out.append(pid)
            continue
        if len(names) == 1:
            out.append(_value_id(v, names[0], idx))
        else:
            if not isinstance(v, (list, tuple)) or len(v) != len(names):
                raise CaseUnknown("argvalues entry arity does not match argnames")
            out.append("-".join(_value_id(x, n, idx) for x, n in zip(v, names)))
    if len(set(out)) != len(out):
        raise CaseUnknown("duplicate parameter ids (pytest's disambiguation is version-specific)")
    return out


def _decorator_kind(dec, ctx, depth=0) -> str:
    """'param' for a parametrize call, 'mark' for any other ``pytest.mark.<name>``; else UNKNOWN."""
    if depth > 4:
        raise CaseUnknown("decorator alias chain too deep")
    target = dec.func if isinstance(dec, ast.Call) else dec
    if _is_pytest_attr(target, "mark", "parametrize"):
        if not isinstance(dec, ast.Call):
            raise CaseUnknown("bare parametrize mark")
        return "param"
    names, t = [], target
    while isinstance(t, ast.Attribute):
        names.append(t.attr)
        t = t.value
    if isinstance(t, ast.Name) and t.id == "pytest" and len(names) == 2 and names[1] == "mark":
        return "mark"
    if isinstance(dec, ast.Name) and dec.id in ctx.binds and isinstance(ctx.binds[dec.id], ast.expr):
        return _decorator_kind(ctx.binds[dec.id], ctx, depth + 1)
    raise CaseUnknown(f"decorator {ast.unparse(dec)[:60]!r} may change collection")


def _module_reason(tree, ctx):
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else \
            [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
        if any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in targets):
            value = node.value
            vals = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
            try:
                for v in vals:
                    if _decorator_kind(v, ctx) != "mark":
                        return "module pytestmark parametrizes"
            except CaseUnknown as exc:
                return f"module pytestmark: {exc}"
    if has_param_fixture(tree):
        return "a fixture with params is defined in this module"
    return None


def has_param_fixture(tree) -> bool:
    """Any ``fixture(..., params=...)`` call (decorator or not), whatever it is imported as."""
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and any(k.arg == "params" for k in n.keywords):
            f = n.func
            if (isinstance(f, ast.Attribute) and f.attr == "fixture") or (isinstance(f, ast.Name) and f.id == "fixture"):
                return True
        if isinstance(n, ast.Call) and any(k.arg is None for k in n.keywords):
            f = n.func
            if (isinstance(f, ast.Attribute) and f.attr == "fixture") or (isinstance(f, ast.Name) and f.id == "fixture"):
                return True
    return False


def static_test_cases(path: str, source: bytes, base_ids, *, scope_reason: str | None = None) -> dict:
    """{base_id: (status, reason, [case ids])} for every id in ``base_ids`` (from ``static_test_ids``).

    ``""`` is the case id of an unparametrized test. ``scope_reason`` (e.g. a parametrized fixture in a
    conftest above this file) makes every case of the file UNKNOWN."""
    tree = ast.parse(source, filename=path)
    ctx = _Ctx(tree)
    module_reason = scope_reason or _module_reason(tree, ctx)
    found = {}

    def add(tid, fn, class_chain):
        try:
            if module_reason:
                raise CaseUnknown(module_reason)
            for cls in class_chain:
                for cdec in cls.decorator_list:
                    if _decorator_kind(cdec, ctx) != "mark":
                        raise CaseUnknown("class-level parametrize")
            params = [d for d in fn.decorator_list if _decorator_kind(d, ctx) == "param"]
            if params and any(cls.bases for cls in class_chain):
                raise CaseUnknown("parametrize on a method of a class with bases (unittest semantics differ)")
            ids = [""]
            # pytest applies the decorator closest to the function first; its id comes first.
            for call in reversed(params):
                pid = parametrize_ids(call, ctx)
                ids = [p if base == "" else f"{base}-{p}" for base in ids for p in pid]
                if len(ids) > MAX_CASES_PER_TEST:
                    raise CaseUnknown("too many cases")
            if len(set(ids)) != len(ids):
                raise CaseUnknown("stacked parametrize produces duplicate ids")
            found[tid] = (STATIC_VERIFIED, None, ids)
        except CaseUnknown as exc:
            found[tid] = (UNKNOWN, str(exc), [])

    def walk(body, prefix, chain):
        for item in body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                add(f"{prefix}::{item.name}", item, chain)  # a later definition overwrites: pytest semantics
            elif isinstance(item, ast.ClassDef):
                walk(item.body, f"{prefix}::{item.name}", chain + [item])

    walk(tree.body, path, [])
    out = {}
    for tid in base_ids:
        if "[SHADOWED@" in tid:
            out[tid] = (NOT_COLLECTED_SHADOWED, None, [])
        elif tid in found:
            out[tid] = found[tid]
        else:
            out[tid] = (UNKNOWN, "test definition not located for case derivation", [])
    return out


def node_id(base_id: str, case_id: str) -> str:
    return base_id if case_id == "" else f"{base_id}[{case_id}]"


__all__ = ["CASE_ALGORITHM", "STATIC_VERIFIED", "UNKNOWN", "NOT_COLLECTED_SHADOWED", "CaseUnknown",
           "ascii_escaped", "has_param_fixture", "node_id", "parametrize_ids", "static_test_cases"]
