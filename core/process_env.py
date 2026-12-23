"""Default-deny environment policy for subprocess boundaries.

Every child process started by AIOS code receives an environment built here:
nothing is inherited from the parent unless the caller's registered policy names
it, so provider signing authority (KEY-01), deployment/retry credentials
(DEPLOY-SECRET-01), CI credentials (CI-CREDENTIAL-01) and any other secret a
parent, plugin or workflow happens to export never reach a child by default.

* A child environment is built for a *caller* (a registered call site). Each
  caller names one execution *profile* (``untrusted``, ``trusted_tool``,
  ``internal_test``), its purpose and lifecycle, the extra parent variables it
  may inherit and the keys it may supply explicitly.
* No caller -> the ``untrusted`` profile with nothing extra (least privilege,
  never inheritance). Unknown caller, unknown profile, a supplied key the policy
  does not approve, a credential-shaped key, or a supplied Git key that differs
  from the policy value all raise (fail closed).
* The parent ``os.environ`` and any supplied mapping are never mutated.
* Every child gets the Git hardening environment (system/global config off,
  repository helpers neutralised through command-scope config), so a Git child,
  nested or direct, does not pick up parent Git configuration or run fsmonitor /
  hooks. Git commands that AIOS itself runs go through :func:`run_git`, which
  additionally refuses a repository whose configuration names an external helper
  that cannot be neutralised (filter drivers, textconv, external diff, ...).

An environment policy is not process confidentiality: same-UID processes can
still read each other's memory and /proc, and a child can export anything it
holds to its own children. See the change report for residual risks.
"""
from __future__ import annotations

import os
import sys
import re
import subprocess
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from .parent_hardening import ensure_parent_environ_confidential, is_linux

__all__ = [
    "UNTRUSTED", "TRUSTED_TOOL", "INTERNAL_TEST", "PROFILES", "CallerPolicy", "CALLERS",
    "CREDENTIAL_GROUPS", "EnvironmentPolicyError", "UnknownCallerError", "UnknownProfileError",
    "UnapprovedEnvironmentError", "GitConfigRejected", "PUBLIC_MATERIAL", "child_process_environment",
    "is_credential_name", "git_hardening_environment", "git_config_findings", "git_environment",
    "git_forbidden_args", "run_git",
]

UNTRUSTED = "untrusted"          # may execute candidate/repository/workload-controlled code
TRUSTED_TOOL = "trusted_tool"    # fixed, runner-owned binary (git, ps, sudo, KiCad CLI, ...)
INTERNAL_TEST = "internal_test"  # AIOS running its own test suite or its own scripts


class EnvironmentPolicyError(PermissionError):
    """The child environment could not be built under the policy (fail closed)."""


class UnknownCallerError(EnvironmentPolicyError):
    pass


class UnknownProfileError(EnvironmentPolicyError):
    pass


class UnapprovedEnvironmentError(EnvironmentPolicyError):
    pass


class GitConfigRejected(EnvironmentPolicyError):
    pass


# --- Credential classification (defence in depth; the allowlist is the primary control) --------

_KEY_01 = frozenset({"AIOS_PROVIDER_SIGNING_KEYS", "AIOS_PROVIDER_KEYRING",
                     "AIOS_PROVIDER_ED25519_KEYRING", "AIOS_AUTHORITY_TRUSTED_KEYS",
                     "AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET",
                     "AIOS_TEST_RUNNER_ED25519_KEY_PATH"})
_DEPLOY_SECRET_01 = frozenset({"AIOS_RETRY_ISSUER_KEYRING", "TRY_PROVIDER_TOKEN",
                               "TRY_REPAIR_WORKER_URL", "TRY_DISPATCH_TOKEN"})
_CI_CREDENTIAL_01 = frozenset({"GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_PAT",
                               "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RUNTIME_URL",
                               "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL",
                               "ACTIONS_CACHE_URL", "ACTIONS_RESULTS_URL"})
_OTHER_SENSITIVE = frozenset({"DEEPSEEK_API_KEY", "AIOS_LEDGER_PRIVATE_KEY", "AIOS_LEDGER_APP_ID",
                              "SSH_AUTH_SOCK", "SSH_AGENT_PID"})
CREDENTIAL_GROUPS: Mapping[str, frozenset] = {
    "KEY-01": _KEY_01, "DEPLOY-SECRET-01": _DEPLOY_SECRET_01,
    "CI-CREDENTIAL-01": _CI_CREDENTIAL_01, "OTHER": _OTHER_SENSITIVE,
}
_NAMED_CREDENTIALS = frozenset().union(*CREDENTIAL_GROUPS.values())
_CREDENTIAL_PATTERN = re.compile(
    r"TOKEN|SECRET|PASSW|PRIVATE|KEYRING|SIGNING|CREDENTIAL|COOKIE|SESSION|AUTHORIZATION"
    r"|API_?KEY|(^|_)KEYS?(_|$)")
_CREDENTIAL_PREFIXES = ("ACTIONS_", "AWS_", "AZURE_", "GOOGLE_APPLICATION_", "SSH_AUTH")


# Public verification material whose names look credential-shaped. Only these exact names, only
# for callers that list them in ``public_inherit``, and only when the value validates as a public
# key registry. Never caller-supplied.
_ED25519_PUBLIC_REGISTRY = re.compile(r"ed25519:[0-9A-Za-z_.:\-]{1,128}")


def _validate_public_key_registry(name: str, value: str) -> None:
    import json
    try:
        data = json.loads(value)
    except ValueError as exc:
        raise UnapprovedEnvironmentError(f"{name} is not a JSON public-key registry") from exc
    if not isinstance(data, dict) or len(data) > 64 or not all(
            isinstance(k, str) and _ED25519_PUBLIC_REGISTRY.fullmatch(k)
            and isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for k, v in data.items()):
        raise UnapprovedEnvironmentError(f"{name} must map ed25519:<id> to 64-hex public keys")


PUBLIC_MATERIAL: Mapping[str, object] = {
    # Read by the pinned Harness Gateway CLI (gateway.py) to pin AIOS retry-permit signers.
    "AIOS_GATEWAY_RETRY_PUBLIC_KEYS": _validate_public_key_registry,
}


def _norm(name: str) -> str:
    return name.upper() if os.name == "nt" else name


def is_credential_name(name: str) -> bool:
    """True for a name that is, or looks like, credential material. Never approved for a child."""
    upper = name.upper()
    return (upper in _NAMED_CREDENTIALS or bool(_CREDENTIAL_PATTERN.search(upper))
            or upper.startswith(_CREDENTIAL_PREFIXES))


# --- Git hardening ------------------------------------------------------------------------------

# Command-scope configuration (GIT_CONFIG_COUNT/KEY/VALUE) overrides repository-local and included
# configuration for every Git process in the child's tree.
GIT_CONFIG_OVERRIDES: tuple[tuple[str, str], ...] = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", os.devnull),
    ("core.pager", "cat"),
    ("commit.gpgSign", "false"),
    ("tag.gpgSign", "false"),
    ("protocol.ext.allow", "never"),
    ("credential.helper", ""),  # an empty entry resets the helper list (documented Git behaviour)
)
_GIT_FORCED_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_NO_REPLACE_OBJECTS": "1",
}


def git_hardening_environment() -> dict[str, str]:
    env = dict(_GIT_FORCED_ENV)
    env["GIT_CONFIG_COUNT"] = str(len(GIT_CONFIG_OVERRIDES))
    for i, (key, value) in enumerate(GIT_CONFIG_OVERRIDES):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


# Repository/included configuration that makes Git run an external program, or redirects which
# tree/configuration Git uses, and that command-scope overrides cannot neutralise safely.
_GIT_REJECT_EXACT = frozenset({
    "core.sshcommand", "core.askpass", "core.gitproxy", "core.alternaterefscommand", "core.worktree",
    "core.editor", "sequence.editor", "diff.external", "diff.tool", "merge.tool", "gpg.program",
    "uploadpack.packobjectshook", "include.path",
})
_GIT_REJECT_PATTERNS = tuple(re.compile(p) for p in (
    r"^filter\..+\.(clean|smudge|process)$",
    r"^diff\..+\.(textconv|command)$",
    r"^merge\..+\.driver$",
    r"^(diff|merge)tool\..+\.(cmd|path)$",
    r"^gpg\..+\.program$",
    r"^credential\..+\.helper$",
    r"^remote\..+\.(uploadpack|receivepack|proxy)$",
    r"^includeif\..+\.path$",
))
_GIT_NEUTRALISED = frozenset(k.lower() for k, _ in GIT_CONFIG_OVERRIDES)
_GIT_SCOPES = frozenset({"system", "global", "local", "worktree", "command", "unknown"})


# --- Profiles and callers -----------------------------------------------------------------------

_OS_BASE = frozenset({"PATH", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TZ",
                      # Windows: a child cannot start / seed its RNG without these.
                      "SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC"})
_USER_CONTEXT = frozenset({"HOME", "USER", "LOGNAME", "USERNAME", "TMPDIR", "TEMP", "TMP",
                           "USERPROFILE", "APPDATA", "LOCALAPPDATA"})
PROFILES: Mapping[str, frozenset] = {
    UNTRUSTED: _OS_BASE,
    TRUSTED_TOOL: _OS_BASE | _USER_CONTEXT,
    INTERNAL_TEST: _OS_BASE | _USER_CONTEXT | {"PYTHONPATH", "CI"},
}
_SANDBOX_KEYS = frozenset({"HOME", "TMPDIR", "TEMP", "TMP", "CI", "PYTHONDONTWRITEBYTECODE"})
_TOOLCHAIN = frozenset({"JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "GRADLE_HOME"})


@dataclass(frozen=True)
class CallerPolicy:
    profile: str
    purpose: str
    lifecycle: str
    inherit: frozenset = field(default_factory=frozenset)  # extra parent variables copied if present
    accept: frozenset = field(default_factory=frozenset)   # keys only the caller supplies (no inheritance)
    git: bool = False  # a Git call site: its environment is only available through git_environment()
    public_inherit: frozenset = field(default_factory=frozenset)  # validated PUBLIC_MATERIAL names

    def __post_init__(self):
        if self.profile not in PROFILES:
            raise UnknownProfileError(f"unknown execution profile {self.profile!r}")
        if not self.purpose or not self.lifecycle:
            raise EnvironmentPolicyError("caller policy needs a purpose and a lifecycle")
        for name in set(self.inherit) | set(self.accept):
            if is_credential_name(name) or name.upper().startswith("GIT_"):
                raise EnvironmentPolicyError(f"caller policy may not approve {name!r}")
        for name in self.public_inherit:
            if name not in PUBLIC_MATERIAL:
                raise EnvironmentPolicyError(f"{name!r} is not registered public material")

    @property
    def inheritable(self) -> frozenset:
        return frozenset(_norm(k) for k in (PROFILES[self.profile] | self.inherit) - self.accept)

    @property
    def suppliable(self) -> frozenset:
        return frozenset(_norm(k) for k in PROFILES[self.profile] | self.inherit | self.accept)


def _c(profile, purpose, lifecycle="per-invocation", inherit=(), accept=(), git=False, public_inherit=()):
    return CallerPolicy(profile, purpose, lifecycle, frozenset(inherit), frozenset(accept), git,
                        frozenset(public_inherit))


def _g(purpose, lifecycle="per-invocation"):
    """A Git call site: trusted_tool profile, environment only via git_environment()/run_git()."""
    if not lifecycle:
        raise EnvironmentPolicyError("caller policy needs a lifecycle")
    return CallerPolicy(TRUSTED_TOOL, purpose, lifecycle, git=True)


_GIT = "fixed git argv on a checkout that may be candidate-patched"
CALLERS: Mapping[str, CallerPolicy] = {
    "default": _c(UNTRUSTED, "caller did not identify itself; least-privilege default"),
    # adapters/
    "adapters.bounded_process.ps_table": _c(TRUSTED_TOOL, "ps process-table read for tree cleanup"),
    "adapters.process.provider": _c(UNTRUSTED, "configured external provider command (stdin request)"),
    "adapters.kicad.cli": _c(TRUSTED_TOOL, "kicad-cli on a caller-supplied project"),
    "adapters.pcb_eda.audit_kit": _c(TRUSTED_TOOL, "Altium Audit Kit CLI on a caller-supplied project"),
    "adapters.minimind.workload": _c(UNTRUSTED, "MiniMind workload (receipt-producing child)"),
    "adapters.minimind.git_head": _g("git rev-parse HEAD of the external MiniMind checkout"),
    # core/
    "core.agent_repair_worker.git": _g(_GIT),
    "core.agent_repair_worker.tests": _c(UNTRUSTED, "repository-controlled test commands after a patch",
                                         inherit=_TOOLCHAIN, accept=_SANDBOX_KEYS),
    "core.repository_patch_adapter.git": _g(_GIT),
    "core.gateway_effect_adapter.cli": _c(TRUSTED_TOOL, "gateway CLI (state/identity passed as argv)",
                                          public_inherit={"AIOS_GATEWAY_RETRY_PUBLIC_KEYS"}),
    "core.trusted_test_evidence.launcher": _c(TRUSTED_TOOL, "sudo/unshare/env -i launcher for pytest"),
    "core.trusted_test_evidence.candidate_pytest": _c(
        UNTRUSTED, "pytest over a candidate tree (env -i payload)", inherit=_TOOLCHAIN,
        accept=_SANDBOX_KEYS | {"PATH", "LANG", "LC_ALL", "PYTHONPATH", "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
                                "GITHUB_WORKSPACE", "GITHUB_RUN_ID", "GITHUB_REPOSITORY"}),
    # scripts/
    "scripts.check_minimind_capability.adapter": _c(
        TRUSTED_TOOL, "repo MiniMind capability adapter run as a script",
        inherit={"MINIMIND_EXPECTED_REV"}, accept={"MINIMIND_ROOT"}),
    "scripts.ci_repair.git": _g(_GIT, "per-workflow-step"),
    "scripts.ci_repair_run_trusted_tests.git": _g(_GIT, "per-workflow-step"),
    "scripts.ci_repair_run_trusted_tests.sudo_chown": _c(TRUSTED_TOOL, "sudo chown of sandbox trees",
                                                         "per-workflow-step"),
    "scripts.product_e2e.child": _c(INTERNAL_TEST, "the script re-executing itself as a crash child"),
    "scripts.run_3_workload_conformance.runner": _c(TRUSTED_TOOL, "AIOS run_workload_adapter.py"),
    "scripts.run_workload_adapter.workload": _c(
        UNTRUSTED, "external workload adapter (try / android / RX50 repositories)",
        inherit=_TOOLCHAIN | {"HOME", "TMPDIR"},
        accept={"PYTHONPATH", "AIOS_POLICY_DIGEST", "AIOS_CONTRACT_ID", "AIOS_EXECUTION_ID",
                "AIOS_CAPABILITY", "AIOS_PROBLEM"}),
    "scripts.run_pcb_eda_schematic_durable.git": _g("git rev-parse of the Audit Kit checkout"),
    "scripts.run_pcb_eda_schematic_durable.e2e_phase": _c(TRUSTED_TOOL, "Audit Kit e2e_phase.py"),
    "scripts.test_audit_gate.git": _g("git diff --name-only of the AIOS checkout"),
    # research/
    "research.absorption.pytest": _c(INTERNAL_TEST, "AIOS absorption test suite"),
}


# --- WS-C: caller identity bound to code location (B-03) -----------------------------------------
#
# A caller label is no longer a self-asserted string: each label is bound to the module(s) that may
# use it, and the module is read from the Python call stack, not supplied by the caller. Frames of
# this module and of declared forwarders (generic launchers that pass a label through on behalf of
# their caller) are skipped; the first frame outside them must belong to an allowed module, or any
# forwarder frame on the way must itself be allowed (a forwarder's own label). ``caller=None`` (the
# former least-privilege "default") is refused for production code: every launch site must identify
# itself; only test modules keep the least-privilege default.
#
# Limits (stated, not hidden): this binds labels against misuse by AIOS's own code; code already
# running inside the AIOS process can patch this module. Static enforcement of the same mapping is
# tests/test_ws_c_credential_boundary.py (AST gate). Test modules (``tests.*``) may use any label.

CALLER_MODULES: Mapping[str, frozenset] = {
    "default": frozenset(),
    "adapters.bounded_process.ps_table": frozenset({"adapters.bounded_process"}),
    "adapters.process.provider": frozenset({"adapters.process"}),
    "adapters.kicad.cli": frozenset({"adapters.kicad.adapter"}),
    "adapters.pcb_eda.audit_kit": frozenset({"adapters.pcb_eda.adapter"}),
    "adapters.minimind.workload": frozenset({"adapters.minimind.runner"}),
    "adapters.minimind.git_head": frozenset({"adapters.minimind.adapter"}),
    "core.agent_repair_worker.git": frozenset({"core.agent_repair_worker"}),
    "core.agent_repair_worker.tests": frozenset({"core.agent_repair_worker"}),
    "core.repository_patch_adapter.git": frozenset({"core.repository_patch_adapter"}),
    "core.gateway_effect_adapter.cli": frozenset({"core.gateway_effect_adapter"}),
    "core.trusted_test_evidence.launcher": frozenset({"core.trusted_test_evidence"}),
    "core.trusted_test_evidence.candidate_pytest": frozenset({"core.trusted_test_evidence"}),
    "scripts.check_minimind_capability.adapter": frozenset({"scripts.check_minimind_capability"}),
    "scripts.ci_repair.git": frozenset({"scripts.ci_repair_apply", "scripts.ci_repair_apply_attempt",
                                        "scripts.ci_repair_propose", "scripts.ci_repair_publish"}),
    "scripts.ci_repair_run_trusted_tests.git": frozenset({"scripts.ci_repair_run_trusted_tests"}),
    "scripts.ci_repair_run_trusted_tests.sudo_chown": frozenset({"scripts.ci_repair_run_trusted_tests"}),
    "scripts.product_e2e.child": frozenset({"scripts.product_e2e_durable_crash_recovery"}),
    "scripts.run_3_workload_conformance.runner": frozenset({"scripts.run_3_workload_conformance"}),
    "scripts.run_workload_adapter.workload": frozenset({"scripts.run_workload_adapter"}),
    "scripts.run_pcb_eda_schematic_durable.git": frozenset({"scripts.run_pcb_eda_schematic_durable"}),
    "scripts.run_pcb_eda_schematic_durable.e2e_phase": frozenset({"scripts.run_pcb_eda_schematic_durable"}),
    "scripts.test_audit_gate.git": frozenset({"scripts.test_audit_gate"}),
    "research.absorption.pytest": frozenset({"research.absorption_repair", "research.absorption_verifier"}),
}
FORWARDER_MODULES = frozenset({"adapters.bounded_process"})
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


class CallerIdentityError(UnknownCallerError):
    """The calling code location is not bound to the caller label it presented."""


def _frame_module(frame) -> str:
    """Module identity from the code object's file path relative to the repository (not from the
    frame's writable ``__name__``). Code outside the repository is ``<external>``."""
    path = frame.f_code.co_filename
    try:
        rel = os.path.relpath(os.path.realpath(path), _REPO_ROOT)
    except (TypeError, ValueError):
        return "<unknown>"
    if rel.startswith("..") or os.path.isabs(rel) or not rel.endswith(".py"):
        return "<external>"
    rel = rel[:-3]
    if rel.endswith(os.sep + "__init__"):
        rel = rel[: -len(os.sep + "__init__")]
    return rel.replace(os.sep, ".")


def _calling_modules() -> list[str]:
    """Modules on the stack from the innermost frame outside this module up to and including the
    first frame that is not a declared forwarder."""
    frame = sys._getframe(1)
    out: list[str] = []
    while frame is not None:
        module = _frame_module(frame)
        if module != "core.process_env":
            out.append(module)
            if module not in FORWARDER_MODULES:
                break
        frame = frame.f_back
    return out


def _require_caller_identity(name: str) -> None:
    allowed = CALLER_MODULES.get(name)
    if allowed is None:
        raise CallerIdentityError(f"caller label {name!r} is not bound to any code location")
    modules = _calling_modules()
    if any(m in allowed for m in modules):
        return
    if modules and modules[-1].startswith("tests."):
        return
    raise CallerIdentityError(
        f"caller label {name!r} is bound to {sorted(allowed)}; refused for code in {modules or ['<none>']}")


def _policy(caller: str | None) -> CallerPolicy:
    if caller is None:
        # Default deny: production code must name its launch site. Only the test harness may use
        # the least-privilege UNTRUSTED "default" profile without a label.
        modules = _calling_modules()
        if modules and modules[-1].startswith("tests."):
            return CALLERS["default"]
        raise UnknownCallerError("caller must identify itself; unidentified launches are refused (default deny)")
    name = caller
    if not isinstance(name, str) or name not in CALLERS or name == "default":
        raise UnknownCallerError(f"no environment policy registered for caller {caller!r}")
    _require_caller_identity(name)
    policy = CALLERS[name]
    if policy.profile not in PROFILES:
        raise UnknownProfileError(f"unknown execution profile {policy.profile!r}")
    return policy


# --- WS-C: parent environment confidentiality (B09 parent hardening, B-02) ----------------------
#
# Filtering the child's environment does not hide the parent's own: a same-UID child can read
# /proc/<ppid>/environ. On Linux the parent is made non-dumpable before any child environment is
# built (core.parent_hardening, ported from B09 8e651b9). On other platforms there is no such
# boundary: an UNTRUSTED child is refused unless the operator explicitly accepts the risk; other
# profiles proceed and the status is recorded as not a security pass.

PARENT_HARDENING_STATUS: dict[str, str] = {}


def _harden_parent(policy: CallerPolicy) -> str:
    if is_linux():
        status = ensure_parent_environ_confidential()
    elif policy.profile == UNTRUSTED:
        status = ensure_parent_environ_confidential()  # raises unless RISK_ACCEPT_ENV=1
    else:
        status = "UNPROTECTED_NON_LINUX"
    PARENT_HARDENING_STATUS["last"] = status
    return status


def child_process_environment(env: Mapping[str, str] | None = None, *,
                              caller: str | None = None) -> dict[str, str]:
    """Return a fresh child environment for ``caller``.

    ``env`` holds values the caller supplies explicitly; it is not a source to filter, and every
    key in it must be approved by the caller's policy. Parent values are copied only for
    inheritable keys. Git hardening entries are always set last and cannot be overridden.
    Git invocations must not use this directly: they go through :func:`git_environment` /
    :func:`run_git` (repository preflight), enforced by tests/test_git_boundary_ast.py.
    """
    return _build_environment(env, caller)


def _build_environment(env: Mapping[str, str] | None, caller: str | None) -> dict[str, str]:
    policy = _policy(caller)
    _harden_parent(policy)
    forced = {_norm(k): v for k, v in git_hardening_environment().items()}
    inheritable, suppliable = policy.inheritable, policy.suppliable
    result: dict[str, str] = {}
    for key, value in os.environ.items():
        if _norm(key) in inheritable and not is_credential_name(key):
            result[key] = value
    for name in sorted(policy.public_inherit):
        value = os.environ.get(name)
        if value is not None:
            PUBLIC_MATERIAL[name](name, value)  # fail closed on anything but a public-key registry
            result[name] = value
    if env is not None:
        if not isinstance(env, Mapping):
            raise TypeError("env must be a mapping")
        for key, value in env.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise TypeError("environment keys and values must be strings")
            nk = _norm(key)
            if nk in forced:
                if forced[nk] != value:
                    raise UnapprovedEnvironmentError(f"{key} is owned by the Git policy")
                continue
            if is_credential_name(key):
                raise UnapprovedEnvironmentError(f"{key} is credential material; never passed to a child")
            if nk.upper().startswith("GIT_") or nk not in suppliable:
                raise UnapprovedEnvironmentError(
                    f"{key} is not approved for caller {caller or 'default'!r} ({policy.profile})")
            result[key] = value
    result.update(git_hardening_environment())
    return result


# --- Git ----------------------------------------------------------------------------------------

def git_config_findings(cwd: str | os.PathLike, *, caller: str, git: str = "git",
                        timeout: float = 30) -> list[str]:
    """Repository/included Git configuration that would run an external helper.

    Reading configuration runs no helper. Command-scope (policy) entries are ignored.
    """
    _require_git_caller(caller)
    proc = subprocess.run([git, "config", "--list", "--includes", "--show-scope", "-z"], cwd=cwd,
                          env=_build_environment(None, caller), capture_output=True,
                          timeout=timeout, check=False)
    if proc.returncode:
        raise GitConfigRejected(f"cannot read git configuration (exit {proc.returncode}): "
                                f"{proc.stderr.decode('utf-8', 'replace').strip()[:300]}")
    # With -z each entry is "<scope>\0<key>\n<value>\0". Parse strictly: an unexpected shape must
    # not read as "no findings" (fail closed).
    tokens = proc.stdout.decode("utf-8", "surrogateescape").split("\0")
    if tokens and tokens[-1] == "":
        tokens.pop()
    if len(tokens) % 2:
        raise GitConfigRejected("unexpected git config --show-scope -z output shape")
    findings = []
    for scope, entry in zip(tokens[0::2], tokens[1::2]):
        if scope not in _GIT_SCOPES:
            raise GitConfigRejected(f"unexpected git config scope {scope!r}")
        key = entry.split("\n", 1)[0].lower()
        if not key:
            raise GitConfigRejected("empty git config key")
        if scope == "command" or key in _GIT_NEUTRALISED:
            continue
        if key in _GIT_REJECT_EXACT or any(p.search(key) for p in _GIT_REJECT_PATTERNS):
            findings.append(f"{scope}:{key}")
    return findings


def _require_git_caller(caller: str) -> CallerPolicy:
    policy = _policy(caller)
    if not policy.git:
        raise UnknownCallerError(f"{caller!r} is not a registered Git call site (fail closed)")
    return policy


# Git options that would re-introduce configuration, an exec path or another repository on the
# command line (after the policy's command-scope overrides). Never accepted by run_git().
_GIT_FORBIDDEN_ARGS = ("-c", "--config-env", "--exec-path", "--git-dir", "--work-tree",
                       "--namespace", "--super-prefix", "--attr-source", "--upload-pack",
                       "--receive-pack", "--ext-diff", "--textconv")


def git_forbidden_args(args: Sequence[str]) -> list[str]:
    return [a for a in args if a in _GIT_FORBIDDEN_ARGS
            or any(a.startswith(f + "=") for f in _GIT_FORBIDDEN_ARGS if f.startswith("--"))]


def git_environment(cwd: str | os.PathLike | None = None, *, caller: str, git: str = "git") -> dict[str, str]:
    """Child environment for a Git command in ``cwd`` for a registered Git caller.

    Refuses (fail closed) a non-Git or unknown caller, and a repository whose local/included
    configuration names a helper that cannot be neutralised.
    """
    _require_git_caller(caller)
    findings = git_config_findings(os.getcwd() if cwd is None else cwd, caller=caller, git=git)
    if findings:
        raise GitConfigRejected("git configuration would run an external helper: " + ", ".join(findings))
    return _build_environment(None, caller)


def run_git(args: Sequence[str], *, cwd: str | os.PathLike | None = None, caller: str,
            git: str = "git", **kwargs) -> subprocess.CompletedProcess:
    """Run ``git *args`` for ``caller`` under :func:`git_environment`."""
    if "env" in kwargs or "shell" in kwargs:
        raise EnvironmentPolicyError("run_git owns env and never uses a shell")
    if not args or any(not isinstance(a, str) for a in args):
        raise ValueError("git arguments must be strings")
    bad = git_forbidden_args(args)
    if bad:
        raise EnvironmentPolicyError(f"git option(s) {bad} would override the Git policy")
    return subprocess.run([git, *args], cwd=cwd, env=git_environment(cwd, caller=caller, git=git),
                          shell=False, **kwargs)


def _self_check() -> None:
    """Import-time registry check: a broken registry fails before any spawn."""
    if set(CALLERS) != set(CALLER_MODULES):
        raise EnvironmentPolicyError("every caller label must be bound to code locations (CALLER_MODULES)")
    for name, policy in CALLERS.items():
        if policy.profile not in PROFILES:
            raise UnknownProfileError(f"unknown execution profile {policy.profile!r} for {name!r}")
        if name != "default" and not CALLER_MODULES[name]:
            raise EnvironmentPolicyError(f"caller label {name!r} has no code location")


_self_check()
