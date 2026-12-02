# AIOS-CONTRACT: test-only seam (owner decision, option 1) for unit tests of logic BELOW the F7 verifier.
# AIOS-OWNER: security/F7 runtime audit of PR #184
# AIOS-REGRESSION: guarded by tests/test_f7_downstream_seam.py (typed-gate interception, forged context).
# AIOS-BASELINE: the seam does not exist at 4b0652d; it is a test helper module, not a test.
# AIOS-COVERAGE-GAP: context checks are test hygiene only; F7-01 stays BLOCKED (no independent trust anchor).
"""Isolated downstream test double for ``verify_test_attestation`` (NOT evidence; never production).

Why: the production verifier never returns PASS (F7-RT-01: no independent execution-attestation trust
anchor exists). Tests of the logic below it -- consumption ledger, replay, publish re-check, rebinding,
reconcile promotion -- still need a verified statement to exercise that logic.

What it does, and nothing more:
* calls the REAL ``verify_test_attestation`` with the caller's exact arguments, so every binding
  (signature, registered key, repository, run, base SHA, base tree, protected config, patch digest,
  contract digest, test/case inventory, re-evaluation, validity window) is checked by production code;
* intercepts ONLY the typed ``IndependentAttestationUnavailable`` final F7-RT-01 rejection and only for
  a statement that itself claims ``INDEPENDENTLY_ATTESTED``; it then returns ``dict(statement)`` -- the signed statement exactly
  as the pre-F7-RT-01 verifier returned it. It creates no signature, key, custody value, attestation,
  receipt or ledger record;
* every other rejection propagates unchanged.

Isolation (test hygiene, NOT a security boundary):
* activation is intended for ``install(monkeypatch, request)`` from tests under ``tests/`` and is
  refused when a repair/publish/reconcile environment (``AIOS_REPAIR_*``) is present. These checks
  are caller-context heuristics: environment variables, pytest imports and request-like objects can
  be forged by code in the same process. They do not authenticate pytest or establish a trust boundary.
* core/ and production entry points must never import this module. The only security boundary is
  that production code does not load this test module; subprocess/context checks are defense-in-depth
  diagnostics, not proof that a hostile same-process caller cannot activate it.
* every test that installs the seam is labelled ``evidence_class = DOWNSTREAM_TEST_ONLY`` (JUnit
  property); its outcome is never F7-01 PASS.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

DOWNSTREAM_TEST_ONLY = "DOWNSTREAM_TEST_ONLY"
_TESTS_DIR = Path(__file__).resolve().parent
_PRODUCTION_ENV_PREFIXES = ("AIOS_REPAIR_",)


class SeamRefused(RuntimeError):
    """The downstream test seam may not be activated in this context."""


def _check_context(request) -> None:
    if "pytest" not in sys.modules or not os.environ.get("PYTEST_CURRENT_TEST"):
        raise SeamRefused("downstream test seam is only available inside a running pytest test")
    node = getattr(request, "node", None)
    path = getattr(node, "path", None)
    if node is None or path is None or not hasattr(node, "user_properties"):
        raise SeamRefused("downstream test seam requires a pytest test item")
    try:
        Path(path).resolve().relative_to(_TESTS_DIR)
    except ValueError as exc:
        raise SeamRefused("downstream test seam may only be used by tests under tests/") from exc
    prod = sorted(k for k in os.environ if k.startswith(_PRODUCTION_ENV_PREFIXES))
    if prod:
        raise SeamRefused(f"downstream test seam refused in a repair/publish environment: {prod}")


def install(monkeypatch, request) -> list[str]:
    """Activate the seam for one test. Returns the list of intercepted attestation ids."""
    _check_context(request)
    from core import trusted_test_evidence as tte
    real = tte.verify_test_attestation
    if getattr(real, "__aios_downstream_seam__", False):
        raise SeamRefused("downstream test seam is already installed")
    intercepted: list[str] = []
    request.node.user_properties.append(("evidence_class", DOWNSTREAM_TEST_ONLY))

    def downstream_test_only_verify(test, **kwargs):
        try:
            return real(test, **kwargs)  # production verifier: may only ever raise
        except tte.IndependentAttestationUnavailable:
            # Exact typed final gate only; every other verifier failure propagates unchanged.
            statement = test["attestation"]["statement"]  # the real verifier validated this shape
            if statement.get("execution_attestation") != tte.EXECUTION_ATTESTATION_REQUIRED:
                raise
            intercepted.append(statement["attestation_id"])
            request.node.user_properties.append(("downstream_seam_intercepted", statement["attestation_id"]))
            return dict(statement)

    downstream_test_only_verify.__aios_downstream_seam__ = True
    downstream_test_only_verify.evidence_class = DOWNSTREAM_TEST_ONLY
    monkeypatch.setattr(tte, "verify_test_attestation", downstream_test_only_verify)
    return intercepted
