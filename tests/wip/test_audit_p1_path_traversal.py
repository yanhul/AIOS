"""P1 reproducer: path traversal via unvalidated IDs in core/authority.py loaders.

AUDIT TEST ONLY - not a patch. Failures here are EVIDENCE of the finding.

Targets:
  core/authority.py load_contract / load_permit / load_attestation
  (chokepoints also used by effect_authority, runtime, orchestrator,
   repair_reconcile, ci_repair_apply_attempt - verified in inventory)

Assertions per malicious ID payload:
  A1  the loader rejects (raises) instead of returning a record, AND
  A2  no filesystem open() ever escapes the aios_dir boundary, AND
  A3  the error is a rejection, not a successful parse of an outside file.

Positive controls (must keep working; no semantic change):
  - a well-formed permit and attestation file load by ID;
  - a well-formed contract loads and its identity re-check still holds.

NOTE on ID format: positive controls use "PT-<64 hex>" / "CT-<64 hex>".
If the repo's canonical permit prefix differs, adjust PERMIT_ID/CONTRACT_ID
constants only - the negative payloads must not change.

Run:  python -m pytest tests/wip/test_audit_p1_path_traversal.py -v
"""

from __future__ import annotations

import builtins
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.authority import load_attestation, load_contract, load_permit  # noqa: E402
from core.contract import contract_identity  # noqa: E402

PERMIT_ID = "PT-" + hashlib.sha256(b"audit-permit").hexdigest()
CONTRACT_ID = "CT-" + hashlib.sha256(b"audit-contract").hexdigest()

# Negative payloads per audit spec
TRAVERSAL_IDS = [
    "../../permits/x",                     # relative escape
    "../attestations/x",                   # sibling-dir escape
    "/etc/passwd",                         # absolute path (os.path.join discards prefix)
    "CT-",                                 # wrong/short prefix
    "PT",                                  # no prefix
    "CT-<script>",                         # illegal characters
    "CT-../../x",                          # separator inside ID
    "..\\..\\windows\\system32\\config",   # windows separator
]


class OpenRecorder:
    """Record every builtins.open path during a loader call."""

    def __init__(self, aios_dir: Path):
        self.aios_dir = aios_dir.resolve()
        self.opened: list[str] = []
        self._real_open = builtins.open

    def __enter__(self):
        builtins.open = self._spy
        return self

    def __exit__(self, *exc):
        builtins.open = self._real_open
        return False

    def _spy(self, file, *args, **kwargs):
        self.opened.append(str(file))
        return self._real_open(file, *args, **kwargs)

    def escaped(self) -> list[str]:
        out = []
        for p in self.opened:
            try:
                if not Path(p).resolve().is_relative_to(self.aios_dir):
                    out.append(p)
            except OSError:
                out.append(p)
        return out


@pytest.fixture()
def aios_dir(tmp_path):
    d = tmp_path / "aios"
    (d / "authority" / "contracts").mkdir(parents=True)
    (d / "authority" / "permits").mkdir(parents=True)
    (d / "authority" / "attestations").mkdir(parents=True)
    return d


@pytest.fixture()
def outside_file(tmp_path):
    """A malformed JSON file OUTSIDE aios_dir. If traversal reaches it, json.load
    raises JSONDecodeError - distinguishable from a proper rejection."""
    p = tmp_path / "outside" / "permits"
    p.mkdir(parents=True)
    f = p / "x.json"
    f.write_text("{ this is not json", encoding="utf-8")
    return f


def _call_loader(fn, aios_dir, ident):
    try:
        return fn(str(aios_dir), ident), None
    except Exception as exc:  # noqa: BLE001 - audit must observe any rejection
        return None, exc


# ---------------------------------------------------------------------------
# Negative tests: all three loaders, all payloads
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ident", TRAVERSAL_IDS, ids=lambda s: s[:28])
@pytest.mark.parametrize("loader_name", ["load_contract", "load_permit", "load_attestation"])
def test_loader_rejects_malicious_id(aios_dir, loader_name, ident):
    fn = {"load_contract": load_contract, "load_permit": load_permit,
          "load_attestation": load_attestation}[loader_name]

    with OpenRecorder(aios_dir) as rec:
        record, exc = _call_loader(fn, aios_dir, ident)

    # A1: must reject, never return a record for a malformed ID.
    assert record is None, (
        f"[{loader_name}] returned a record for malicious ID {ident!r}"
    )
    # A3: a JSONDecodeError would mean the outside file was parsed.
    assert not isinstance(exc, json.JSONDecodeError), (
        f"[{loader_name}] parsed an outside file for ID {ident!r}: {exc}"
    )
    # A2: no filesystem access outside aios_dir.
    assert rec.escaped() == [], (
        f"[{loader_name}] filesystem access escaped aios_dir for ID {ident!r}: "
        f"{rec.escaped()}"
    )


# ---------------------------------------------------------------------------
# Positive controls: valid IDs must keep loading (no semantic change)
# ---------------------------------------------------------------------------

def test_load_permit_valid_id(aios_dir):
    permit = {"permit_id": PERMIT_ID, "actor": "audit-actor", "contract_id": CONTRACT_ID}
    path = aios_dir / "authority" / "permits" / (PERMIT_ID + ".json")
    path.write_text(json.dumps(permit), encoding="utf-8")
    assert load_permit(str(aios_dir), PERMIT_ID) == permit


def test_load_attestation_valid_id(aios_dir):
    att = {"attestation_type": "EXECUTION_PERMIT_ATTESTATION", "permit_id": PERMIT_ID,
           "algorithm": "HMAC-SHA256", "signature": "0" * 64}
    path = aios_dir / "authority" / "attestations" / (PERMIT_ID + ".json")
    path.write_text(json.dumps(att), encoding="utf-8")
    assert load_attestation(str(aios_dir), PERMIT_ID) == att


def test_load_contract_valid_id_identity_check(aios_dir, monkeypatch):
    """Positive loader control; policy authority is isolated from this path test."""
    import core.authority as authority_module

    contract = {
        "contract_type": "EXECUTION_CONTRACT",
        "task_id": "T-audit",
        "scope": "audit",
        "actor": "audit-actor",
        "capabilities": ["probe@1"],
        "input_digest": "0" * 64,
        "allowed_effects": ["process_execution"],
        "evidence_required": ["adapter_result"],
        "max_attempts": 1,
        "terminal_states": ["OBSERVED_SUCCESS"],
        "policy_digest": "sha256:" + "0" * 64,
    }
    cid = contract_identity(dict(contract))
    record = dict(contract)
    record["record_type"] = "EXECUTION_CONTRACT"
    record["contract_id"] = cid
    path = aios_dir / "authority" / "contracts" / (cid + ".json")
    path.write_text(json.dumps(record), encoding="utf-8")
    monkeypatch.setattr(authority_module, "_resolve_policy", lambda *_args: None)
    loaded = load_contract(str(aios_dir), cid)
    assert contract_identity(loaded) == cid


# ---------------------------------------------------------------------------
# Negative control: a real-looking but absent ID must still 404 cleanly
# ---------------------------------------------------------------------------

def test_valid_format_missing_file_fails_cleanly(aios_dir):
    missing = "PT-" + "f" * 64
    with OpenRecorder(aios_dir) as rec:
        _, exc = _call_loader(load_permit, aios_dir, missing)
    assert exc is not None
    assert rec.escaped() == []



def test_valid_id_symlink_to_outside_is_rejected(aios_dir, tmp_path):
    outside = tmp_path / "outside-record.json"
    outside.write_text(json.dumps({"permit_id": PERMIT_ID}), encoding="utf-8")
    link = aios_dir / "authority" / "permits" / (PERMIT_ID + ".json")
    link.symlink_to(outside)
    with OpenRecorder(aios_dir) as rec:
        _, exc = _call_loader(load_permit, aios_dir, PERMIT_ID)
    assert isinstance(exc, ValueError), f"symlink escape was not rejected: {exc!r}"
    assert rec.escaped() == [], f"loader opened a path outside aios_dir: {rec.escaped()}"


def test_authority_directory_symlink_outside_state_is_rejected(tmp_path):
    state = tmp_path / "aios-state"
    state.mkdir()
    outside = tmp_path / "outside-authority"
    (outside / "permits").mkdir(parents=True)
    (outside / "contracts").mkdir()
    (outside / "attestations").mkdir()
    (outside / "permits" / (PERMIT_ID + ".json")).write_text(
        json.dumps({"permit_id": PERMIT_ID}), encoding="utf-8"
    )
    (state / "authority").symlink_to(outside, target_is_directory=True)
    with OpenRecorder(state) as rec:
        _, exc = _call_loader(load_permit, state, PERMIT_ID)
    assert isinstance(exc, ValueError), f"authority-root symlink escape was not rejected: {exc!r}"
    assert rec.escaped() == [], f"loader opened outside state directory: {rec.escaped()}"


@pytest.mark.xfail(
    strict=True,
    reason="P1.1 confirmed: parent directory can be swapped after realpath validation and before open",
)
def test_load_permit_rejects_parent_directory_symlink_swap(aios_dir, tmp_path, monkeypatch):
    """Deterministic TOCTOU reproducer for _path() -> _load().

    The _load hook runs only after load_permit has completed _path(). Replacing
    the checked 'permits' directory with a symlink at that point models an
    attacker able to mutate the authority tree concurrently. The path string
    returned by realpath still traverses the replacement directory at open().
    """
    import core.authority as authority_module

    outside = tmp_path / "outside-authority"
    outside.mkdir()
    outside_record = {
        "permit_id": PERMIT_ID,
        "marker": "READ_FROM_OUTSIDE",
    }
    (outside / (PERMIT_ID + ".json")).write_text(
        json.dumps(outside_record), encoding="utf-8"
    )

    permits_dir = aios_dir / "authority" / "permits"
    original_load = authority_module._load
    swapped = {"done": False}

    def swap_then_load(path):
        if not swapped["done"] and Path(path).name == PERMIT_ID + ".json":
            backup = permits_dir.with_name("permits.checked")
            permits_dir.rename(backup)
            try:
                permits_dir.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                backup.rename(permits_dir)
                pytest.skip("directory symlinks are unavailable on this platform")
            swapped["done"] = True
        return original_load(path)

    monkeypatch.setattr(authority_module, "_load", swap_then_load)
    record = load_permit(str(aios_dir), PERMIT_ID)

    # A secure loader must not follow the replacement symlink into outside.
    assert record.get("marker") != "READ_FROM_OUTSIDE"
