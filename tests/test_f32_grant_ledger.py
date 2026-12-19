"""F3-2 contract (Part C) negative tests for core.provider_grant_ledger, real module, real FDs,
real child processes for restart and kill -9, real ENOSPC (tmpfs, root only)."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core import provider_grant_ledger as pgl
from core.provider_grant_ledger import (EXIT_LEDGER_TAINTED, GrantCloseUnknown, GrantLedgerError,
                                        GrantRefused, LedgerTainted, ProviderGrantLedger,
                                        reconciliation_message, should_auto_restart)

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux-only evidence; other OS BLOCKED")


@pytest.fixture(autouse=True)
def _clear_process_taint():
    pgl._PROCESS_TAINT.clear()
    yield
    pgl._PROCESS_TAINT.clear()


@pytest.fixture
def operator():
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, pub


def _ledger(tmp_path, pub, name="L"):
    return ProviderGrantLedger(tmp_path / name, tmp_path / f"{name}-anchor", operator_public_keys={"op1": pub})


def _recovered(tmp_path, pub, marks=None, name="L"):
    led = _ledger(tmp_path, pub, name)
    led.recover(lambda e, a, r: (marks if marks is not None else []).append((e, a, dict(r))))
    return led


def _child(tmp_path, pub_hex, body, *, timeout=60):
    """Run a fresh Python process against the same ledger (= restart)."""
    script = textwrap.dedent(f"""
        import json, os, sys
        sys.path.insert(0, {str(ROOT)!r})
        from core.provider_grant_ledger import *
        from core.provider_grant_ledger import ProviderGrantLedger
        led = ProviderGrantLedger({str(tmp_path / 'L')!r}, {str(tmp_path / 'L-anchor')!r},
                                  operator_public_keys={{"op1": bytes.fromhex({pub_hex!r})}})
        marks = []
        out = {{}}
    """) + textwrap.dedent(body)
    return subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True, timeout=timeout,
                          env={"PATH": "/usr/bin:/bin", "AIOS_PROVIDER_SIGNING_KEYS": "CANARY-provider"})


def _fd():
    r, w = os.pipe()
    os.close(w)
    return r


def test_grant_requires_recovery_first(tmp_path, operator):
    led = _ledger(tmp_path, operator[1])
    with pytest.raises(GrantRefused, match="recovery"):
        led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")


def test_normal_grant_is_intent_then_closed(tmp_path, operator):
    led = _recovered(tmp_path, operator[1])
    h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
    kinds = [json.loads(p.read_text())["kind"] for p in sorted((tmp_path / "L/records").iterdir())]
    assert kinds[-1] == "GRANT_INTENT"  # durable before the caller gets a handle
    led.close_grant(h, _fd())
    kinds = [json.loads(p.read_text())["kind"] for p in sorted((tmp_path / "L/records").iterdir())]
    assert kinds[-1] == "GRANT_CLOSED"
    assert led.provider_status("repo_patch")["suspect"] is False


def test_close_failure_latches_and_refuses_in_same_process(tmp_path, operator):
    led = _recovered(tmp_path, operator[1])
    h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
    fd = _fd()
    os.close(fd)  # real EBADF on the ledger's single close
    with pytest.raises(GrantCloseUnknown) as err:
        led.close_grant(h, fd)
    assert err.value.fields["grant_fd_close_status"] == "FAILED"
    assert "EBADF" in err.value.fields["grant_fd_close_error"] or "Bad file" in err.value.fields["grant_fd_close_error"]
    with pytest.raises(GrantLedgerError, match="never retry"):
        led.close_grant(h, fd)
    with pytest.raises(GrantRefused, match="SUSPECT"):
        led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e2", attempt_id="a1")
    # other providers are unaffected
    h2 = led.begin_grant(provider="other", key_id="o1", effect_id="e3", attempt_id="a1")
    led.close_grant(h2, _fd())


def test_close_failure_fields_readable_and_grant_refused_after_restart(tmp_path, operator):
    led = _recovered(tmp_path, operator[1])
    h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
    fd = _fd()
    os.close(fd)
    with pytest.raises(GrantCloseUnknown):
        led.close_grant(h, fd)
    res = _child(tmp_path, operator[1].hex(), """
        out["recover"] = led.recover(lambda e, a, r: marks.append([e, a, dict(r)]))
        out["marks"] = marks
        out["suspicion"] = led.effect_key_suspicion("e1", "a1")
        try:
            led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e9", attempt_id="a1"); out["grant"] = "ISSUED"
        except GrantRefused as exc:
            out["grant"] = "REFUSED: " + str(exc)
        print(json.dumps(out))
    """)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["grant"].startswith("REFUSED")
    assert out["marks"][0][0:2] == ["e1", "a1"]
    assert out["marks"][0][2]["grant_fd_close_status"] == "FAILED"
    assert out["marks"][0][2]["grant_id"] == h.grant_id
    assert out["suspicion"]["reason"] == "close_failed"


def test_kill_9_between_intent_and_close_latches_after_restart(tmp_path, operator):
    _recovered(tmp_path, operator[1])  # initialise ledger + anchor
    crash = _child(tmp_path, operator[1].hex(), """
        led.recover(lambda e, a, r: None)
        r, w = os.pipe()
        h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
        os.kill(os.getpid(), 9)
    """)
    assert crash.returncode == -signal.SIGKILL
    marks: list = []
    led = _ledger(tmp_path, operator[1])
    rep = led.recover(lambda e, a, r: marks.append((e, a, dict(r))))
    assert len(rep["latched_grants"]) == 1
    assert marks and marks[0][0:2] == ("e1", "a1") and marks[0][2]["grant_fd_close_status"] == "UNKNOWN"
    with pytest.raises(GrantRefused):
        led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e2", attempt_id="a1")
    # a second restart does not re-mark the effect and still refuses
    marks2: list = []
    led2 = _ledger(tmp_path, operator[1])
    led2.recover(lambda e, a, r: marks2.append(e))
    assert marks2 == []
    with pytest.raises(GrantRefused):
        led2.begin_grant(provider="repo_patch", key_id="k1", effect_id="e3", attempt_id="a1")


def test_orphan_from_crash_after_our_recovery_is_latched_at_next_grant(tmp_path, operator):
    marks: list = []
    led = _recovered(tmp_path, operator[1], marks)
    crash = _child(tmp_path, operator[1].hex(), """
        led.recover(lambda e, a, r: None)
        led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e7", attempt_id="a1")
        os.kill(os.getpid(), 9)
    """)
    assert crash.returncode == -signal.SIGKILL
    with pytest.raises(GrantRefused, match="orphan"):
        led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e8", attempt_id="a1")
    assert marks and marks[-1][0] == "e7"


def test_observed_success_never_clears_suspicion(tmp_path, operator):
    led = _recovered(tmp_path, operator[1])
    h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
    fd = _fd()
    os.close(fd)
    with pytest.raises(GrantCloseUnknown):
        led.close_grant(h, fd)
    # whatever the effect outcome is elsewhere, only a reconciliation record can clear the latch
    for _ in range(3):
        led2 = _recovered(tmp_path, operator[1], name="L")
        assert led2.provider_status("repo_patch")["suspect"] is True
        assert led2.effect_key_suspicion("e1", "a1") is not None


def _sign(key, body):
    return key.sign(reconciliation_message(body)).hex()


def _suspect(tmp_path, operator):
    led = _recovered(tmp_path, operator[1])
    h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
    fd = _fd()
    os.close(fd)
    with pytest.raises(GrantCloseUnknown):
        led.close_grant(h, fd)
    return led


def test_fake_or_weak_reconciliation_is_refused(tmp_path, operator):
    key, _ = operator
    led = _suspect(tmp_path, operator)
    body = led.reconciliation_body("repo_patch", "k2", "ticket:ROT-1", "op1")
    attacker = Ed25519PrivateKey.generate()
    cases = {
        "unsigned": dict(signature_hex=""),
        "wrong key": dict(signature_hex=_sign(attacker, body)),
        "reused old key": dict(new_key_id="k1", signature_hex=_sign(key, {**body, "new_key_id": "k1"})),
        "missing grant": dict(grant_ids=[], signature_hex=_sign(key, {**body, "grant_ids": []})),
        "unpinned operator": dict(operator="op2", signature_hex=_sign(key, {**body, "operator": "op2"})),
        "no evidence": dict(evidence_ref=" ", signature_hex=_sign(key, {**body, "evidence_ref": " "})),
        "signed other field": dict(signature_hex=_sign(key, {**body, "new_key_id": "k3"})),
    }
    for name, override in cases.items():
        args = dict(provider="repo_patch", grant_ids=body["grant_ids"], old_key_ids=body["old_key_ids"],
                    new_key_id="k2", evidence_ref="ticket:ROT-1", operator="op1")
        args.update(override)
        with pytest.raises(GrantRefused):
            led.reconcile(**args)
        assert led.provider_status("repo_patch")["suspect"] is True, name
    led.reconcile(provider="repo_patch", grant_ids=body["grant_ids"], old_key_ids=body["old_key_ids"],
                  new_key_id="k2", evidence_ref="ticket:ROT-1", operator="op1", signature_hex=_sign(key, body))
    assert led.provider_status("repo_patch")["suspect"] is False
    # a replayed reconciliation cannot clear a later suspicion
    h = led.begin_grant(provider="repo_patch", key_id="k2", effect_id="e5", attempt_id="a1")
    fd = _fd()
    os.close(fd)
    with pytest.raises(GrantCloseUnknown):
        led.close_grant(h, fd)
    with pytest.raises(GrantRefused):
        led.reconcile(provider="repo_patch", grant_ids=body["grant_ids"], old_key_ids=body["old_key_ids"],
                      new_key_id="k2", evidence_ref="ticket:ROT-1", operator="op1", signature_hex=_sign(key, body))


@pytest.mark.parametrize("tamper", ["delete_latch_record", "delete_anchor", "truncate_tail", "edit_record",
                                    "rollback_anchor"])
def test_tampering_with_latch_or_chain_taints_and_refuses(tmp_path, operator, tamper):
    led = _suspect(tmp_path, operator)
    recs = sorted((tmp_path / "L/records").iterdir())
    if tamper == "delete_latch_record":
        latch = [p for p in recs if json.loads(p.read_text())["kind"] == "PROVIDER_KEY_SUSPECT"][0]
        latch.unlink()
    elif tamper == "delete_anchor":
        (tmp_path / "L-anchor/HEAD").unlink()
    elif tamper == "truncate_tail":
        recs[-1].unlink()
        recs[-2].unlink()
    elif tamper == "edit_record":
        rec = json.loads(recs[-1].read_text())
        rec["kind"] = "GRANT_CLOSED"
        recs[-1].write_text(json.dumps(rec))
    elif tamper == "rollback_anchor":
        anchor = json.loads((tmp_path / "L-anchor/HEAD").read_text())
        anchor["seq"] -= 1
        (tmp_path / "L-anchor/HEAD").write_text(json.dumps(anchor))
    pgl._PROCESS_TAINT.clear()  # fresh process view
    fresh = _ledger(tmp_path, operator[1])
    with pytest.raises(LedgerTainted):
        fresh.recover(lambda *a: None)
    with pytest.raises(LedgerTainted):
        fresh.begin_grant(provider="repo_patch", key_id="k9", effect_id="e9", attempt_id="a1")
    with pytest.raises(LedgerTainted):
        fresh.begin_grant(provider="other", key_id="o9", effect_id="e9", attempt_id="a1")


def test_known_gap_deleting_ledger_and_anchor_together_is_not_detected(tmp_path, operator):
    """Documented limitation (infra-dependent, DEFERRED): a same-UID process that deletes both
    locations resets the ledger. Closing this needs an independent authority store."""
    _suspect(tmp_path, operator)
    shutil.rmtree(tmp_path / "L")
    shutil.rmtree(tmp_path / "L-anchor")
    pgl._PROCESS_TAINT.clear()
    fresh = _recovered(tmp_path, operator[1])
    h = fresh.begin_grant(provider="repo_patch", key_id="k1", effect_id="e9", attempt_id="a1")
    fresh.close_grant(h, _fd())


def test_concurrent_processes_cannot_grant_after_latch_commit(tmp_path, operator):
    _recovered(tmp_path, operator[1])
    workers = []
    for i in range(4):
        workers.append(subprocess.Popen([sys.executable, "-I", "-c", textwrap.dedent(f"""
            import os, sys, json
            sys.path.insert(0, {str(ROOT)!r})
            from core.provider_grant_ledger import *
            led = ProviderGrantLedger({str(tmp_path / 'L')!r}, {str(tmp_path / 'L-anchor')!r},
                                      operator_public_keys={{"op1": bytes.fromhex({operator[1].hex()!r})}})
            led.recover(lambda e, a, r: None)
            issued = refused = 0
            for n in range(150):
                try:
                    h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="w{i}-%d" % n, attempt_id="a1")
                except GrantRefused:
                    refused += 1; continue
                r, w = os.pipe(); os.close(w)
                if {i} == 0 and n == 40:
                    os.close(r)
                    try: led.close_grant(h, r)
                    except GrantCloseUnknown: pass
                else:
                    led.close_grant(h, r)
                issued += 1
            print(json.dumps([issued, refused]))
        """)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={"PATH": "/usr/bin:/bin"}))
    outs = [w.communicate(timeout=300) for w in workers]
    assert all(w.returncode == 0 for w in workers), [o[1][-500:] for o in outs]
    recs = [json.loads(p.read_text()) for p in sorted((tmp_path / "L/records").iterdir())]
    latch_seq = min(r["seq"] for r in recs if r["kind"] == "PROVIDER_KEY_SUSPECT")
    late = [r for r in recs if r["kind"] == "GRANT_INTENT" and r["provider"] == "repo_patch" and r["seq"] > latch_seq]
    assert late == []
    intents = {r["grant_id"] for r in recs if r["kind"] == "GRANT_INTENT"}
    ends = {r["grant_id"] for r in recs if r["kind"] in ("GRANT_CLOSED", "GRANT_CLOSE_UNKNOWN")}
    assert intents == ends  # I-F32-3: every grant has a durable intent and a durable end


def _tmpfs(path: Path, size: str) -> None:
    path.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", f"size={size}", "tmpfs", str(path)], check=True)


def _fill(path: Path) -> None:
    with open(path / "filler", "wb") as fh:
        try:
            while True:
                fh.write(b"\0" * 4096)
                fh.flush()
        except OSError:
            pass


@pytest.mark.skipif(os.geteuid() != 0, reason="real ENOSPC needs a tmpfs mount (root)")
def test_enospc_on_intent_issues_no_grant(tmp_path, operator):
    mnt = tmp_path / "small"
    _tmpfs(mnt, "256k")
    try:
        led = ProviderGrantLedger(mnt / "L", tmp_path / "anchor", operator_public_keys={"op1": operator[1]})
        led.recover(lambda *a: None)
        _fill(mnt)
        with pytest.raises(GrantRefused, match="not durable"):
            led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
        (mnt / "filler").unlink()
        kinds = [json.loads(p.read_text())["kind"] for p in sorted((mnt / "L/records").iterdir())]
        assert "GRANT_INTENT" not in kinds
    finally:
        subprocess.run(["umount", str(mnt)], check=False)


@pytest.mark.skipif(os.geteuid() != 0, reason="real ENOSPC needs a tmpfs mount (root)")
def test_enospc_on_close_outcome_taints_process_with_distinct_exit_code(tmp_path, operator):
    mnt = tmp_path / "small"
    _tmpfs(mnt, "256k")
    try:
        script = textwrap.dedent(f"""
            import json, os, sys
            sys.path.insert(0, {str(ROOT)!r})
            from core.provider_grant_ledger import *
            led = ProviderGrantLedger({str(mnt / 'L')!r}, {str(tmp_path / 'anchor')!r},
                                      operator_public_keys={{"op1": bytes.fromhex({operator[1].hex()!r})}})
            led.recover(lambda *a: None)
            h = led.begin_grant(provider="repo_patch", key_id="k1", effect_id="e1", attempt_id="a1")
            with open({str(mnt / 'filler')!r}, "wb") as fh:
                try:
                    while True:
                        fh.write(b"\\0" * 4096); fh.flush()
                except OSError:
                    pass
            r, w = os.pipe(); os.close(w); os.close(r)
            try:
                led.close_grant(h, r)
            except LedgerTainted as exc:
                os.unlink({str(mnt / 'filler')!r})
                refused = []
                for provider in ("repo_patch", "other"):
                    try:
                        led.begin_grant(provider=provider, key_id="k1", effect_id="e2", attempt_id="a1")
                    except LedgerTainted:
                        refused.append(provider)
                print(json.dumps({{"refused_while_tainted": refused, "restart": should_auto_restart(exc.exit_code)}}))
                sys.exit(exc.exit_code)
            sys.exit(0)
        """)
        res = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True, timeout=120,
                             env={"PATH": "/usr/bin:/bin"})
        assert res.returncode == EXIT_LEDGER_TAINTED, res.stderr[-800:]
        out = json.loads(res.stdout)
        assert out == {"refused_while_tainted": ["repo_patch", "other"], "restart": False}
        # after the tainted process exited, its intent without an end is an orphan -> latched
        marks: list = []
        led2 = ProviderGrantLedger(mnt / "L", tmp_path / "anchor", operator_public_keys={"op1": operator[1]})
        led2.recover(lambda e, a, r: marks.append(e))
        assert marks == ["e1"]
        with pytest.raises(GrantRefused):
            led2.begin_grant(provider="repo_patch", key_id="k1", effect_id="e3", attempt_id="a1")
    finally:
        subprocess.run(["umount", str(mnt)], check=False)


def test_strict_records_reject_duplicate_keys(tmp_path, operator):
    _suspect(tmp_path, operator)
    rec_path = sorted((tmp_path / "L/records").iterdir())[0]
    raw = rec_path.read_text()
    rec_path.write_text(raw[:-1] + ',"kind":"GRANT_CLOSED"}')
    pgl._PROCESS_TAINT.clear()
    with pytest.raises(LedgerTainted):
        _ledger(tmp_path, operator[1]).recover(lambda *a: None)
