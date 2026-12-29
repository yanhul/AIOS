"""The actual Linux descriptor lifetime is a separate local-effect gate."""
import os
import subprocess
import sys
import pytest
from core.vnext_fence import transaction_lock
from core.vnext_authority import Denied,digest
from tests.dr_reset.test_receiver_reconciliation import recovery,handoff_env


def test_inherited_lock_survives_origin_close_until_recipient_closes(tmp_path):
    db=tmp_path/"db"
    with transaction_lock(db) as fd:
        child=subprocess.Popen([sys.executable,"-c","import os,sys;fd=int(sys.argv[1]);print('retained',flush=True);sys.stdin.read(1);os.close(fd)",str(fd)],
                               pass_fds=(fd,),stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        assert child.stdout.readline().strip()=="retained"
    try:
        # Origin's handle is closed; another process/open description still
        # cannot enter until the last inherited handle closes.
        with pytest.raises(TimeoutError):
            with transaction_lock(db,timeout=.1):pytest.fail("transferred lock released")
    finally:
        child.communicate("x",timeout=5)
    assert child.returncode==0
    with transaction_lock(db,timeout=.1):pass


def test_exact_receiver_transfer_requires_handoff_and_both_locks(recovery):
    h,sub,req,args,calls,_=recovery
    env=handoff_env(h,sub)
    body={"store":h.ledger.store_id,"effect":h.effect,"operation":sub["operation"],"receiver_instance":h.receiver.instance,"handoff_proof":digest(env)}
    q=h.sign("receiver","receiver-execute-local",body)
    with pytest.raises(Denied,match="handoff"):
        with h.kernel.cooperative_transfer_gate(q):pytest.fail("unprepared launch")
    h.kernel.prepare_receiver_handoff(env)
    with h.kernel.cooperative_transfer_gate(q) as (actual,deadline,fds):
        assert actual==sub and len(fds)==2
        retained=[os.dup(fd) for fd in fds]
    try:
        for path in (h.ledger.filename,h.anchor.filename):
            with pytest.raises(TimeoutError):
                with transaction_lock(path,timeout=.1):pytest.fail("local or W lock released")
    finally:
        for fd in retained:os.close(fd)
    assert h.anchor.receiver_reservation(h.ledger.store_id,sub["operation"],"receiver",h.receiver.instance,digest(sub))
    with pytest.raises(Denied,match="reserved"):
        with h.kernel.cooperative_transfer_gate(q):pytest.fail("duplicate reservation")


def test_real_scm_rights_transfers_two_cloexec_locks(tmp_path):
    import socket
    from core.vnext_ipc import send_fence_fds,recv_fence_fds
    paths=(tmp_path/"ledger",tmp_path/"witness")
    a,b=socket.socketpair()
    with a,b:
        with transaction_lock(paths[0]) as first,transaction_lock(paths[1]) as second:
            send_fence_fds(a,[first,second])
            retained=recv_fence_fds(b,2)
            assert all(not os.get_inheritable(fd) for fd in retained)
    try:
        for path in paths:
            with pytest.raises(TimeoutError):
                with transaction_lock(path,timeout=.1):pytest.fail("SCM_RIGHTS lock lost")
    finally:
        for fd in retained:os.close(fd)
    for path in paths:
        with transaction_lock(path,timeout=.1):pass
