"""B20 systemd assertions must not accept an unconfined process."""
from types import SimpleNamespace
import pytest
from scripts.dr_reset_os_e2e import systemd_properties,verify_systemd_process

def sample():
    return {"MainPID":"123","ActiveState":"active","SubState":"running","NoNewPrivileges":"yes",
            "ProtectSystem":"strict","ProtectHome":"yes","PrivateTmp":"yes",
            "RestrictAddressFamilies":"AF_UNIX","CapabilityBoundingSet":"","RestrictSUIDSGID":"yes",
            "Restart":"no","KillMode":"control-group"}, {"Uid":"1001 1001 1001 1001","NoNewPrivs":"1","CapEff":"0000000000000000","CapBnd":"0000000000000000","Seccomp":"2"}

def test_expected_instance_restrictions():
    p=systemd_properties("kernel",SimpleNamespace(pw_name="fixture-kernel",pw_gid=1002),"fixture-ipc","/run/ref/kernel","/run/ref/kernel-socket")
    assert "User=fixture-kernel" in p and "Group=1002" in p and "SupplementaryGroups=fixture-ipc" in p
    assert "ReadWritePaths=/run/ref/kernel /run/ref/kernel-socket" in p
    assert "PrivateTmp=yes" in p and "ProtectSystem=strict" in p and "CapabilityBoundingSet=" in p and "Restart=no" in p
    with pytest.raises(ValueError):systemd_properties("worker",SimpleNamespace(pw_name="worker",pw_gid=1002),"ipc","x","y")

def test_actual_expected_process():
    p,s=sample();verify_systemd_process(1001,p,s)

@pytest.mark.parametrize("key,value",[("MainPID","0"),("ActiveState","activating"),("NoNewPrivileges","no"),("ProtectSystem","no"),("ProtectHome","no"),("PrivateTmp","no"),("RestrictAddressFamilies","AF_UNIX AF_INET"),("CapabilityBoundingSet","cap_net_raw"),("Restart","always")])
def test_reject_incorrect_unit_property(key,value):
    p,s=sample();p[key]=value
    with pytest.raises(AssertionError):verify_systemd_process(1001,p,s)

@pytest.mark.parametrize("key,value",[("Uid","0 0 0 0"),("Uid","1001 0 1001 1001"),("NoNewPrivs","0"),("CapEff","01"),("CapBnd","01"),("Seccomp","0")])
def test_reject_unconfined_actual_pid(key,value):
    p,s=sample();s[key]=value
    with pytest.raises(AssertionError):verify_systemd_process(1001,p,s)
