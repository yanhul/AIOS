"""Sandbox-compatible profile of test_authority_ed25519::test_signer_rejects_key_owned_by_another_uid.

The original test creates a foreign-owned key with os.chown(euid + 1). Inside the EEA sandbox the
candidate has no CAP_CHOWN and only two mapped ids, so the kernel returns EINVAL for the unmapped
target (and EPERM for a mapped one); the original therefore errors there. That is intended: the
sandbox does not grant chown or a wider id map.

This profile checks the same property (the signer refuses a key file whose owner is not the signer
account) without chown, using an existing regular file owned by another uid. The original test is
unchanged and still runs where chown is permitted.
"""
import os
import sys

import pytest

from core.attestation import AttestationError, AuthoritySigner


def _foreign_owned_regular_file():
    for path in (os.path.realpath(sys.executable), "/etc/hostname", "/etc/passwd"):
        try:
            st = os.stat(path, follow_symlinks=False)
        except OSError:
            continue
        if os.path.isfile(path) and st.st_uid != os.geteuid() and os.access(path, os.R_OK):
            return path
    return None


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership is not available")
def test_signer_rejects_existing_key_owned_by_another_uid():
    path = _foreign_owned_regular_file()
    if path is None:
        pytest.skip("no readable regular file owned by another uid (process owns them all, e.g. host root); "
                    "covered by test_authority_ed25519::test_signer_rejects_key_owned_by_another_uid")
    with pytest.raises(AttestationError, match="owned by the signer service account"):
        AuthoritySigner.from_key_file(path)
