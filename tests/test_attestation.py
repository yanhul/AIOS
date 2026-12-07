import inspect

import pytest

from core.attestation import (
    LegacyAttestationDisabled,
    issue_attestation,
    verify_attestation,
)


def test_shared_secret_attestation_api_is_disabled():
    assert "secret" not in inspect.signature(issue_attestation).parameters
    assert "secret" not in inspect.signature(verify_attestation).parameters

    with pytest.raises(LegacyAttestationDisabled, match="disabled"):
        issue_attestation({}, {})

    with pytest.raises(LegacyAttestationDisabled, match="disabled"):
        verify_attestation({}, {}, {})
