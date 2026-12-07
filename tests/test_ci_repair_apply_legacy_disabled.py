import pytest

from scripts import ci_repair_apply


def test_legacy_single_shot_repair_entrypoint_is_disabled():
    with pytest.raises(SystemExit, match="legacy ci_repair_apply.py is disabled"):
        ci_repair_apply.main()
