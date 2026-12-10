"""Validation errors describe the field without copying its contents."""

from __future__ import annotations

import pytest

from permspolicy import Allowlist, PermissionsPolicyError, parse_allow


@pytest.mark.parametrize("size", [20, 2000])
def test_bad_entry_stays_out_of_error_messages(size: int) -> None:
    marker = "fixture_" * size + "?"
    with pytest.raises(PermissionsPolicyError) as caught:
        Allowlist.of(marker)
    assert "fixture_" not in str(caught.value)
    assert len(str(caught.value)) < 100


def test_invalid_attribute_identifier_is_not_printed() -> None:
    with pytest.raises(PermissionsPolicyError) as caught:
        parse_allow("fixture_name? *", strict=True)
    assert "fixture_name" not in str(caught.value)
