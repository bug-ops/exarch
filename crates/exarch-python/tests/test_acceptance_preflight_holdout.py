"""Holdout case of test_acceptance_preflight.py."""

import pytest

import exarch


def test_preflight_unknown_value_names_the_setting():
    with pytest.raises(exarch.InvalidConfigurationError) as info:
        exarch.ExtractionOptions().with_preflight("sometimes")

    assert info.value.setting == "preflight"
