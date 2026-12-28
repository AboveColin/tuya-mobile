"""The version stands in two places, and both must say the same."""

from importlib.metadata import version

import tuya_mobile


def test_the_package_knows_its_own_version() -> None:
    assert tuya_mobile.__version__ == version("tuya-mobile")
