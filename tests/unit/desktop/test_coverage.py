# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Every command is in the app, or somebody said why not."""

from prohori.desktop.coverage import NOT_HERE, PLACES
from tests.unit.cli.test_cli_documented import COMMANDS
from tests.unit.desktop.test_acts import acts, browser, make, service
from tests.unit.ui.conftest import Browser, access, tokens

__all__ = ["access", "acts", "browser", "make", "service", "tokens"]  # fixtures


def test_no_command_is_forgotten() -> None:
    known = [*PLACES, *NOT_HERE]
    assert len(known) == len(set(known))
    assert set(known) == set(COMMANDS) | {"checkup"}


def test_a_reason_is_a_reason() -> None:
    assert all(len(why) > 30 for why in NOT_HERE.values())


def test_the_pages_are_there(browser: Browser) -> None:
    elsewhere = ("/files", "/agents", "/tool/")  # test_own.py and test_tools.py
    for path in sorted(p for p in set(PLACES.values()) if not p.startswith(elsewhere)):
        assert browser.get(path).status_code == 200, path
