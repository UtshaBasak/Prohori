# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Every command is in the app, or somebody said why not."""

import pytest

from prohori.desktop.coverage import NOT_HERE, PLACES, pieces, place_of
from prohori.desktop.tools import TOOLS
from prohori.intel.catalogue import BUILTIN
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


@pytest.mark.parametrize(
    ("command", "page"),
    [
        ("intel update phishing-database", "/tool/lists-fetch"),
        ("respond undo act-1", "/pc/actions"),
        ("respond waiting", "/pc"),
        ("help-me", "/help"),
        ("vault list", "/files"),
        ("policy explain", None),
        ("no such command", None),
    ],
)
def test_a_command_leads_to_its_page(command: str, page: str | None) -> None:
    place = place_of(command)
    assert (place[1] if place else None) == page


def test_only_known_commands_become_links() -> None:
    text = "a `b` c; `prohori help-me` leads you, `prohori policy explain` does not"
    before, link, after = pieces(text)
    assert before == ("a `b` c; ", "")
    assert link == ("Help", "/help")
    assert after == (" leads you, `prohori policy explain` does not", "")
    assert pieces("") == []


def test_every_list_a_note_names_is_fetched() -> None:
    assert set(TOOLS["lists-fetch"].always) == set(BUILTIN)
