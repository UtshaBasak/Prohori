# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Copied addresses, the network switch and the state on the home page. No test reads the clipboard
of the PC it runs on; Windows' own is tried on GitHub's machine only."""

import importlib
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from prohori.desktop.acts import Acts
from prohori.desktop.copied import Copied, Swap, Watcher, kind_of, shortened
from prohori.ui.pc import NotAnsweredError, ThisPc
from tests.unit.desktop.test_acts import Prompt, acts, browser, follow, make, service
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page
from tests.unit.ui.test_pc import Watched

__all__ = ["access", "acts", "browser", "make", "service", "tokens"]  # fixtures

#: Made-up or published examples; no one's account.
MINE = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
THEIRS = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
IBAN, OTHER_IBAN = "GB82 WEST 1234 5698 7654 32", "DE89370400440532013000"


class Board:
    """A clipboard for the tests."""

    def __init__(self) -> None:
        self.count = 0
        self.now = 100.0
        self.held: Copied | None = None
        self.reads = 0

    def put(self, text: str, owner: str = "") -> None:
        self.count += 1
        self.held = Copied(text, owner)

    def number(self) -> int:
        return self.count

    def read(self) -> Copied | None:
        self.reads += 1
        return self.held


@pytest.fixture
def board() -> Board:
    return Board()


@pytest.fixture
def told() -> list[Swap]:
    return []


@pytest.fixture
def watcher(board: Board, told: list[Swap]) -> Watcher:
    return Watcher(board, told.append, clock=lambda: board.now)


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (MINE, "Bitcoin"),
        (f"  {THEIRS}\n", "Bitcoin"),
        ("0x" + "a1" * 20, "Ethereum"),
        ("T" + "x" * 33, "Tron"),
        (IBAN, "bank account (IBAN)"),
        (OTHER_IBAN, "bank account (IBAN)"),
        ("GB82 WEST 1234 5698 7654 33", ""),  # its check digits are wrong
        ("hello", ""),
        ("", ""),
        (f"pay {MINE} now", ""),
        ("1" * 5000, ""),
        ("0x" + "a1" * 32, ""),
    ],
)
def test_what_is_an_address(text: str, kind: str) -> None:
    assert kind_of(text) == kind


def test_an_exchange_is_told(watcher: Watcher, board: Board, told: list[Swap]) -> None:
    board.put(MINE, "chrome.exe")
    watcher.look()
    board.now += 0.2
    board.put(THEIRS, "helper.exe")
    watcher.look()
    (swap,) = told
    assert swap == watcher.last
    assert (swap.kind, swap.program) == ("Bitcoin", "helper.exe")
    assert MINE not in repr(swap)
    assert swap.before == "bc1qw5…v8f3t4"


@pytest.mark.parametrize(
    ("second", "owner", "later"),
    [
        (THEIRS, "chrome.exe", 0.2),  # the same program: the person copied again
        (THEIRS, "helper.exe", 5.0),  # long after: the person again
        (MINE, "helper.exe", 0.2),  # a clipboard manager put the same text there
        (f"{MINE}\n", "helper.exe", 0.2),
        ("a note", "helper.exe", 0.2),
        (IBAN, "helper.exe", 0.2),  # another kind
    ],
)
def test_ordinary_copying_is_not(
    watcher: Watcher, board: Board, told: list[Swap], second: str, owner: str, later: float
) -> None:
    board.put(MINE, "chrome.exe")
    watcher.look()
    board.now += later
    board.put(second, owner)
    watcher.look()
    assert told == []


def test_a_bank_account_and_an_unknown_hand(
    watcher: Watcher, board: Board, told: list[Swap]
) -> None:
    board.put(IBAN)
    watcher.look()
    board.put(OTHER_IBAN)
    watcher.look()
    assert [s.kind for s in told] == ["bank account (IBAN)"]


def test_an_address_is_not_kept(watcher: Watcher, board: Board) -> None:
    board.put(MINE)
    watcher.look()
    assert MINE in str(vars(watcher))
    board.now += 3
    watcher.look()
    assert MINE not in str(vars(watcher)["_held"])
    assert board.reads == 1  # nothing changed, so nothing was read again
    board.put(MINE)
    watcher.look()
    watcher.stop()
    assert MINE not in str(vars(watcher)["_held"])


def test_it_runs_and_ends(board: Board, told: list[Swap]) -> None:
    watcher = Watcher(board, told.append)
    watcher.start()
    board.put(MINE, "a.exe")
    until = time.monotonic() + 10
    while board.reads < 1 and time.monotonic() < until:
        time.sleep(0.01)
    board.put(THEIRS, "b.exe")
    while not told and time.monotonic() < until:
        time.sleep(0.01)
    watcher.stop()
    assert len(told) == 1


def test_short_forms_say_little() -> None:
    assert len(shortened(MINE)) == 13


@pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true",
    reason="reads the clipboard: on GitHub's Windows only",
)
def test_the_clipboard_of_windows() -> None:
    windows: Any = importlib.import_module("prohori.desktop.copied_windows")
    board = windows.WindowsClipboard()
    before = board.number()
    subprocess.run(["clip.exe"], input=MINE, text=True, check=True)  # noqa: S607 - Windows' own
    assert board.number() != before
    found = board.read()
    assert found is not None
    assert kind_of(found.text) == "Bitcoin"


# ---------------------------------------------------------------------- the pages


def _desk(browser: Browser) -> object:
    return browser.app.app.routes[-1].endpoint.__self__.desk


def test_the_switch_and_the_warning(browser: Browser, watcher: Watcher, board: Board) -> None:
    import re

    assert 'id="copied"' not in browser.get("/settings").text  # not possible on this system
    desk = _desk(browser)
    desk.copied = watcher  # type: ignore[attr-defined]
    started: list[str] = []
    watcher.start = lambda: started.append("on")  # type: ignore[method-assign]
    text = browser.get("/settings").text
    assert 'id="copied"' in text
    proof = re.findall(r'name="proof" value="(\w+)"', text)[0]
    browser.ask("POST", "/settings", data={"proof": proof, "copied": "on"})
    assert started == ["on"]
    assert 'value="on" checked' in browser.get("/settings").text
    browser.ask("POST", "/settings", data={"proof": proof})
    assert started == ["on"]
    board.put(MINE, "chrome.exe")
    watcher.look()
    board.put(THEIRS, "<script>.exe")
    watcher.look()
    home = browser.get("/").text
    assert "A copied address was exchanged" in home
    assert "&lt;script&gt;.exe" in home
    assert MINE not in home
    assert Page(home).problems == []


def test_the_doors_are_closed_and_opened(browser: Browser, service: tuple[Watched, Prompt]) -> None:
    client, prompt = service
    client.instead["checkup_fixes"] = {"in_effect": []}
    assert "Not closed by Prohori" in browser.get("/network").text
    assert follow(browser, "/network", "fix").headers["location"] == "/network"
    client.instead["checkup_fixes"] = {"in_effect": [{"fix": "neighbours", "time": "2026"}]}
    text = browser.get("/network").text
    assert "Closed</span>" in text
    assert text.count("file sharing") == 1
    assert Page(text).problems == []
    assert follow(browser, "/network", "unfix").status_code == 303
    assert [w[1:] for w in prompt.started] == [
        ["checkup-fix", "--fix", "neighbours"],
        ["checkup-fix", "--fix", "neighbours", "--undo"],
    ]


def test_the_home_page_says_how_it_stands(
    browser: Browser,
    service: tuple[Watched, Prompt],
    make: Callable[[Acts | None, ThisPc], Browser],
    tmp_path: Path,
) -> None:
    client, _ = service
    client.instead["checkup"] = {"latest": None}
    text = browser.get("/").text
    assert "1 thing needs your attention" in text
    assert Page(text).problems == []
    client.instead["proposals"] = []
    assert "This PC is watched, and nothing needs you" in browser.get("/").text
    client.instead["status"] = OSError(5, "gone")
    assert "does not answer" in browser.get("/").text
    without = make(None, ThisPc(lambda: None, tmp_path))
    assert "This PC is not watched by Prohori" in without.get("/").text
    with pytest.raises(NotAnsweredError):
        ThisPc(lambda: client, tmp_path).status()


def test_a_fix_can_be_undone_from_the_checkup(
    browser: Browser, service: tuple[Watched, Prompt]
) -> None:
    from prohori.endpoint.checkup.fixes import FIXES

    client, prompt = service
    fix = next(iter(FIXES))
    client.instead["checkup"] = {"latest": {"time": "2026-12-26", "results": []}}
    client.instead["checkup_fixes"] = {"in_effect": [{"fix": fix, "time": "2026"}]}
    assert follow(browser, "/pc/checkup", "unfix").headers["location"] == "/pc/checkup"
    assert prompt.started == [["--admin", "checkup-fix", "--fix", fix, "--undo"]]
