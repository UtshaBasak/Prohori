# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Switching the protection on, pausing it and taking it away. Nothing is installed here: the
words for the administrator are looked at, not run."""

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from prohori.cli.service import SYSMON_TERMS
from prohori.desktop.acts import Acts
from prohori.desktop.guardian import Guardian, brought_along
from prohori.desktop.plans import ActError
from prohori.endpoint.sensors.sysmon import Feature, SysmonState
from prohori.endpoint.service import admin
from prohori.endpoint.service.layout import EXE_NAME, ServiceState
from prohori.ui.pc import ThisPc
from tests.unit.desktop.test_acts import EXE, Prompt, acts, browser, follow, make, service
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page
from tests.unit.ui.test_pc import Watched

__all__ = ["access", "acts", "browser", "make", "service", "tokens"]  # fixtures
NONE = ServiceState(installed=False)
RUNNING = ServiceState(installed=True, state="running")
STOPPED = ServiceState(installed=True, state="stopped")
SID = "S-1-5-21-1-2-3-1001"


@pytest.fixture
def build(tmp_path: Path) -> Path:
    folder = tmp_path / "app" / "service"
    folder.mkdir(parents=True)
    (folder / EXE_NAME).write_bytes(b"MZ")
    return folder


class Started:
    def __init__(self) -> None:
        self.calls: list[tuple[Path, list[str]]] = []
        self.answer = 0

    def __call__(self, executable: Path, words: list[str]) -> int:
        self.calls.append((executable, words))
        return self.answer


@pytest.fixture
def started() -> Started:
    return Started()


@pytest.fixture
def pages(
    make: Callable[[Acts | None, ThisPc], Browser], started: Started, tmp_path: Path
) -> Callable[..., Browser]:
    def of(state: ServiceState, build: Path | None, sysmon: Feature = Feature.UNKNOWN) -> Browser:
        guardian = Guardian(lambda: state, lambda: build, lambda: SID, lambda: SysmonState(sysmon))
        pc = ThisPc(lambda: None, tmp_path / "none")
        return make(Acts(pc, lambda: EXE, started, guardian), pc)

    return of


def test_it_is_turned_on_with_what_came_along(
    pages: Callable[..., Browser], started: Started, build: Path
) -> None:
    browser = pages(NONE, build)
    assert "Turn on protection" in browser.get("/").text
    answer = follow(browser, "/pc", "watch")
    assert (answer.status_code, answer.headers["location"]) == (303, "/pc")
    ((program, words),) = started.calls
    assert program == build / EXE_NAME
    assert words == [
        "--admin", "install", "--source", str(build.resolve()), "--user-sid", SID
    ]  # fmt: skip
    assert admin.parse(words[1:]).action == "install"  # the service's program understands them


def test_one_that_is_there_is_only_started(
    pages: Callable[..., Browser], started: Started, build: Path
) -> None:
    browser = pages(STOPPED, build)
    text = browser.get("/pc").text
    assert "Take it off this PC" in text
    assert Page(text).problems == []
    follow(browser, "/pc", "watch")
    follow(browser, "/pc", "leave")
    assert started.calls == [(EXE, ["--admin", "start"]), (EXE, ["--admin", "uninstall"])]


def test_without_the_build_the_way_is_told(pages: Callable[..., Browser]) -> None:
    browser = pages(NONE, None)
    text = browser.get("/pc").text
    assert "Turn on protection" not in text
    assert "prohori service status" in text
    assert "did not come with this app" in browser.get("/act?do=watch&about=pc").text


def test_a_running_one_is_paused_or_taken_off(
    browser: Browser, acts: Acts, service: tuple[Watched, Prompt]
) -> None:
    acts.guardian = Guardian(
        lambda: RUNNING, lambda: None, lambda: SID, lambda: SysmonState(Feature.DISABLED)
    )
    for do, words in (
        ("pause", ["--admin", "stop"]),
        ("leave", ["--admin", "uninstall"]),
        ("sysmon", ["--admin", "sysmon", "--accept-eula"]),
    ):
        assert follow(browser, "/pc", do).status_code == 303
        assert service[1].started[-1] == words
    assert "watches this PC already" in browser.get("/act?do=watch&about=pc").text


@pytest.mark.parametrize(
    ("state", "do", "said"),
    [
        (NONE, "pause", "is not on this PC"),
        (NONE, "leave", "is not on this PC"),
        (NONE, "sysmon", "is not on this PC"),
        (STOPPED, "pause", "paused already"),
        (RUNNING, "sysmon", "nothing to set up"),
    ],
)
def test_what_makes_no_sense(
    pages: Callable[..., Browser], started: Started, state: ServiceState, do: str, said: str
) -> None:
    assert said in pages(state, None).get(f"/act?do={do}&about=pc").text
    assert started.calls == []


def test_a_restart_is_asked_for(acts: Acts, started: Started) -> None:
    acts.guardian = Guardian(
        lambda: RUNNING, lambda: None, lambda: SID, lambda: SysmonState(Feature.DISABLED)
    )
    acts.run_admin = started
    started.answer = int(admin.AdminExit.RESTART_NEEDED)
    planned = acts.plan("sysmon", "pc")
    assert "restart" in planned.risk
    assert SYSMON_TERMS in planned.what
    with pytest.raises(ActError, match="has to be restarted"):
        acts.do(planned)


def test_what_came_along_lies_beside_the_app(build: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert brought_along() is None
    monkeypatch.setattr(sys, "executable", str(build.parent / "prohori-desktop.exe"))
    assert brought_along() == build
