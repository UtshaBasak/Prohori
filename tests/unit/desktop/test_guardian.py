# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Switching the protection on, pausing it and taking it away. Nothing is installed here: the
words for the administrator are looked at, not run."""

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from prohori.cli.service import SYSMON_TERMS
from prohori.desktop import guardian as guardians
from prohori.desktop.acts import Acts
from prohori.desktop.guardian import Guardian, brought_along
from prohori.desktop.plans import ActError
from prohori.endpoint.sensors.sysmon import Feature, SysmonState
from prohori.endpoint.service import admin
from prohori.endpoint.service.layout import EXE_NAME, Layout, ServiceState
from prohori.ui.pc import ThisPc
from prohori.version import __version__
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
        ("erase", ["--admin", "uninstall", "--remove-data"]),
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
        (NONE, "erase", "is not on this PC"),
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


@pytest.fixture
def old(acts: Acts, service: tuple[Watched, Prompt], build: Path) -> Acts:
    """A service of an earlier version runs; the app brought a newer one."""
    client = service[0]
    status = client.inner.send("status").result
    client.instead["status"] = {**status, "version": "1.0.0"}
    acts.guardian = Guardian(
        lambda: RUNNING, lambda: build, lambda: SID, lambda: SysmonState(Feature.UNKNOWN)
    )
    return acts


def test_an_older_protection_is_told_and_updated(
    browser: Browser, old: Acts, started: Started, build: Path
) -> None:
    old.run_admin = started
    for page in ("/", "/pc"):
        text = browser.get(page).text
        assert "The protection does not belong to this version of the app" in text
        assert "Update protection" in text
        assert Page(text).problems == []
    assert "nothing needs you" not in browser.get("/").text
    assert "1.0.0" in browser.get("/act?do=update&about=pc").text
    assert follow(browser, "/pc", "update").status_code == 303
    ((program, words),) = started.calls
    assert program == build / EXE_NAME
    assert words == ["--admin", "update", "--source", str(build.resolve())]
    assert admin.parse(words[1:]).action == "update"


def test_a_failed_update_says_that_the_old_one_is_back(old: Acts, started: Started) -> None:
    old.run_admin = started
    started.answer = int(admin.AdminExit.NOT_UPDATED)
    with pytest.raises(ActError, match="the one before was put back"):
        old.do(old.plan("update", "pc"))


def test_without_a_newer_build_there_is_no_button(browser: Browser, old: Acts) -> None:
    old.guardian.build = lambda: None
    text = browser.get("/pc").text
    assert "Update it where you installed it" in text
    assert "Update protection" not in text
    with pytest.raises(ActError, match="did not come with this app"):
        old.plan("update", "pc")


def test_one_of_the_same_version_is_left_alone(browser: Browser, acts: Acts) -> None:
    assert "older than this app" not in browser.get("/pc").text
    with pytest.raises(ActError, match="not older"):
        acts.plan("update", "pc")


def test_only_a_known_older_version_counts() -> None:
    guardian = Guardian(lambda: NONE, lambda: None)
    found = [guardian.outdated(v) for v in ("0.9.9", __version__, "999.0.0", "", "odd")]
    assert found == [True, False, False, False, False]


@pytest.mark.skipif(sys.platform != "win32", reason="only there a build comes with the app")
def test_another_build_of_the_same_version_counts(
    build: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A trial and the release may have the same number, and be different all the same."""
    layout = Layout(tmp_path / "installed", tmp_path / "data")
    runs = layout.install_dir / "1" / EXE_NAME
    runs.parent.mkdir(parents=True)
    runs.write_bytes((build / EXE_NAME).read_bytes())
    monkeypatch.setattr(guardians, "DEFAULT_LAYOUT", layout)
    guardian = Guardian(lambda: ServiceState(True, "running", 1, f'"{runs}"'), lambda: build)
    assert not guardian.outdated(__version__)
    runs.write_bytes(b"of the trial")
    assert guardian.outdated(__version__)
    assert not guardian.outdated("999.0.0")
    runs.unlink()
    assert not guardian.outdated(__version__)


def test_files_that_anybody_may_change_are_warned_about(
    old: Acts, build: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unpacked archive lies where every program of the user may write; the installer's folder
    does not."""
    words = "every program of yours may change"
    assert words in old.plan("update", "pc").risk
    old.guardian.query = lambda: NONE
    assert words in old.plan("watch", "pc").risk
    old.guardian.query = lambda: STOPPED
    assert words not in old.plan("watch", "pc").risk  # what is installed already is started

    def refuse(**_: object) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr("prohori.desktop.guardian.tempfile.TemporaryFile", refuse)
    old.guardian.query = lambda: RUNNING
    assert words not in old.plan("update", "pc").risk
    old.guardian.build = lambda: None
    assert old.guardian.warning() == ""
