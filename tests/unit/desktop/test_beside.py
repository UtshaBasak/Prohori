# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Beside the clock of Windows. No icon is shown and nothing is written into the registry here; the
real windows are tried by ``prohori-desktop --beside-test`` in every build."""

import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

assert sys.platform == "win32"  # collected on Windows only (tests/conftest.py)

import win32event

from prohori.desktop import beside_windows as b
from prohori.desktop.updates import WIDGETS, Updates


class Form:
    def __init__(self) -> None:
        self.hidden = False

    def Hide(self) -> None:  # noqa: N802 - as Windows Forms calls it
        self.hidden = True


def asked(reason: str = "UserClosing") -> Any:
    return SimpleNamespace(CloseReason=SimpleNamespace(ToString=lambda: reason), Cancel=False)


@pytest.fixture
def beside(tmp_path: Path) -> b.Beside:
    updates = Updates(tmp_path / "app.json")
    updates.add_widget("check")
    return b.Beside(lambda: "running", lambda _kind: None, updates, lambda: True)


def test_the_cross_puts_the_window_away_while_the_icon_is_there(beside: b.Beside) -> None:
    form, event = Form(), asked()
    beside.closing(b.MAIN, form, event)
    assert (event.Cancel, form.hidden) == (False, False)  # without the icon it would be lost
    beside.there = True
    beside.closing(b.MAIN, form, event)
    assert (event.Cancel, form.hidden) == (True, True)


@pytest.mark.parametrize("reason", ["WindowsShutDown", "TaskManagerClosing", "None"])
def test_windows_is_never_stood_in_the_way(beside: b.Beside, reason: str) -> None:
    beside.there = True
    event = asked(reason)
    beside.closing(b.MAIN, Form(), event)
    beside.closing("check", Form(), event)
    assert not event.Cancel
    assert beside.updates.choices().widgets == ["check"]  # it comes back at the next start


def test_a_closed_widget_is_no_longer_wanted(beside: b.Beside) -> None:
    beside.there = True
    event = asked()
    beside.closing("check", Form(), event)
    assert event.Cancel
    assert beside.updates.choices().widgets == []


def test_leaving_closes_everything(beside: b.Beside) -> None:
    beside.there = True
    ended: list[str] = []
    beside.windows = {b.MAIN: SimpleNamespace(destroy=lambda: ended.append("main"))}
    beside.leave()
    event = asked()
    beside.closing(b.MAIN, Form(), event)
    assert (event.Cancel, ended) == (False, ["main"])
    assert beside.opened.is_set()  # whoever still waits for a window goes on, and ends


def test_a_place_is_kept_as_long_as_there_is_a_screen() -> None:
    there = b._place("status", None, (360, 330))
    assert b._place("status", there, (360, 330)) == there
    assert b._place("status", (90000, 90000), (360, 330)) == there
    places = {b._place(kind, None, (360, 330)) for kind in WIDGETS}
    assert len(places) == len(WIDGETS)  # none lies on another


def test_a_second_app_brings_up_the_first() -> None:
    name = "Local\\Prohori-of-a-test"
    first = b.Only(name)
    shown, left = threading.Event(), threading.Event()
    first.listen(shown.set, left.set)
    second = b.Only(name)
    try:
        assert (first.first, second.first) == (True, False)
        second.ask_the_first()
        assert shown.wait(5)
        assert not left.is_set()
        win32event.SetEvent(second._quit)  # as the installer does
        assert left.wait(5)
    finally:
        second.close()
        first.close()


class Registry:
    """In the place of the user's registry."""

    HKEY_CURRENT_USER, REG_SZ = 1, 1

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def __enter__(self) -> "Registry":
        return self

    def __exit__(self, *_: object) -> None: ...

    def OpenKey(self, *_: object) -> "Registry":  # noqa: N802
        return self

    CreateKey = OpenKey

    def QueryValueEx(self, _key: object, name: str) -> tuple[str, int]:  # noqa: N802
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name], 1

    def SetValueEx(self, _key: object, name: str, _z: int, _t: int, value: str) -> None:  # noqa: N802
        self.values[name] = value

    def DeleteValue(self, _key: object, name: str) -> None:  # noqa: N802
        if self.values.pop(name, None) is None:
            raise FileNotFoundError(name)


def test_starting_with_windows(beside: b.Beside, monkeypatch: pytest.MonkeyPatch) -> None:
    registry = Registry()
    monkeypatch.setattr(b, "winreg", registry)
    assert not beside.starts()
    beside.start_with_pc(True)
    assert beside.starts()
    assert registry.values == {"Prohori": f'"{sys.executable}" --hidden'}
    beside.start_with_pc(False)
    beside.start_with_pc(False)
    assert registry.values == {}
    beside._can_start = lambda: False  # an unpacked archive, which any program may change
    beside.start_with_pc(True)
    assert registry.values == {}
    assert not b.installed_safely()  # this is Python, not the app


def test_the_library_no_longer_deletes_the_cookies() -> None:
    """The change goes into the library's inside, so a new version of it may need another."""
    import inspect

    edgechromium: Any = pytest.importorskip("webview.platforms.edgechromium")

    source = inspect.getsource(edgechromium.EdgeChrome)
    assert source.count("DeleteAllCookies") == 2
    assert "if _state['private_mode']:" in source
    before: Any = edgechromium.EdgeChrome.on_webview_ready
    try:
        b.keep_the_cookies()
        after: Any = edgechromium.EdgeChrome.on_webview_ready
        assert after.keeps
        b.keep_the_cookies()
        assert edgechromium.EdgeChrome.on_webview_ready is after
    finally:
        setattr(edgechromium.EdgeChrome, "on_webview_ready", before)  # noqa: B010
