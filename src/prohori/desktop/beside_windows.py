# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The app beside the clock of Windows: an icon that shows that Prohori is there, opens the window
and closes the app. The window can then be closed without ending the app, and the app can start with
Windows. The protection itself is a service and needs none of this.

One app runs for each person signed in: opening it again brings the first one's window up.
"""

import contextlib
import faulthandler
import os
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import winreg

import pywintypes
import win32api
import win32con
import win32event
import win32gui
import win32process
import winerror

from prohori.desktop.guardian import swappable
from prohori.desktop.updates import WIDGETS, Choices, Place, Updates

#: Of this sign-in only: ``Local\\`` is not shared with other people on the PC. The installer sets
#: the last one, too (``packaging/windows.iss``).
NAME = "Local\\Prohori-app"
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE = "Prohori"
HIDDEN = "--hidden"
#: The types of the icon and its menu are wrong or missing in the stubs.
_gui: Any = win32gui
_CLASS = "ProhoriBesideTheClock"
_SHIELD = 32518  # IDI_SHIELD
_CALLED = win32con.WM_APP + 1
_FOLLOW = win32con.WM_APP + 2
_OPEN, _QUIT = 1, 2
MAIN = "main"
#: Why a window closes: a person pressed the cross. Whatever Windows wants is not stood in the way.
BY_A_PERSON = "UserClosing"


def _place(kind: str, kept: Place | None, size: Place) -> Place:
    """Where a widget goes, in points of the screen: where it was, if there still is a screen, or
    else at the right edge, one below the other and then in a second row."""
    if kept is not None and win32api.MonitorFromPoint(kept, win32con.MONITOR_DEFAULTTONULL):
        return kept
    screen = win32api.MonitorFromPoint((0, 0), win32con.MONITOR_DEFAULTTOPRIMARY)
    _left, top, right, _bottom = win32api.GetMonitorInfo(screen)["Work"]
    row, column = list(WIDGETS).index(kind) % 2, list(WIDGETS).index(kind) // 2
    width, height = size
    return int(right) - (column + 1) * (width + 24), int(top) + 24 + row * (height + 24)


def _small(form: Any, kind: str, kept: Choices) -> None:  # noqa: ANN401 - of Windows Forms
    """A thin bar to move and close it, and no place of its own in the task bar."""
    from System.Drawing import Point  # type: ignore[import-not-found]
    from System.Windows.Forms import (  # type: ignore[import-not-found]
        FormBorderStyle,
        FormStartPosition,
    )

    form.FormBorderStyle = FormBorderStyle.FixedToolWindow
    # Not by ShowInTaskbar: that makes the window anew, under the page that is being drawn in it.
    handle = form.Handle.ToInt32()
    style = win32gui.GetWindowLong(handle, win32con.GWL_EXSTYLE) & ~win32con.WS_EX_APPWINDOW
    win32gui.SetWindowLong(handle, win32con.GWL_EXSTYLE, style)
    form.TopMost = kept.on_top
    form.StartPosition = FormStartPosition.Manual
    x, y = _place(kind, kept.places.get(kind), (int(form.Width), int(form.Height)))
    form.Location = Point(x, y)


def keep_the_cookies() -> None:
    """The library of the window deletes all cookies each time it makes a window: a widget would
    lock the app's window out. Its folder is new at each start and gone at the end, so
    there is nothing old to delete."""
    from webview.platforms import edgechromium

    library: Any = edgechromium  # what is changed here is none of its promises
    ready = library.EdgeChrome.on_webview_ready
    if getattr(ready, "keeps", False):
        return

    def on_ready(self: Any, sender: Any, args: Any) -> None:  # noqa: ANN401 - of the library
        kept = library._state
        library._state = {**kept, "private_mode": False}  # asked for that only
        try:
            ready(self, sender, args)
        finally:
            library._state = kept

    on_ready.keeps = True  # type: ignore[attr-defined]
    library.EdgeChrome.on_webview_ready = on_ready


def _later(window: Any, do: Callable[[Any], None]) -> None:  # noqa: ANN401 - of pywebview
    """Do it to the window in the thread the window lives in, and do not wait: whoever waits for
    that thread while it waits for something else stands still for ever."""
    from System import Action  # type: ignore[import-not-found]

    form = window.native
    with contextlib.suppress(Exception):  # it is not made yet, or closed by now
        form.BeginInvoke(Action(lambda: do(form)))


def _bring_up(form: Any) -> None:  # noqa: ANN401
    from System.Windows.Forms import FormWindowState

    form.Show()
    if form.WindowState == FormWindowState.Minimized:
        form.WindowState = FormWindowState.Normal
    form.Activate()


def _over_others(form: Any, on: bool) -> None:  # noqa: ANN401
    if form.TopMost != on:
        form.TopMost = on


class Only:
    """Whether this is the only app of this person, and what the others ask of it."""

    def __init__(self, name: str = NAME) -> None:
        self._show = win32event.CreateEvent(None, False, False, f"{name}-show")
        self._quit = win32event.CreateEvent(None, False, False, f"{name}-quit")
        self._end = win32event.CreateEvent(None, True, False, None)
        self._mutex = win32event.CreateMutex(None, False, name)  # type: ignore[arg-type]
        self.first = win32api.GetLastError() != winerror.ERROR_ALREADY_EXISTS

    def ask_the_first(self) -> None:
        win32event.SetEvent(self._show)

    def listen(self, show: Callable[[], None], leave: Callable[[], None]) -> None:
        def go() -> None:
            # the one first in this list is told first
            handles = [self._end, self._quit, self._show]
            while True:
                got = win32event.WaitForMultipleObjects(handles, False, win32event.INFINITE)
                if got == win32event.WAIT_OBJECT_0:
                    return
                (leave if got == win32event.WAIT_OBJECT_0 + 1 else show)()

        threading.Thread(target=go, name="prohori-only", daemon=True).start()

    def close(self) -> None:
        win32event.SetEvent(self._end)
        self._mutex.Close()


class Beside:
    """The icon, with a window of its own that nobody sees, in a thread of its own; and the windows
    of the app, which it brings up and puts away."""

    def __init__(
        self,
        state: Callable[[], str],
        make: Callable[[str], Any],
        updates: Updates,
        can_start: Callable[[], bool] | None = None,
    ) -> None:
        self.state = state
        self.make = make
        self.updates = updates
        self._can_start = can_start or installed_safely
        #: The windows there are, seen or put away: ``main`` and the widgets.
        self.windows: dict[str, Any] = {}
        self.leaving = False
        #: Whether the icon really is there: without it nobody could get a window back.
        self.there = False
        self.wanted = False
        self.opened = threading.Event()
        self._drawing = False
        self._ready = threading.Event()
        self._handle = 0
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ the windows

    def start(self) -> None:
        threading.Thread(target=self._go, name="prohori-beside", daemon=True).start()
        self._ready.wait(5)

    def first(self, hidden: bool) -> bool:
        """Make the windows to begin with; false if the app was ended before there was one."""
        keep_the_cookies()
        chosen = self.updates.choices()
        kinds = [w for w in WIDGETS if w in chosen.widgets]
        if not hidden or not self.there:
            kinds.insert(0, MAIN)
        if not kinds:
            self.opened.wait()  # no window, and none of its memory, before somebody wants one
            if self.leaving:
                return False
            kinds = [MAIN]
        with self._lock:
            for kind in kinds:
                self._make(kind)
            self._drawing = True
        return True

    def _make(self, kind: str) -> None:
        window = self.make(kind)
        self.windows[kind] = window

        def made(form: Any) -> None:  # noqa: ANN401 - of Windows Forms
            form.FormClosing += lambda sender, asked: self.closing(kind, sender, asked)
            if kind in WIDGETS:
                _small(form, kind, self.updates.choices())
                form.ResizeEnd += lambda *_: self._moved(kind, form)
                _later(window, lambda own: own.Show())  # it was made unseen, to be put in place

        def gone(*_: object) -> None:
            self.windows.pop(kind, None)

        window.events.closed += gone
        if window.native is not None:  # beside others that are drawn, it is made at once
            _later(window, made)
        else:
            window.events.before_show += lambda *_: made(window.native)

    def follow(self, stay: bool) -> None:
        """Show the icon and the widgets that are chosen, and put the others away."""
        self.wanted = stay
        if self._handle:
            win32gui.SendMessage(self._handle, _FOLLOW, 0, 0)
        now = self.updates.choices()
        for kind in WIDGETS:
            if kind in now.widgets:
                self._bring(kind)
            elif kind in self.windows:
                _later(self.windows[kind], lambda form: form.Hide())
        for kind, window in list(self.windows.items()):
            if kind in WIDGETS:
                _later(window, lambda form: _over_others(form, now.on_top))

    def show(self, page: str = "") -> None:
        """Bring the window of the app up, at ``page`` if one is named."""
        self.opened.set()
        self._bring(MAIN)
        if page and MAIN in self.windows:
            with contextlib.suppress(Exception):
                window = self.windows[MAIN]
                window.load_url(page)

    def _bring(self, kind: str) -> None:
        with self._lock:
            if not self._drawing:
                return
            if kind not in self.windows:
                self._make(kind)
                return
            window = self.windows[kind]
        _later(window, _bring_up if kind == MAIN else lambda form: form.Show())

    def leave(self) -> None:
        self.leaving = True
        self.opened.set()
        for window in list(self.windows.values()):
            with contextlib.suppress(Exception):
                window.destroy()

    def closing(self, kind: str, form: Any, asked: Any) -> None:  # noqa: ANN401 - Windows Forms
        """A window is to be closed. The app's is put away, if the icon can bring it back; a widget
        is no longer wanted, and the settings can bring it back."""
        if self.leaving or asked.CloseReason.ToString() != BY_A_PERSON:
            return
        if kind in WIDGETS:
            with contextlib.suppress(OSError):
                self.updates.drop_widget(kind)
        if self.there or (kind in WIDGETS and MAIN in self.windows):
            asked.Cancel = True
            form.Hide()

    def _moved(self, kind: str, form: Any) -> None:  # noqa: ANN401
        with contextlib.suppress(OSError):
            self.updates.keep_place(kind, (int(form.Location.X), int(form.Location.Y)))

    def stop(self) -> None:
        self.leaving = True
        if self._handle:
            with contextlib.suppress(pywintypes.error):
                win32gui.PostMessage(self._handle, win32con.WM_CLOSE, 0, 0)

    # ------------------------------------------------------------------ starting with Windows

    @property
    def can_start(self) -> bool:
        return self._can_start()

    def starts(self) -> bool:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as key:
                return bool(winreg.QueryValueEx(key, VALUE)[0])
        except OSError:
            return False

    def start_with_pc(self, on: bool) -> None:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as key:
            if on and self.can_start:
                line = f'"{sys.executable}" {HIDDEN}'
                winreg.SetValueEx(key, VALUE, 0, winreg.REG_SZ, line)
            elif not on:
                with contextlib.suppress(FileNotFoundError):
                    winreg.DeleteValue(key, VALUE)

    # ------------------------------------------------------------------ the icon

    def _go(self) -> None:
        shape = _gui.WNDCLASS()
        shape.lpszClassName = _CLASS
        shape.hInstance = win32api.GetModuleHandle(None)
        again = win32gui.RegisterWindowMessage("TaskbarCreated")  # Explorer was started again
        shape.lpfnWndProc = {
            _CALLED: self._called,
            _FOLLOW: self._follow,
            again: self._follow,
            win32con.WM_COMMAND: self._chosen,
            win32con.WM_DESTROY: self._gone,
        }
        with contextlib.suppress(pywintypes.error):  # it is known already
            _gui.RegisterClass(shape)
        self._handle = _gui.CreateWindow(
            _CLASS, "Prohori", 0, 0, 0, 0, 0, 0, 0, shape.hInstance, None
        )
        self._follow()
        self._ready.set()
        win32gui.PumpMessages()

    def _follow(self, *_: object) -> int:
        what = (self._handle, 0)
        if self.wanted:
            flags = win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP
            shown = (*what, flags, _CALLED, _icon(), "Prohori")
            try:
                _gui.Shell_NotifyIcon(win32gui.NIM_ADD, shown)
                self.there = True
            except pywintypes.error:  # it is there already, or there is no place for icons
                try:
                    _gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, shown)
                    self.there = True
                except pywintypes.error:
                    self.there = False
        else:
            self._take_away()
        return 0

    def _take_away(self) -> None:
        with contextlib.suppress(pywintypes.error):
            _gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (self._handle, 0))
        self.there = False

    def _gone(self, *_: object) -> int:
        self._take_away()
        self._handle = 0
        win32gui.PostQuitMessage(0)
        return 0

    def _called(self, _handle: int, _message: int, _word: int, what: int) -> int:
        if what == win32con.WM_LBUTTONUP:
            self.show()
        elif what == win32con.WM_RBUTTONUP:
            self._menu()
        return 0

    def _menu(self) -> None:
        menu = _gui.CreatePopupMenu()
        on = self.state() == "running"
        said = "Protection is on" if on else "Protection is off"
        _gui.AppendMenu(menu, win32con.MF_STRING | win32con.MF_GRAYED, 0, said)
        _gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
        _gui.AppendMenu(menu, win32con.MF_STRING, _OPEN, "Open Prohori")
        end = "Close the app (the protection goes on)" if on else "Close the app"
        _gui.AppendMenu(menu, win32con.MF_STRING, _QUIT, end)
        # Windows wants the window in front, or the menu would not go away again.
        with contextlib.suppress(pywintypes.error):
            win32gui.SetForegroundWindow(self._handle)
        x, y = _gui.GetCursorPos()
        _gui.TrackPopupMenu(menu, win32con.TPM_RIGHTBUTTON, x, y, 0, self._handle, None)
        win32gui.PostMessage(self._handle, win32con.WM_NULL, 0, 0)
        _gui.DestroyMenu(menu)

    def _chosen(self, _handle: int, _message: int, word: int, _more: int) -> int:
        choice = win32api.LOWORD(word)
        if choice == _OPEN:
            self.show()
        elif choice == _QUIT:
            self.leave()
        return 0


def installed_safely() -> bool:
    """Whether no program of the user can put another in the place of the app. What starts by itself
    has to lie so."""
    return bool(getattr(sys, "frozen", False)) and not swappable(Path(sys.executable).parent)


def _icon() -> int:
    """The icon of the program itself."""
    with contextlib.suppress(pywintypes.error):
        _large, small = _gui.ExtractIconEx(sys.executable, 0)
        if small:
            return int(small[0])
    return int(_gui.LoadIcon(0, _SHIELD))


def trial(beside: Beside, drawn: Callable[[str], bool]) -> str:
    """For builds: what a person does with the icon, the window and a widget, on a real screen.
    What did not work, or nothing."""

    def seen(kind: str) -> bool:
        # Asking for the handle of a window that is still being made would make it here, in a thread
        # that answers nothing, and the window's own thread would wait for that for ever.
        window = beside.windows.get(kind)
        if not window or window.native is None or not window.native.IsHandleCreated:
            return False
        return bool(win32gui.IsWindowVisible(window.native.Handle.ToInt32()))

    def until(what: Callable[[], bool]) -> bool:
        for _ in range(150):
            with contextlib.suppress(Exception):
                if what():
                    return True
            time.sleep(0.2)
        return False

    def press_the_cross(kind: str) -> None:
        handle = beside.windows[kind].native.Handle.ToInt32()
        win32gui.PostMessage(handle, win32con.WM_SYSCOMMAND, win32con.SC_CLOSE, 0)

    def add(kind: str) -> None:
        beside.updates.add_widget(kind)
        beside.follow(True)

    steps: tuple[tuple[str, Callable[[], object], Callable[[], bool]], ...] = (
        ("the window", lambda: None, lambda: seen(MAIN) and drawn("/")),
        ("the icon", lambda: beside.follow(True), lambda: beside.there),
        ("putting it away", lambda: press_the_cross(MAIN), lambda: not seen(MAIN)),
        ("a widget", lambda: add("status"), lambda: seen("status") and drawn("/widget/status")),
        ("another one", lambda: add("check"), lambda: seen("check") and drawn("/widget/check")),
        (
            "the way back",
            lambda: win32gui.SendMessage(beside._handle, _CALLED, 0, win32con.WM_LBUTTONUP),
            lambda: seen(MAIN),
        ),
        (
            "taking a widget away",
            lambda: press_the_cross("check"),
            lambda: not seen("check") and beside.updates.choices().widgets == ["status"],
        ),
    )
    began = time.monotonic()
    told: list[str] = []
    closing = beside.closing

    def noted(kind: str, form: Any, asked: Any) -> None:  # noqa: ANN401
        why = asked.CloseReason.ToString()
        told.append(f"{time.monotonic() - began:.2f} closing {kind} {why} there={beside.there}")
        try:
            closing(kind, form, asked)
        except BaseException as error:
            told.append(f"raised {error!r}")
            raise
        told.append(f"{time.monotonic() - began:.2f} cancel={asked.Cancel} visible={form.Visible}")

    beside.closing = noted  # type: ignore[method-assign]

    def how() -> str:
        found: list[str] = []

        def one(handle: int, _: object) -> bool:
            if win32process.GetWindowThreadProcessId(handle)[1] == os.getpid():
                kind, title = win32gui.GetClassName(handle), win32gui.GetWindowText(handle)
                seen_now = win32gui.IsWindowVisible(handle)
                on = win32gui.IsWindowEnabled(handle)
                found.append(f"[{handle} {kind} '{title}' visible={seen_now} enabled={on}]")
            return True

        win32gui.EnumWindows(one, None)
        front = win32gui.GetForegroundWindow()
        return f"front={front} windows={' '.join(found)}"

    for name, do, good in steps:
        told.append(f"{time.monotonic() - began:.2f} do {name}")
        do()
        if not until(good):
            stacks = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
            with (stacks / f"stacks-{os.getpid()}-now.txt").open("w", encoding="utf-8") as out:
                faulthandler.dump_traceback(file=out)
            first = how()
            do()
            again = until(good)
            return f"{name}; {told}; {first}; the second time: {again}; {how()}"
    return ""
