# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori-desktop``: a window with Prohori's pages, and the server behind it while it is open."""

import argparse
import faulthandler
import os
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable, Sequence
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any

import uvicorn

from prohori.cli import service as service_cli
from prohori.desktop.acts import Acts
from prohori.desktop.checks import Checks, reports_folder
from prohori.desktop.copied import Watcher
from prohori.desktop.desk import Desk
from prohori.desktop.own import Own
from prohori.desktop.running import Runner, sweep
from prohori.desktop.services import FILE_NAME as SERVICES_FILE
from prohori.desktop.services import Services
from prohori.desktop.updates import FILE_NAME as APP_FILE
from prohori.desktop.updates import WIDGETS, Updates
from prohori.enrich import EnrichSettings, build_enricher
from prohori.intel.store import IntelStore
from prohori.learn.progress import FILE_NAME as LEARN_FILE
from prohori.learn.progress import Progress
from prohori.ownfolder import config_folder
from prohori.ui import server
from prohori.ui.access import Access, Guarded
from prohori.ui.data import FolderSource
from prohori.ui.lookup import Lookups
from prohori.ui.pages import build_app
from prohori.ui.pc import ThisPc
from prohori.ui.tokens import FILE_NAME, TokenFile
from prohori.version import __version__

HOST = "127.0.0.1"
START_SECONDS = 20.0
#: How long the window of a build may take to close when a program asks it to.
CLOSE_SECONDS = 15.0
#: Longer than all steps of the trial of the icon together may take.
TRIAL_SECONDS = 270
#: How long the app may take to tidy up after its window is closed.
TIDY_SECONDS = 20.0
#: What Windows keeps for a part that was taken away; not an address.
NO_VERSION = ".".join("0000")


class Backstage:
    """The server in a thread of its own; the window needs the first one."""

    def __init__(self, desk: Desk, port: int = server.DEFAULT_PORT) -> None:
        try:
            self.listener = server.listen(HOST, port)
        except server.AddressError:  # another window, or prohori ui: any free port does as well
            self.listener = server.listen(HOST, 0)
        self.access = Access(self.listener.getsockname()[1])
        # No .env of whatever folder the app was started in: lookups stay offline here.
        settings = EnrichSettings.load(env_file=None)
        self.lookups = Lookups(
            lambda: build_enricher(settings, offline=True),
            lists=IntelStore(settings.intel_directory),
        )
        self.app: Guarded = build_app(
            FolderSource(desk.checks.folder),
            self.access,
            self.lookups,
            TokenFile(config_folder() / FILE_NAME),
            ThisPc(service_cli.connect_service, service_cli.data_dir() / "audit"),
            Progress(config_folder() / LEARN_FILE),
            desk,
        )
        self.server = uvicorn.Server(server.configured(self.app))
        self.thread = threading.Thread(target=self._run, name="prohori-pages", daemon=True)

    def _run(self) -> None:
        self.server.run(sockets=[self.listener])

    def start(self) -> str:
        """Begin to answer; the address with a ticket that works once."""
        self.thread.start()
        address = server.address_of(self.listener, HOST)
        return server.link(address, self.access.ticket())

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)
        self.listener.close()
        self.lookups.close()


def make_desk() -> Desk:
    pc = ThisPc(service_cli.connect_service, service_cli.data_dir() / "audit")
    acts = Acts(pc, service_cli.installed_executable, service_cli.run_admin)
    updates = Updates(config_folder() / APP_FILE)
    services = Services(config_folder() / SERVICES_FILE)
    runner = Runner(reports_folder(), services.path, service_cli.data_dir() / "audit")
    return Desk(
        Checks(reports_folder()),
        updates,
        acts,
        own=Own(),
        copied=make_watcher(),
        runner=runner,
        services=services,
    )


def make_watcher() -> Watcher | None:
    """What watches copied addresses, on Windows only."""
    if sys.platform == "win32":
        from prohori.desktop import copied_windows

        return Watcher(copied_windows.WindowsClipboard(), copied_windows.tell)
    else:  # every branch written out, so mypy checks each platform
        return None


def self_test(backstage: Backstage) -> int:
    """For builds: whether the app answers with its own pages. Opens no window."""
    link = backstage.start()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar())
    )
    with opener.open(link, timeout=START_SECONDS) as answer:  # an address of ours
        page = answer.read().decode("utf-8")
    good = "Check a log file" in page
    print(f"prohori-desktop {__version__}: {'the pages answer' if good else 'wrong page'}")  # noqa: T201
    return 0 if good else 1


def has_web_view() -> bool:
    """Whether this system can draw the pages in the app's own window.

    Windows 11 has Edge WebView2; an older one may not, and the engine it has instead cannot show
    these pages. The installer offers to get it.
    """
    if sys.platform == "win32":
        import winreg

        key = "Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        for root, folder in (
            (winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\WOW6432Node\\{key}"),
            (winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\{key}"),
            (winreg.HKEY_CURRENT_USER, f"Software\\{key}"),
        ):
            try:
                with winreg.OpenKey(root, folder) as opened:
                    if str(winreg.QueryValueEx(opened, "pv")[0]) not in ("", NO_VERSION):
                        return True
            except OSError:
                continue
        return False
    elif sys.platform == "linux":  # without a screen Qt would end the whole program
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    else:  # every branch written out, so mypy checks each platform
        return True


def make_window(link: str, size: tuple[int, int] = (1120, 820), *, small: bool = False) -> Any:  # noqa: ANN401
    import webview

    return webview.create_window(
        "Prohori",
        link,
        width=size[0],
        height=size[1],
        min_size=size if small else (420, 480),
        focus=not small,
        hidden=small,
    )


def show_window(
    link: str,
    then: Callable[[], None] | None = None,
    first: Callable[[], bool] | None = None,
) -> bool:
    """The window until it is closed; false if this PC cannot show one. ``then`` runs beside it.
    ``first`` makes other windows in its place, or says that none is wanted any more."""
    try:
        if not has_web_view():
            print("no window: Microsoft Edge WebView2, or a screen, is missing", file=sys.stderr)  # noqa: T201
            return False
        import webview

        webview.settings["ALLOW_DOWNLOADS"] = True  # "Keep it as a file"
        if first is None:
            make_window(link)
        elif not first():
            return True
        gui: Any = {"win32": "edgechromium", "linux": "qt"}.get(sys.platform)
        # Private: the window keeps no cookies and no history on the disk.
        webview.start(then, gui=gui, private_mode=True)
    except Exception as error:  # each system fails in its own way
        print(f"no window: {type(error).__name__}: {error}", file=sys.stderr)  # noqa: T201
        return False
    return True


class Noted:
    """The app, and which of its answers were asked for and given."""

    def __init__(self, app: Any) -> None:  # noqa: ANN401 - an ASGI app
        self.app = app
        self.given: list[str] = []

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:  # noqa: ANN401
        async def note(message: Any) -> None:  # noqa: ANN401
            if message["type"] == "http.response.start" and message["status"] == 200:
                self.given.append(scope["path"])
            await send(message)

        await self.app(scope, receive, note)


def window_test(backstage: Backstage) -> int:
    """For builds: a real window that has to show the first page, and is closed again.

    The pages allow no script, not even the window's own, so the page cannot be asked. But only
    something that reads and draws it asks for the style sheet it names.
    """
    noted = Noted(backstage.app)
    backstage.server.config.app = noted
    wanted = ["/", "/static/ui.css"]

    def look() -> None:
        import webview

        try:
            for _ in range(60):
                time.sleep(0.5)
                if set(wanted) <= set(noted.given):
                    break
        finally:
            late.start()
            webview.windows[0].destroy()

    def drawn() -> bool:
        return [p for p in noted.given if p in wanted][:2] == wanted

    def say(good: bool, more: str = "") -> int:
        said = f"{'the window shows' if good else 'no window'}{more}"
        print(f"prohori-desktop {__version__}: {said}", flush=True)  # noqa: T201
        return 0 if good else 1

    # On some machines a window closed by a program, not by a person, never ends.
    late = threading.Timer(
        CLOSE_SECONDS, lambda: os._exit(say(drawn(), ", but did not close when asked to"))
    )
    late.daemon = True
    shown = show_window(backstage.start(), look)
    late.cancel()
    return say(shown and drawn())


def beside_test(desk: Desk, backstage: Backstage) -> int:
    """For builds on Windows: the icon beside the clock, the window and the widgets, as a person
    uses them. The choices go to a folder that is deleted afterwards."""
    if sys.platform != "win32":
        print("there is no such icon on this system")  # noqa: T201
        return 1
    else:  # every branch written out, so mypy checks each platform
        from prohori.desktop.beside_windows import Beside, trial

        if sys.stderr is not None:  # a trial that hangs says where, and ends
            faulthandler.dump_traceback_later(TRIAL_SECONDS, exit=True)
        noted = Noted(backstage.app)
        backstage.server.config.app = noted
        wrong = ["the start"]

        def go(beside: Beside) -> None:
            wrong[0] = trial(beside, lambda path: path in noted.given)
            late.start()
            beside.leave()

        def say() -> int:
            said = f"does not work: {wrong[0]}" if wrong[0] else "the icon and the widgets work"
            print(f"prohori-desktop {__version__}: {said}", flush=True)  # noqa: T201
            return 1 if wrong[0] else 0

        late = threading.Timer(CLOSE_SECONDS, lambda: os._exit(say()))
        late.daemon = True
        with tempfile.TemporaryDirectory(prefix="prohori-beside-") as folder:
            desk.updates = Updates(Path(folder) / APP_FILE)
            open_app(desk, backstage, name="Local\\Prohori-trial", watching=go)
        late.cancel()
        return say()


def main(arguments: Sequence[str] | None = None, end: Callable[[int], object] | None = None) -> int:
    """The app. ``end`` ends the program if tidying up takes too long."""
    parser = argparse.ArgumentParser(prog="prohori-desktop", description="Prohori in a window.")
    parser.add_argument("--version", action="version", version=f"prohori {__version__}")
    parser.add_argument("--self-test", action="store_true", help="answer once and end")
    parser.add_argument("--hidden", action="store_true", help="wait beside the clock (Windows)")
    parser.add_argument("--window-test", action="store_true", help="show the window, then end")
    parser.add_argument("--beside-test", action="store_true", help="try the icon, then end")
    given = parser.parse_args(arguments)
    trying = given.self_test or given.window_test or given.beside_test
    desk = make_desk()
    backstage = Backstage(desk, 0 if trying else server.DEFAULT_PORT)
    code = 1
    try:
        if given.self_test:
            code = self_test(backstage)
        elif given.window_test:
            code = window_test(backstage)
        elif given.beside_test:
            code = beside_test(desk, backstage)
        else:
            open_app(desk, backstage, hidden=given.hidden)
            code = 0
    except KeyboardInterrupt:
        code = 0
    finally:
        if end is not None:
            late = threading.Timer(TIDY_SECONDS, end, (code,))
            late.daemon = True
            late.start()
        if desk.copied is not None:
            desk.copied.stop()
        if desk.runner is not None:
            desk.runner.stop()
        backstage.stop()
    return code


def open_app(
    desk: Desk,
    backstage: Backstage,
    *,
    hidden: bool = False,
    name: str = "",
    watching: Callable[[Any], None] | None = None,
) -> None:
    """The window until somebody closes it, on Windows also beside the clock. A trial takes a
    ``name`` of its own, and is told of the icon by ``watching``."""
    if sys.platform == "win32":
        from prohori.desktop.beside_windows import NAME, Beside, Only

        only = Only(name or NAME)
        if not only.first:  # that one shows its window; there is nothing left to do here
            only.ask_the_first()
            return

        def make(kind: str) -> Any:  # noqa: ANN401 - of pywebview
            # The key stays in this process: these links are on no command line.
            link = server.link(server.address_of(backstage.listener, HOST), backstage.access.key)
            if kind not in WIDGETS:
                return make_window(link)
            return make_window(f"{link}&to={kind}", WIDGETS[kind], small=True)

        beside = Beside(lambda: service_cli.query_service().state, make, desk.updates)
        desk.beside = beside
        if desk.acts is not None:
            desk.acts.beside = True
        beside.start()
        only.listen(beside.show, beside.leave)
        if watching is not None:
            threading.Thread(target=watching, args=(beside,), daemon=True).start()
        try:
            _open(desk, backstage, lambda: beside.first(hidden))
        finally:
            beside.stop()
            only.close()
    else:  # every branch written out, so mypy checks each platform
        _open(desk, backstage)


def _open(
    desk: Desk,
    backstage: Backstage,
    first: Callable[[], bool] | None = None,
) -> None:
    link = backstage.start()
    desk.follow_choices()
    sweep()
    threading.Thread(target=desk.updates.look, name="prohori-updates", daemon=True).start()
    if not show_window(link, first=first):
        # The browser every PC has; the app then ends with the terminal or the task manager. Others
        # on this PC may read the browser's command line, so the key in it works once.
        address = link.partition("open?")[0]
        server.open_browser(server.link(address, backstage.access.ticket()))
        backstage.thread.join()


def run() -> None:
    """What starts as a program. On a Mac a thread of the system's window sometimes waits for ever
    after the window is closed, and the app would stay behind where nobody sees it. So it ends for
    certain once it has tidied up."""
    code = main(end=os._exit)
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:  # a program without a terminal has none
            stream.flush()
    os._exit(code)


if __name__ == "__main__":
    run()
