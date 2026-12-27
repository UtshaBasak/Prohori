# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori-desktop``: a window with Prohori's pages, and the server behind it while it is open."""

import argparse
import sys
import threading
import urllib.request
from collections.abc import Sequence
from http.cookiejar import CookieJar

import uvicorn

from prohori.cli import service as service_cli
from prohori.desktop.acts import Acts
from prohori.desktop.checks import Checks, reports_folder
from prohori.desktop.copied import Watcher
from prohori.desktop.desk import Desk
from prohori.desktop.own import Own
from prohori.desktop.running import Runner
from prohori.desktop.services import FILE_NAME as SERVICES_FILE
from prohori.desktop.services import Services
from prohori.desktop.updates import FILE_NAME as APP_FILE
from prohori.desktop.updates import Updates
from prohori.enrich import EnrichSettings, build_enricher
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
        self.lookups = Lookups(lambda: build_enricher(settings, offline=True))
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


def show_window(link: str) -> bool:
    """The window until it is closed; false if this PC cannot show one."""
    try:
        import webview

        webview.settings["ALLOW_DOWNLOADS"] = True  # "Keep it as a file"
        webview.create_window("Prohori", link, width=1120, height=820, min_size=(420, 480))
        # Private: the window keeps no cookies and no history on the disk.
        webview.start(private_mode=True)
    except Exception as error:  # each system fails in its own way
        print(f"no window: {type(error).__name__}", file=sys.stderr)  # noqa: T201
        return False
    return True


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prohori-desktop", description="Prohori in a window.")
    parser.add_argument("--version", action="version", version=f"prohori {__version__}")
    parser.add_argument("--self-test", action="store_true", help="answer once and end")
    given = parser.parse_args(arguments)
    desk = make_desk()
    backstage = Backstage(desk, 0 if given.self_test else server.DEFAULT_PORT)
    try:
        if given.self_test:
            return self_test(backstage)
        link = backstage.start()
        desk.follow_choices()
        threading.Thread(target=desk.updates.look, name="prohori-updates", daemon=True).start()
        if not show_window(link):
            # The browser every PC has; the app then ends with the terminal or the task manager.
            server.open_browser(server.link(link.partition("open?")[0], backstage.access.key))
            backstage.thread.join()
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        if desk.copied is not None:
            desk.copied.stop()
        backstage.stop()


if __name__ == "__main__":
    raise SystemExit(main())
