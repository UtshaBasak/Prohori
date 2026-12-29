# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The pages of the desktop app over a made-up PC, to take pictures of them for the website.

    uv run --all-extras python scripts/app_on_a_made_up_pc.py    # prints the link to open first

Nothing of the PC it runs on is read or shown: the service is a stand-in, and the home folder an
empty one. ``website/test/pictures.ts`` starts this and takes the pictures.
"""

import os
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PORT = 8798


def move_home(folder: Path) -> None:
    """Before anything of Prohori is imported: some of it asks for the home folder then."""
    for name in ("USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "ProgramData"):
        os.environ[name] = str(folder)
    sys.path.insert(0, str(ROOT))


@dataclass
class Shown:
    """What the made-up service says about protections: most are in order, two are not."""

    results: list[dict[str, object]] = field(default_factory=list)

    @classmethod
    def usual(cls) -> "Shown":
        from prohori.endpoint.checkup import Area, Result, Risk, Status

        area = next(iter(Area))
        rows = [
            ("smartscreen", "SmartScreen for downloads", Status.AT_RISK, "Off"),
            ("lock", "Sign-in after sleep", Status.AT_RISK, "Not asked for"),
            ("antivirus", "Antivirus", Status.OK, "On, up to date"),
            ("firewall", "Firewall", Status.OK, "On"),
            ("secure-boot", "Secure Boot", Status.OK, "On"),
        ]
        why = "Without it, others can do more on this PC."
        made = [Result(i, area, t, s, v, Risk.HIGH, why, "Switch it on.") for i, t, s, v in rows]
        return cls([r.as_dict() for r in made])


class NoClock:
    """In the place of Windows' clock: nothing is shown on this PC, and nothing starts with it."""

    can_start = True

    def follow(self, stay: bool) -> None: ...

    def show(self, page: str = "") -> None: ...

    def starts(self) -> bool:
        return True

    def start_with_pc(self, on: bool) -> None: ...


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="prohori-pictures-") as name:
        folder = Path(name)
        move_home(folder)
        serve(folder)
    return 0


def serve(folder: Path) -> None:
    from tests.unit.ui.test_pc import POLICY, SHELL, WORD, Watched

    from prohori.cli import service as service_cli
    from prohori.desktop.acts import Acts
    from prohori.desktop.checks import Checks
    from prohori.desktop.desk import Desk
    from prohori.desktop.running import Runner
    from prohori.desktop.services import Services
    from prohori.desktop.updates import Updates
    from prohori.endpoint.audit import AuditLog, MemoryKeyStore
    from prohori.endpoint.os import FakeOS
    from prohori.endpoint.scenario import builtin
    from prohori.endpoint.sensors.sysmon import Feature, SysmonState
    from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
    from prohori.endpoint.service.layout import ServiceState
    from prohori.learn.progress import Progress
    from prohori.ui import server
    from prohori.ui.access import Access
    from prohori.ui.data import FolderSource
    from prohori.ui.lookup import Lookups
    from prohori.ui.pages import build_app
    from prohori.ui.pc import ThisPc
    from prohori.ui.tokens import TokenFile

    # This PC is not asked whether the service is there.
    service_cli.query_service = lambda: ServiceState(installed=True, state="running")
    service_cli.query_sysmon = lambda: SysmonState(Feature.UNKNOWN)
    machine = FakeOS()
    policy = folder / "policy.yml"
    policy.write_text(POLICY.replace("MODE", "ask"), encoding="utf-8")
    keys = MemoryKeyStore(b"c" * 32)
    with AuditLog(folder / "audit", clock=machine.now, keys=keys, fsync=False) as log:
        core = ServiceCore(machine, log, builtin(), policy_file=policy)
        word = machine.start_process(WORD)
        machine.start_process(SHELL, parent=word.pid)
        core.feed(machine.take_events())
        client = Watched(LoopbackClient(core.handle, Caller(user="me", elevated=False)))
        latest = {
            "time": "2026-12-26T10:00:00Z",
            "windows": "Windows 11",
            "results": Shown.usual().results,
        }
        client.instead["checkup"] = {"latest": latest}
        pc = ThisPc(lambda: client, folder / "audit")
        refuse: Callable[..., int] = lambda *_: 1  # noqa: E731 - no administrator is ever asked
        services = Services(folder / "services.env")
        checks = Checks(folder / "Prohori reports")
        desk = Desk(
            checks,
            Updates(folder / "app.json"),
            Acts(pc, lambda: folder / "prohori-service.exe", refuse),
            runner=Runner(folder, services.path, folder / "audit"),
            services=services,
        )
        desk.updates.choose(look=False)
        desk.beside = NoClock()
        listener = server.listen("127.0.0.1", PORT)
        access = Access(PORT)
        app = build_app(
            FolderSource(checks.folder),
            access,
            Lookups(lambda: None),  # type: ignore[arg-type,return-value]  # nothing is looked up
            TokenFile(folder / "ui.json"),
            pc,
            Progress(folder / "learn.json"),
            desk,
        )
        print(server.link(server.address_of(listener, "127.0.0.1"), access.key), flush=True)
        server.serve(app, listener)


if __name__ == "__main__":
    raise SystemExit(main())
