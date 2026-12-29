# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the app has beyond the pages of ``prohori ui``: checking a file, and its settings."""

import contextlib
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

from prohori.desktop.acts import Act, Acts
from prohori.desktop.checks import MAX_LOG_BYTES, CheckError, Checks
from prohori.desktop.copied import Watcher
from prohori.desktop.look import Looks
from prohori.desktop.own import FIX, RESTORE, ROLLBACK, UNFIX, Own
from prohori.desktop.plans import ActError, Planned
from prohori.desktop.running import Runner
from prohori.desktop.services import Services
from prohori.desktop.tidy import Tidy
from prohori.desktop.trail import Trail
from prohori.desktop.updates import PAGE, Updates
from prohori.desktop.upload import UploadError, receive

SAMPLE = "sample-sign-ins.log"


def _new_file() -> "tempfile._TemporaryFileWrapper[bytes]":
    """A file of ours for what comes; whoever asked for it takes it away again."""
    return tempfile.NamedTemporaryFile(prefix="prohori-upload-", delete=False)


class Beside(Protocol):
    """The app beside the clock, where the system has such a place."""

    @property
    def can_start(self) -> bool:
        """Whether the app may start with the PC from where it lies."""

    def follow(self, stay: bool) -> None: ...

    def show(self, page: str = "") -> None: ...

    def starts(self) -> bool: ...

    def start_with_pc(self, on: bool) -> None: ...


@dataclass
class Desk:
    checks: Checks
    updates: Updates
    #: What can be done about this PC; nothing where there is no such service.
    acts: Acts | None = None
    looks: Looks = field(default_factory=Looks)
    #: The user's own files and agents; none in tests that do not say so.
    own: Own | None = None
    #: Watches copied addresses while the user wants it; nothing where that is not possible.
    copied: Watcher | None = None
    #: The other commands, and the keys of services; nothing in tests that do not say so.
    runner: Runner | None = None
    services: Services | None = None
    beside: Beside | None = None
    trail: Trail = field(default_factory=Trail)
    tidy: Tidy = field(init=False)

    def __post_init__(self) -> None:
        self.tidy = Tidy(self.checks)

    async def take(self, request: Request) -> tuple[dict[str, str], str, Path]:
        """The file of the form, on the disk under a name of ours; the caller removes it.

        Raises:
            CheckError: if it is too large or the form is not complete.
        """
        handle = await run_in_threadpool(_new_file)
        place = Path(handle.name)
        try:
            with handle:
                kind = request.headers.get("content-type", "")
                limit = MAX_LOG_BYTES + 64 * 1024
                fields, name = await receive(request.stream(), kind, handle, limit=limit)
        except UploadError as error:
            place.unlink(missing_ok=True)
            raise CheckError(f"The file did not arrive: {error}.") from None
        except BaseException:
            place.unlink(missing_ok=True)
            raise
        return fields, name, place

    async def check(self, place: Path, name: str) -> None:
        if not name:
            raise CheckError("Choose a file first.")
        await run_in_threadpool(self.checks.check, place, name)

    def check_sample(self) -> None:
        """A made-up log, for whoever has none: the one of the first lab."""
        from prohori.learn.evidence import gather
        from prohori.learn.model import find_lab

        with tempfile.TemporaryDirectory(prefix="prohori-sample-") as folder:
            file = Path(folder) / SAMPLE
            file.write_text(gather(find_lab("ssh-guessing")).text, encoding="utf-8")
            self.checks.check(file, SAMPLE)

    def follow_choices(self) -> None:
        """Begin or end what the user switched on or off."""
        if self.copied is not None:
            self.copied.stop()
            if self.updates.choices().watch_copied:
                self.copied.start()
        if self.beside is not None:
            self.beside.follow(self.updates.choices().stay)

    def plan(self, act: str, about: str) -> Planned:
        """What is about to be done, by whoever can do it.

        Raises:
            ActError: if nobody can, or there is no such thing.
        """
        doer = self._doer(act)
        return doer.plan(act, about)

    def do(self, act: str, about: str, seen: str) -> Planned:
        """Do what was read before, and only that."""
        planned = self.plan(act, about)
        if planned.seen != seen:
            raise ActError("It has changed since you read it. Look at it again first.")
        self._doer(act).do(planned)
        if act == Act.WATCH and self.beside is not None:
            with contextlib.suppress(OSError):  # the protection is on all the same
                self.updates.stay()
                self.beside.follow(True)
                self.beside.start_with_pc(True)
        return planned

    def _doer(self, act: str) -> Acts | Own | Tidy:
        if act in self.tidy.acts:
            return self.tidy
        doer = self.own if act in (RESTORE, FIX, UNFIX, ROLLBACK) else self.acts
        if doer is None:
            raise ActError("There is no such thing to do.")
        return doer

    @property
    def update_page(self) -> str:
        return PAGE
