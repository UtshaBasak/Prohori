# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A log file handed to the app: checked as ``prohori triage`` does, offline, and the reports kept
in a folder of the user's documents."""

import re
import shutil
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from prohori.cli.incidents import ParseOptions
from prohori.cli.triage import triage_file
from prohori.incidents import IncidentSettings
from prohori.learn.evidence import builtin
from prohori.reports import ReportFormat

#: Largest log taken, and most kept checks looked at.
MAX_LOG_BYTES = 512 * 1024 * 1024
FOLDER = "Prohori reports"
UNKNOWN = (
    "Prohori does not know this kind of file. It reads sign-in logs of Linux, logs of web servers, "
    "Windows event logs and some more; the list is in the guide."
)
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


class CheckError(Exception):
    """The file could not be checked; the message is for the person who chose it."""


@dataclass(frozen=True)
class Checked:
    """What came of one file."""

    name: str
    folder: Path
    events: int
    unread: int
    incidents: int


def documents() -> Path:
    folder = Path.home() / "Documents"
    return folder if folder.is_dir() else Path.home()


def reports_folder() -> Path:
    return documents() / FOLDER


def safe_name(name: str) -> str:
    """The file's own name without its folder and without anything a path could hide in."""
    last = name.replace("\\", "/").rsplit("/", 1)[-1]
    return _UNSAFE.sub("-", last).strip("-.")[:60] or "log"


@dataclass
class Checks:
    """Checks one file at a time and remembers the last result for the page."""

    folder: Path
    now: Callable[[], datetime] = datetime.now
    last: Checked | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def check(self, file: Path, name: str) -> Checked:
        """Triage ``file``, which the user calls ``name``.

        Raises:
            CheckError: if nothing in it is a log Prohori can read, or the disk refuses.
        """
        shown = safe_name(name)
        with self._lock:
            out = self._place(shown)
            try:
                with tempfile.TemporaryDirectory(prefix="prohori-check-") as place:
                    # The name of a log helps to recognise its kind; the reports name it, too.
                    log = Path(place) / shown
                    shutil.move(file, log)
                    result = triage_file(
                        str(log),
                        out,
                        rules=list(builtin()),
                        enricher=None,
                        enrichment="none",
                        settings=IncidentSettings(),
                        lateness=timedelta(minutes=5),
                        parse=ParseOptions(),  # the year of a syslog: the one before now
                        fmt=ReportFormat.HTML,
                    )
            except OSError as error:
                raise CheckError(f"The reports cannot be saved: {error.strerror}.") from None
            except Exception as error:
                # An unknown format, or a parser's surprise: neither may end the app.
                self._drop(out)
                raise CheckError(UNKNOWN) from error
            if not result.run.events:
                self._drop(out)
                raise CheckError(UNKNOWN)
            self.last = Checked(
                shown, out, result.run.events, result.run.parse_errors, len(result.incidents)
            )
            return self.last

    def _place(self, name: str) -> Path:
        stamp = f"{self.now():%Y-%m-%d %H.%M} {name}"
        for number in range(1, 1000):
            place = self.folder / (stamp if number == 1 else f"{stamp} ({number})")
            if not place.exists():
                return place
        raise CheckError("There are too many checks of this file in one minute.")

    def _drop(self, out: Path) -> None:
        """Take away what a failed check left, which is ours alone: the folder was new."""
        if out.is_dir() and out.parent == self.folder:
            shutil.rmtree(out, ignore_errors=True)
