# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Taking away what the user made in the app: the reports of a checked file, and the connection of a
browser. Only what Prohori itself wrote is deleted; anything else in those folders stays."""

import contextlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from prohori.desktop.checks import Checks
from prohori.desktop.plans import ActError, Planned
from prohori.reports import clean
from prohori.ui.tokens import TokenError, TokenFile

FORGET, FORGET_ALL, DISCONNECT = "forget-check", "forget-checks", "disconnect"
#: How the app names the folder of a check: when, and of what.
_FOLDER = re.compile(r"(\d{4}-\d\d-\d\d \d\d)\.(\d\d) (.+)")
#: The files ``prohori triage`` and ``prohori team report`` write.
_OURS = re.compile(r"INC-[0-9a-f]+\.(md|html|json|csv|pdf)|incidents\.jsonl|summary\.md|team\.md")
#: So many are listed; "Delete all" takes the others, too.
MAX_LISTED = 100


def _leads_elsewhere(path: Path) -> bool:
    """A link or a junction. OneDrive's files are neither, though Windows marks them alike."""
    try:
        info = os.lstat(path)
    except OSError:
        return True
    junction = getattr(info, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)
    return stat.S_ISLNK(info.st_mode) or junction


@dataclass
class Tidy:
    checks: Checks
    #: The connected browsers; set by the pages, which have them.
    tokens: TokenFile | None = None
    acts: tuple[str, ...] = field(default=(FORGET, FORGET_ALL, DISCONNECT), init=False)

    # ------------------------------------------------------------------ what there is

    def _folders(self) -> list[Path]:
        """The folders the app made, the newest first."""
        place = self.checks.folder
        try:
            if _leads_elsewhere(place):
                return []
            return sorted(
                (
                    p
                    for p in place.iterdir()
                    if _FOLDER.fullmatch(p.name) and not _leads_elsewhere(p) and p.is_dir()
                ),
                reverse=True,
            )
        except OSError:
            return []

    @staticmethod
    def _files(folder: Path) -> list[Path]:
        try:
            return sorted(
                p
                for p in folder.iterdir()
                if _OURS.fullmatch(p.name) and not _leads_elsewhere(p) and p.is_file()
            )
        except OSError:
            return []

    def kept(self) -> list[dict[str, str]]:
        """The checked files whose reports are still there."""
        found = []
        for folder in self._folders():
            match = _FOLDER.fullmatch(folder.name)
            if match is not None and self._files(folder):
                when = f"{match[1]}:{match[2]}"
                found.append({"id": folder.name, "when": when, "name": clean(match[3], 80)})
        return found[:MAX_LISTED]

    # ------------------------------------------------------------------ what can be done

    def plan(self, act: str, about: str) -> Planned:
        if act == DISCONNECT:
            return self._disconnect(about)
        folders = [f for f in self._folders() if self._files(f)]
        if act == FORGET:
            folders = [f for f in folders if f.name == about]
        if not folders:
            raise ActError("That is no longer there.")
        files = [f"{folder.name}/{file.name}" for folder in folders for file in self._files(folder)]
        many = len(folders) != 1
        return Planned(
            act,
            about,
            f"Delete all {len(folders)} checks?" if many else "Delete this check?",
            "These reports are deleted, and their incidents are gone from the app. The log files "
            "you checked, and files of your own beside the reports, are not touched:",
            "This cannot be undone. To have the reports again, check the log file again.",
            "Delete them" if many else "Delete it",
            "/incidents",
            lines=tuple(files),
            admin=False,
        )

    def _disconnect(self, about: str) -> Planned:
        one = self._browser(about)
        return Planned(
            DISCONNECT,
            about,
            "End this connection?",
            f"{one}: its extension can no longer ask Prohori anything.",
            "None. You can connect it again with a new code.",
            "End it",
            "/connect",
            admin=False,
        )

    def _browser(self, mark: str) -> str:
        browsers = self.tokens.connected() if self.tokens is not None else []
        one = next((b for b in browsers if b.mark == mark), None)
        if one is None:
            raise ActError("That is not connected any more.")
        return f"{one.kind}, connected since {clean(one.since, 40)}"

    def do(self, planned: Planned) -> None:
        if planned.act == DISCONNECT:
            try:
                if self.tokens is not None:
                    self.tokens.end(planned.about)
            except TokenError as error:
                raise ActError(clean(error)) from None
            return
        left = 0
        for line in planned.lines:  # what was read, and nothing that came since
            folder, _, name = line.partition("/")
            try:
                (self.checks.folder / folder / name).unlink(missing_ok=True)
            except OSError:
                left += 1
        for folder in {line.partition("/")[0] for line in planned.lines}:
            place = self.checks.folder / folder
            with contextlib.suppress(OSError):  # something of the user's own is in it: it stays
                place.rmdir()
            if self.checks.last is not None and self.checks.last.folder == place:
                self.checks.last = None
        if left:
            raise ActError(
                f"{left} of the files could not be deleted. Perhaps one is open in another "
                "program; close it and try again."
            )
