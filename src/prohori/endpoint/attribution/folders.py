# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A copy of an agent's working folder, taken when the agent starts, to put deleted files back.

Files an agent's processes delete can only be put back from a copy made before. The guard's
snapshots (step 49) exist only for agents with a hook, so the service copies the working folder
of every agent it attributes, as soon as it sees the agent start, when the policy can restore
(a playbook with ``restore_agent_files`` that is not ``observe``). The default policy only
observes, so by default nothing is copied.

- **Limits.** No copy at all when the folder holds more than ``max_files`` files or
  ``max_bytes`` bytes, or is a drive or a user's whole profile: a partial copy would make a
  restore look complete when it is not. :data:`~prohori.endpoint.os.SKIPPED_FOLDERS`
  (``node_modules``, virtual environments, caches) are not copied. Links and files with more
  than one name are left out.
- **Where.** ``C:\\ProgramData\\Prohori\\snapshots\\agents\\<id>``, which only administrators and
  the service can read, with a ``manifest.json``. The newest ``keep`` copies are kept.
- **Timing.** The copy is taken when the service sees the agent's process start; a delete in
  the first moments can come before it (stated in ``docs/ENDPOINT.md``).
"""

import json
import ntpath
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from prohori.endpoint.os import OperatingSystem, OSActionError

DEFAULT_DIRECTORY = "C:\\ProgramData\\Prohori\\snapshots\\agents"
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_KEEP = 10
FORMAT = "prohori.agent-folder/1"
MANIFEST = "manifest.json"
#: A drive, or a folder directly under ``Users`` (a whole profile).
_TOO_BROAD = re.compile(r"^(?:[a-z]:|[a-z]:\\users(?:\\[^\\]+)?)$")


def path_key(path: str) -> str:
    """A Windows path as paths are compared: lower case, backslashes, no trailing slash."""
    return path.strip().replace("/", "\\").casefold().rstrip("\\")


@dataclass(frozen=True)
class Copied:
    path: str
    copy: str
    sha256: str


@dataclass(frozen=True)
class Snapshot:
    id: str
    folder: str
    directory: str
    #: By :func:`path_key` of the original path.
    files: dict[str, Copied]
    #: Files that could not be read when the copy was taken.
    unreadable: int = 0

    def find(self, path: str) -> Copied | None:
        return self.files.get(path_key(path))


def snapshot_id(agent: str, pid: int, started: datetime) -> str:
    """Sortable by time: ``20261217T091500-1000-codex``."""
    return f"{started:%Y%m%dT%H%M%S}-{pid}-{agent}"


class FolderSnapshots:
    """Copies of agents' working folders, in ``directory`` on ``machine``."""

    def __init__(
        self,
        machine: OperatingSystem,
        directory: str = DEFAULT_DIRECTORY,
        *,
        max_files: int = DEFAULT_MAX_FILES,
        max_bytes: int = DEFAULT_MAX_BYTES,
        keep: int = DEFAULT_KEEP,
    ) -> None:
        if max_files < 1 or max_bytes < 1 or keep < 1:
            msg = "max_files, max_bytes and keep must be at least 1"
            raise ValueError(msg)
        self.machine = machine
        self.directory = directory
        self.max_files = max_files
        self.max_bytes = max_bytes
        self.keep = keep
        self._ids: list[str] = []

    def take(self, id_: str, folder: str) -> tuple[Snapshot | None, str]:
        """Copy ``folder``; the snapshot, or ``None`` and why not."""
        if _TOO_BROAD.fullmatch(path_key(folder)):
            return None, f"{folder} is a drive or a whole profile, too broad to copy"
        listing = self.machine.list_files(folder, self.max_files)
        if listing is None:
            return None, f"{folder} holds more than {self.max_files} files"
        total = sum(size for _, size in listing)
        if total > self.max_bytes:
            return None, f"{folder} holds {total} bytes, more than {self.max_bytes}"
        target = f"{self.directory}\\{id_}"
        files: dict[str, Copied] = {}
        unreadable = 0
        for number, (path, _size) in enumerate(listing, 1):
            copy = f"{target}\\{number:05d}-{ntpath.basename(path)}"
            try:
                self.machine.copy_file(path, copy)
                files[path_key(path)] = Copied(path, copy, self.machine.file_sha256(copy))
            except OSActionError:
                unreadable += 1
        snapshot = Snapshot(id_, folder, target, files, unreadable)
        manifest = {
            "format": FORMAT,
            "id": id_,
            "folder": folder,
            "unreadable": unreadable,
            "files": [{"path": c.path, "copy": c.copy, "sha256": c.sha256} for c in files.values()],
        }
        self.machine.write_text(
            f"{target}\\{MANIFEST}", json.dumps(manifest, indent=1, ensure_ascii=False) + "\n"
        )
        self._ids.append(id_)
        self.prune()
        note = f"{len(files)} files copied"
        if unreadable:
            note += f", {unreadable} could not be read"
        return snapshot, note

    def known(self) -> list[str]:
        """The ids of the copies in the directory (from earlier runs too), oldest first."""
        listing = self.machine.list_files(self.directory, 10 * self.keep * self.max_files)
        ids = {
            ntpath.basename(ntpath.dirname(path))
            for path, _ in listing or []
            if ntpath.basename(path).casefold() == MANIFEST
        }
        return sorted(ids | set(self._ids))

    def prune(self) -> list[str]:
        """Remove all but the newest ``keep`` copies; the ids removed."""
        ids = self.known()
        removed = ids[: max(0, len(ids) - self.keep)]
        for id_ in removed:
            self._remove(id_)
        self._ids = [i for i in self._ids if i not in removed]
        return removed

    def _remove(self, id_: str) -> None:
        folder = f"{self.directory}\\{id_}"
        for path in _paths(self.machine.list_files(folder, 10 * self.max_files)):
            self.machine.remove_file(path)


def _paths(listing: Iterable[tuple[str, int]] | None) -> list[str]:
    return [path for path, _ in listing or []]
