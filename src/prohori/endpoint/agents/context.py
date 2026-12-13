# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Where to look, and what the checks share while they look (step 51a).

:class:`Places` holds the folders a check reads (home, ``%APPDATA%``, ``%LOCALAPPDATA%``, the
projects) and the environment, so the tests run every check against a profile built in a
temporary folder. :class:`Context` collects what one agent's checks find.
"""

# ruff: noqa: PTH109, PTH111, PTH112, PTH118
import os
import shutil
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from prohori.endpoint.agents import exposure, read
from prohori.endpoint.agents.model import ConfigFile, FileStatus, Finding, McpServer

#: At most this many project folders are checked.
MAX_PROJECTS = 50


@dataclass(frozen=True)
class Places:
    home: str
    appdata: str
    localappdata: str
    programdata: str
    programfiles: tuple[str, ...]
    #: Project folders to check (the current folder, ``--project`` and those Claude Code knows).
    projects: tuple[str, ...]
    env: Mapping[str, str] = field(default_factory=dict)
    #: Finds a program on ``PATH`` (``shutil.which``); replaced in tests.
    which: Callable[[str], str | None] = field(default=lambda _name: None)
    #: Which other users may change a file (:func:`.exposure.writers`); replaced in tests.
    writers: Callable[[str], list[str] | None] = field(default=lambda _path: [])
    #: The PC's listening sockets (:func:`.exposure.listeners`); replaced in tests.
    listeners: Callable[[], list[exposure.Listener] | None] = field(default=lambda: [])
    #: Environment values set for the user or the PC (the registry on Windows), by name.
    saved_env: Callable[[str], list[tuple[str, str]]] = field(default=lambda _name: [])

    @classmethod
    def here(cls, projects: Iterable[str] = ()) -> "Places":
        """This PC, as the user running Prohori."""
        home = os.path.expanduser("~")
        env = dict(os.environ)
        appdata = env.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        local = env.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        programdata = env.get("ProgramData") or env.get("PROGRAMDATA") or r"C:\ProgramData"
        programfiles = tuple(
            dict.fromkeys(
                p
                for p in (env.get("ProgramFiles"), env.get("ProgramW6432"), env.get("LOCALAPPDATA"))
                if p
            )
        )
        chosen = [os.getcwd(), *projects]
        return cls(
            home=home,
            appdata=appdata,
            localappdata=local,
            programdata=programdata,
            programfiles=programfiles,
            projects=tuple(_unique(chosen)),
            env=env,
            which=shutil.which,
            writers=exposure.writers,
            listeners=exposure.listeners,
            saved_env=_saved_env,
        )

    def with_projects(self, more: Iterable[str]) -> "Places":
        """These places with more project folders (at most :data:`MAX_PROJECTS` in all)."""
        merged = _unique([*self.projects, *more])[:MAX_PROJECTS]
        return Places(
            self.home,
            self.appdata,
            self.localappdata,
            self.programdata,
            self.programfiles,
            tuple(merged),
            self.env,
            self.which,
            self.writers,
            self.listeners,
            self.saved_env,
        )

    def without(self, folder: str) -> "Places":
        """These places without ``folder`` among the projects (the home folder is not one)."""
        key = os.path.normcase(os.path.normpath(folder))
        kept = [p for p in self.projects if os.path.normcase(p) != key]
        return Places(
            self.home,
            self.appdata,
            self.localappdata,
            self.programdata,
            self.programfiles,
            tuple(kept),
            self.env,
            self.which,
            self.writers,
            self.listeners,
            self.saved_env,
        )


def _unique(paths: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for path in paths:
        if not path:
            continue
        key = os.path.normcase(os.path.normpath(path))
        if key not in seen and os.path.isdir(path) and not read.is_link(path):
            seen.add(key)
            out.append(os.path.normpath(path))
    return out


def _saved_env(name: str) -> list[tuple[str, str]]:
    """``name`` as saved for this user and for the PC in the registry (Windows only)."""
    try:
        from prohori.endpoint.agents import windows
    except (ImportError, AssertionError):
        return []
    found: list[tuple[str, str]] = windows.saved_env(name)  # type: ignore[attr-defined,unused-ignore]
    return found


@dataclass
class Context:
    """What one agent's checks found."""

    agent: str
    places: Places
    files: list[ConfigFile] = field(default_factory=list)
    servers: list[McpServer] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    #: Settings the agent has whose storage is not documented: listed, never guessed.
    unknowns: list[str] = field(default_factory=list)

    def load(self, path: str, fmt: str, role: str) -> read.Parsed | None:
        """A file read and parsed, recorded as checked or not checked; ``None`` if it is not
        there or could not be checked."""
        try:
            parsed = read.load(path, fmt)
        except FileNotFoundError:
            return None
        except read.Unreadable as why:
            self.files.append(ConfigFile(self.agent, path, role, FileStatus.NOT_CHECKED, str(why)))
            return None
        self.files.append(ConfigFile(self.agent, path, role, FileStatus.CHECKED))
        return parsed

    def unknown(self, what: str) -> None:
        """A setting that is not checked, because where it is kept is not documented."""
        self.unknowns.append(what)
