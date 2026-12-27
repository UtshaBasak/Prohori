# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Running a tool of :mod:`.tools`: Prohori's own program, a list of words, in the background."""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from prohori.desktop.checks import safe_name
from prohori.desktop.plans import ActError
from prohori.desktop.tools import Field, Kind, Tool
from prohori.parsers import sanitize

MAX_TEXT = 200_000
MAX_VALUE = 4000
MAX_MESSAGE = 200_000
FOUND = 3  # what a command ends with when something needs a closer look


@dataclass(frozen=True)
class Given:
    """What a person filled in: texts by the name of the field, and a file handed over."""

    values: Mapping[str, str]
    file: Path | None = None
    file_name: str = ""


@dataclass
class Job:
    running: bool = True
    code: int = 0
    text: str = ""
    problem: str = ""

    @property
    def verdict(self) -> str:
        if self.running:
            return "running"
        if self.problem or self.code not in (0, FOUND):
            return "failed"
        return "found" if self.code == FOUND else "fine"


def own_program() -> list[str]:
    """The way to start ``prohori`` from here."""
    if getattr(sys, "frozen", False):
        name = "prohori.exe" if sys.platform == "win32" else "prohori"
        return [str(Path(sys.executable).parent / name)]
    return [sys.executable, "-P", "-m", "prohori"]


def start(words: Sequence[str], typed: str, folder: Path, seconds: int) -> tuple[int, str]:
    """Run it in ``folder`` and wait; how it ended, and its answer."""
    environment = {
        **os.environ,
        "NO_COLOR": "1",
        "COLUMNS": "110",
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    # Without a window of its own; the system's question for an administrator has one.
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    done = subprocess.run(  # noqa: S603 - our own program, a list of words, no shell
        [*own_program(), *words],
        input=typed,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        cwd=folder,
        env=environment,
        timeout=seconds,
        creationflags=flags,
        check=False,
    )
    return done.returncode, done.stdout


@dataclass
class Runner:
    reports: Path
    settings: Path
    audit: Path
    #: An incident of the app as JSON, by its id.
    incident: Callable[[str], str | None] = lambda _id: None
    run: Callable[[Sequence[str], str, Path, int], tuple[int, str]] = start
    now: Callable[[], datetime] = datetime.now
    jobs: dict[str, Job] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def begin(self, tool: Tool, given: Given) -> None:
        """Start ``tool`` with what was filled in, unless it is running.

        Raises:
            ActError: if something is missing or makes no sense.
        """
        folder = Path(tempfile.mkdtemp(prefix="prohori-tool-"))
        try:
            words, typed = self.words(tool, given, folder)
            with self._lock:
                before = self.jobs.get(tool.id)
                if before is not None and before.running:
                    raise ActError("This is still going on.")
                job = self.jobs[tool.id] = Job()
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        work = (tool, job, words, typed, folder)
        threading.Thread(target=self._go, args=work, name="prohori-tool", daemon=True).start()

    def _go(self, tool: Tool, job: Job, words: list[str], typed: str, folder: Path) -> None:
        try:
            job.code, text = self.run(words, typed, folder, tool.seconds)
            # Where the copy lay says nothing to anybody.
            text = text.replace(str(folder) + os.sep, "").replace(str(folder), "")
            lines = [sanitize(line, keep_tabs=True) for line in text[:MAX_TEXT].splitlines()]
            job.text = "\n".join(lines).strip("\n")
        except subprocess.TimeoutExpired:
            job.problem = "It took too long and was ended."
        except OSError as error:
            job.problem = f"It could not be started: {error.strerror or error}."
        finally:
            shutil.rmtree(folder, ignore_errors=True)
            job.running = False

    # ------------------------------------------------------------------ from fields to words

    def words(self, tool: Tool, given: Given, folder: Path) -> tuple[list[str], str]:
        """The words of the command, and what is typed into it."""
        options, alone, typed = list(tool.always), [], ""
        values: dict[str, str] = {}
        for one in tool.fields:
            value = self._value(one, given, folder)
            if value is None:
                continue
            values[one.name] = value
            if one.kind is Kind.SECRET:
                typed = value + "\n"
            elif one.kind is Kind.LONG and one.name == "text":  # read from the standard input
                typed = value
                alone.append("-")
            elif one.kind is Kind.CHECK:
                options += [one.option] if one.option else []
            elif one.option:
                options.append(f"{one.option}={value}")
            else:
                alone.append(value)
        if tool.settings:
            options.append(f"--env-file={self.settings}")
        special = _SPECIAL.get(tool.id)
        if special is not None:
            options, alone = special(self, values, options, alone)
        # Behind "--" nothing is an option any more, whatever it begins with.
        return [*tool.command.split(), *options, *(["--", *alone] if alone else [])], typed

    def _value(self, one: Field, given: Given, folder: Path) -> str | None:
        if one.kind is Kind.FILE:
            return self._file(given, folder)
        text = given.values.get(one.name, "")
        if one.kind is Kind.CHECK:
            return "on" if text == "on" else None
        if not text.strip():
            if one.needed:
                raise ActError(f"Something is missing: {one.label}.")
            return None
        if len(text) > (MAX_MESSAGE if one.kind is Kind.LONG else MAX_VALUE) or "\0" in text:
            raise ActError(f"That is too long: {one.label}.")
        if one.kind is Kind.LONG:
            return text
        if "\n" in text or "\r" in text:
            raise ActError(f"Only one line, please: {one.label}.")
        if one.kind is Kind.SECRET:
            return text
        return self._short(one, text.strip(), folder)

    def _short(self, one: Field, text: str, folder: Path) -> str:
        if one.kind is Kind.CHOICE and text not in dict(one.choices):
            raise ActError(f"Choose one of the list: {one.label}.")
        if one.kind in (Kind.FOLDER, Kind.PATH):
            return _place(one, text)
        if one.kind is Kind.INCIDENT:
            found = self.incident(text)
            if found is None:
                raise ActError("That incident is not there any more.")
            (folder / "incident.json").write_text(found, encoding="utf-8")
            return str(folder / "incident.json")
        return text

    @staticmethod
    def _file(given: Given, folder: Path) -> str:
        if given.file is None or not given.file_name:
            raise ActError("Choose a file first.")
        # Its own name says what it is meant to be, and is judged as well.
        place = folder / safe_name(given.file_name)
        shutil.move(given.file, place)
        return str(place)


def _place(one: Field, text: str) -> str:
    path = Path(text.strip('"')).expanduser()
    good = path.is_dir() if one.kind is Kind.FOLDER else path.exists()
    if not path.is_absolute() or not good:
        raise ActError(f"That is not there: {one.label}. Give the whole path.")
    return str(path)


Words = tuple[list[str], list[str]]


def _address(_r: Runner, values: dict[str, str], options: list[str], alone: list[str]) -> Words:
    return options if "online" in values else [*options, "--offline"], alone


def _with_audit(r: Runner, _v: dict[str, str], options: list[str], alone: list[str]) -> Words:
    return [*options, f"--dir={r.audit}"], alone


def _new_key(_r: Runner, values: dict[str, str], options: list[str], _a: list[str]) -> Words:
    return options, [str(Path(values["folder"]) / "team.key")]


def _collect(r: Runner, values: dict[str, str], options: list[str], _a: list[str]) -> Words:
    name = f"{safe_name(values['name'])} {r.now():%Y-%m-%d}.prohori"
    return [*options, f"--output={Path(values['folder']) / name}"], []


def _report(r: Runner, values: dict[str, str], options: list[str], _a: list[str]) -> Words:
    files = sorted(str(p) for p in Path(values["folder"]).glob("*.prohori"))[:200]
    if not files:
        raise ActError("There is no file of a PC (.prohori) in that folder.")
    out = r.reports / f"{r.now():%Y-%m-%d %H.%M} team"
    return [*options, f"--out={out}"], files


_SPECIAL: dict[str, Callable[[Runner, dict[str, str], list[str], list[str]], Words]] = {
    "address": _address,
    "log": _with_audit,
    "agent-targets": _with_audit,
    "team-key": _new_key,
    "team-collect": _collect,
    "team-report": _report,
}
