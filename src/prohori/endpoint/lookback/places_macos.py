# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What starts by itself on a Mac, who may sign in, and who may do everything (step 93a, ADR-0185).

Read from the files that decide it; nothing is started:

- **agents and daemons** of ``launchd`` in ``/Library`` and in each user's ``Library``: where nearly
  all malware for Macs settles. Those of macOS itself lie in ``/System``, which nobody can change;
- **cron**, the scripts of ``periodic``, and odd lines in start-up files of shells;
- **keys** that let somebody sign in over SSH, and the administrators.

An entry is odd when its command hides or fetches something, when its program lies in a temporary
or hidden folder, or when nobody vouches for the program: no signature, or one its maker gave
itself.
"""

import plistlib
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from prohori.endpoint.lookback.places import Autostart, Oddity, Place, Places
from prohori.endpoint.lookback.places_linux import (
    SHELL_FILES,
    Tree,
    cron_job,
    item_line,
    key_name,
    lines_of,
    odd_lines,
    program_of,
    risky,
)
from prohori.endpoint.os.provenance import Signature

_SYSTEM = ("Library/LaunchDaemons", "Library/LaunchAgents")
_TABLES = ("private/var/at/tabs", "usr/lib/cron/tabs")
_SCRIPTS = ("etc/periodic/daily", "etc/periodic/weekly", "etc/periodic/monthly")
#: Folders every program may write to and nobody looks into.
TEMPORARY = re.compile(r"^(?:/private)?/(?:tmp|var/tmp)/|^/Users/Shared/|^/private/var/folders/")
#: Folders below a home that Finder does not show.
_HIDDEN = re.compile(r"^/Users/[^/]+/(?:[^/]+/)*\.[^/]+/")
#: What only root, or an installer the user allowed, can put somewhere.
_OWN = re.compile(r"^/(?:System|usr/(?!local/)|bin|sbin)/?")
CODESIGN = "/usr/bin/codesign"


def read(tree: Tree, administrators: str = "") -> Places:
    """``administrators``: what ``dscl`` says about the group ``admin``."""
    places = Places(remote_desktop=None, not_read=tree.not_read)
    found = [entry for folder in _SYSTEM for entry in _launchd(tree, f"/{folder}")]
    for folder in _TABLES:
        for path in tree.names(folder):
            found += _cron(tree, path)
    for folder in _SCRIPTS:
        for path in tree.names(folder):
            found += [
                Autostart(Place.SCRIPT, path, line, item_line(path, line))
                for line in odd_lines(tree.text(path) or "")
            ]
    for home in tree.names("Users"):
        name = home.rpartition("/")[2]
        if name.startswith(".") or name in {"Shared", "Guest"}:
            continue
        found += _of_a_person(tree, home, name)
    places.autostarts = found
    _, _, names = administrators.partition(":")
    places.admins = [Autostart(Place.ADMIN, name, "group admin") for name in names.split()]
    return places


def _of_a_person(tree: Tree, home: str, name: str) -> Iterator[Autostart]:
    yield from _launchd(tree, f"{home}/Library/LaunchAgents", owner=name)
    for file in SHELL_FILES:
        path = f"{home}/{file}"
        for line in odd_lines(tree.text(path, theirs=True) or ""):
            yield Autostart(Place.SHELL, path, line, item_line(path, line), trigger=name)
    path = f"{home}/.ssh/authorized_keys"
    for line in lines_of(tree.text(path, theirs=True) or ""):
        yield Autostart(Place.KEY, f"{name}: {key_name(line)}", line, item_line(path, line))


def _cron(tree: Tree, path: str) -> Iterator[Autostart]:
    who = path.rpartition("/")[2]
    for line in lines_of(tree.text(path) or ""):
        when, command = cron_job(line)
        if command:
            yield Autostart(Place.CRON, f"{who}: {when}", command, item_line(path, line))


def _launchd(tree: Tree, folder: str, owner: str = "") -> Iterator[Autostart]:
    for path in tree.names(folder):
        if not path.endswith(".plist"):
            continue
        data = tree.data(path, theirs=bool(owner))
        command = command_of(data) if data is not None else ""
        if command:
            yield Autostart(Place.UNIT, path.rpartition("/")[2], command, path, trigger=owner)


def command_of(data: bytes) -> str:
    """What an agent or daemon starts; empty for a file that is none."""
    try:
        told: Any = plistlib.loads(data)
    except Exception:  # a damaged one ends in many ways, and must not end the look at the others
        return ""
    if not isinstance(told, dict):
        return ""
    given = told.get("ProgramArguments")
    # The same long text may stand there a million times over; only its beginning is shown.
    given = given[:200] if isinstance(given, list) else []
    words = [word[:2000] for word in given if isinstance(word, str)]
    program = told.get("Program")
    if isinstance(program, str):
        words = [program[:2000], *words[1:]]
    return " ".join(words)[:2000]


def oddity(signature: Callable[[str], Signature]) -> Callable[[Autostart], Oddity | None]:
    """Why an entry of this Mac is worth a look, if it is."""

    def judge(entry: Autostart) -> Oddity | None:
        if entry.place is Place.KEY:
            return Oddity.KEY
        program = program_of(entry.command)
        if TEMPORARY.match(program):
            return Oddity.TEMPORARY
        if risky(entry.command) or _HIDDEN.match(program):
            return Oddity.HIDDEN
        if any(TEMPORARY.match(w) or _HIDDEN.match(w) for w in entry.command.split()[1:]):
            return Oddity.HIDDEN  # a shell or Python that runs a script lying there
        if not program.startswith("/") or _OWN.match(program):
            return None
        nobody = signature(program) in {Signature.NONE, Signature.BROKEN}
        return Oddity.UNSIGNED if nobody else None

    return judge


Run = Callable[[list[str]], tuple[int, str]]


def signature_of(path: str, run: Run) -> Signature:
    """Who vouches for a program, as ``codesign`` says. A signature that a program gave itself
    ("ad hoc") names nobody."""
    code, said = run([CODESIGN, "--display", "--verbose=2", path])
    if "not signed at all" in said or "Signature=adhoc" in said:
        return Signature.NONE
    if code != 0:
        return Signature.UNKNOWN
    if run([CODESIGN, "--verify", "--strict", path])[0] != 0:
        return Signature.BROKEN
    return Signature.VALID if "Authority=Apple Root CA" in said else Signature.UNTRUSTED


def tree_of_this_mac() -> Tree:
    return Tree(Path("/"))
