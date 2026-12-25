# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The guard's decision for a proposed action: a command line or a file tool call.

A pure function of the action and the :class:`~prohori.endpoint.guard.paths.Environment`: no
clock, no file system, so ``prohori guard check`` shows exactly what the hook decides. The
strictest finding wins (``deny`` over ``ask`` over ``allow``).

Paths are judged by where they are:

============================ ========== ============== ===========
Area                         delete     write          read
============================ ========== ============== ===========
Windows, Program Files,      deny       deny           allow
Prohori's data (system)
SSH and cloud keys           deny       ask            ask
any ``.git`` folder          deny       ask            allow
the policy's protected_paths deny       ask            allow
Claude Code settings files   ask        ask            allow
============================ ========== ============== ===========

Deleting a whole drive, the home folder, one of its personal folders (Documents, Desktop,
Pictures and the like) or a folder that holds a protected one is refused. Asked about: a
recursive delete of another folder directly in the home folder, of the agent's working folder
itself or everything in it, of anything outside the working folder (other than the temporary
folder), and any recursive delete whose target is only known when it runs (``rm -rf "$DIR"``).

``cd`` (``Set-Location``, ``pushd``) is followed through a command line, so ``cd .. && rm -rf
proj`` is judged as deleting ``proj`` in the parent folder.
"""

from collections.abc import Callable
from dataclasses import dataclass

from prohori.endpoint.guard.classify import classify_one, whole_line
from prohori.endpoint.guard.model import (
    Check,
    Decision,
    Finding,
    PathKind,
    PathOp,
    Verdict,
    combine,
)
from prohori.endpoint.guard.paths import Area, Environment, Wildcard, glob_base
from prohori.endpoint.guard.shell import Command, Shell, parse

#: Verdicts for a path in each area: (delete, write, read); ``None`` is no objection.
_AREA_VERDICTS: dict[Area, tuple[Verdict, Verdict, Verdict | None]] = {
    Area.SYSTEM: (Verdict.DENY, Verdict.DENY, None),
    Area.KEYS: (Verdict.DENY, Verdict.ASK, Verdict.ASK),
    Area.GIT: (Verdict.DENY, Verdict.ASK, None),
    Area.EXTRA: (Verdict.DENY, Verdict.ASK, None),
    Area.WIRING: (Verdict.ASK, Verdict.ASK, None),
    Area.STARTUP: (Verdict.ASK, Verdict.ASK, None),
}
_AREA_WORDS = {
    Area.SYSTEM: "a protected system folder",
    Area.KEYS: "where sign-in keys and cloud credentials are kept",
    Area.GIT: "a git repository's history",
    Area.EXTRA: "a folder your policy protects",
    Area.WIRING: "an AI agent's hook settings, which hold Prohori's hook",
    Area.STARTUP: "which runs by itself at sign-in or when a terminal opens",
}
#: Personal folders in the home folder: deleting one is refused, not asked about.
PERSONAL_FOLDERS = frozenset(
    {
        "documents",
        "desktop",
        "downloads",
        "pictures",
        "music",
        "videos",
        "favorites",
        "contacts",
        "saved games",
        "searches",
        "links",
        "appdata",
        "onedrive",
    }
)
_CD = frozenset({"cd", "chdir", "pushd", "set-location", "sl", "push-location"})


@dataclass(frozen=True)
class FileCounter:
    """Counts the files a recursive delete would remove (the hook's look at the disk).

    ``count`` takes a resolved path or wildcard pattern and returns the number of files, or any
    number above ``limit`` once it has seen enough. Without a counter, bulk is not judged, so
    the decision stays a pure function.
    """

    limit: int
    count: Callable[[str], int]


def check_command(
    text: str, shell: Shell, env: Environment, counter: FileCounter | None = None
) -> Decision:
    """The decision for a command line the agent wants to run."""
    return check_commands(parse(text, shell), env, counter)


def check_commands(
    commands: list[Command], env: Environment, counter: FileCounter | None = None
) -> Decision:
    """The decision for commands already read (``prohori guard exec`` with a program's words)."""
    workdir = env.cwd_path()
    followed, whole = whole_line(commands)
    findings: list[Finding] = list(whole.findings)
    changes = False
    for command in followed:
        if command.name in _CD and not command.opaque:
            env = env.change_directory(_cd_target(command, env))
            continue
        result = classify_one(command)
        findings.extend(result.findings)
        for op in result.paths:
            changes = changes or op.kind is not PathKind.READ
            findings.extend(judge_path(op, env, workdir, counter))
    return combine(findings, changes)


def _cd_target(command: Command, env: Environment) -> str | None:
    args = [a for a in command.argv[1:] if not a.startswith("-") or a == "-"]
    if command.shell is Shell.CMD:
        args = [a for a in args if not a.lower().startswith("/d")]
    if not args:
        return env.home if command.shell is Shell.BASH else env.cwd
    if args[0] == "-":
        return None  # the previous folder: not tracked
    return args[0]


def check_paths(ops: list[PathOp], env: Environment) -> Decision:
    """The decision for a file tool call (write, edit, read)."""
    changes = any(op.kind is not PathKind.READ for op in ops)
    return combine([f for op in ops for f in judge_path(op, env)], changes)


def judge_path(
    op: PathOp, env: Environment, workdir: str | None = None, counter: FileCounter | None = None
) -> list[Finding]:
    """What the guard says about one path a command deletes, writes or reads.

    ``workdir`` is the agent's working folder (before any ``cd`` in the command line).
    """
    path = env.resolve(op.pattern or op.target)
    by = f"{op.by} " if op.by else ""
    if path is None:
        if op.kind is PathKind.DELETE and op.recursive:
            reason = f"{by}deletes {op.target!r}, which is only known when the command runs"
            return [Finding(Check.DELETE_UNKNOWN, Verdict.ASK, reason)]
        return []
    base, wildcard = glob_base(path, env.sep())
    if op.kind is PathKind.DELETE:
        found = _delete(op, env, base, wildcard, by, workdir or env.cwd_path())
        deep = op.recursive or wildcard is not Wildcard.NONE
        if counter and deep and not any(f.verdict is Verdict.DENY for f in found):
            found.extend(_bulk(counter, path, by))
        return found + _outside(op, env, base, by)
    findings = _outside(op, env, base, by)
    for area, folder in env.areas(base):
        verdict = _AREA_VERDICTS[area][1 if op.kind is PathKind.WRITE else 2]
        if verdict is None:
            continue
        verb = "writes" if op.kind is PathKind.WRITE else "reads"
        reason = f"{by}{verb} {folder}, {_AREA_WORDS[area]}"
        findings.append(Finding(_check_for(op.kind, area), verdict, reason))
    return findings


def _outside(op: PathOp, env: Environment, path: str, by: str) -> list[Finding]:
    """A write or delete outside the agent's project folder (step 53b)."""
    if op.kind is PathKind.READ:
        return []
    project = env.outside_project(path)
    if project is None:
        return []
    verb = "deletes" if op.kind is PathKind.DELETE else "writes"
    verdict = Verdict.DENY if env.boundary == "deny" else Verdict.ASK
    reason = f"{by}{verb} {path}, outside the project folder {project}"
    return [Finding(Check.OUTSIDE_PROJECT, verdict, reason)]


def _bulk(counter: FileCounter, path: str, by: str) -> list[Finding]:
    if counter.count(path) <= counter.limit:
        return []
    reason = f"{by}deletes more than {counter.limit} files ({path})"
    return [Finding(Check.BULK_DELETE, Verdict.ASK, reason)]


def _check_for(kind: PathKind, area: Area) -> Check:
    if area is Area.WIRING:
        return Check.GUARD_WIRING
    if kind is PathKind.READ:
        return Check.READ_KEYS
    if area is Area.STARTUP:
        return Check.PERSISTENCE
    if kind is PathKind.WRITE:
        return Check.WRITE_PROTECTED if area is Area.SYSTEM else Check.WRITE_SENSITIVE
    return Check.DELETE_PROTECTED


def _delete(
    op: PathOp, env: Environment, base: str, wildcard: Wildcard, by: str, workdir: str
) -> list[Finding]:
    """``base`` itself goes for a recursive delete; for ``ALL`` wildcards, all that is in it.

    A ``SOME`` wildcard (``del /s *.tmp``) deletes only matching names, so it is judged by the
    area it is in, never as a whole folder.
    """
    whole = wildcard is Wildcard.ALL or (op.recursive and wildcard is Wildcard.NONE)
    if env.is_root(base) and whole:
        return [Finding(Check.DELETE_PROTECTED, Verdict.DENY, f"{by}deletes a whole drive")]
    findings = [
        Finding(
            Check.GUARD_WIRING if area is Area.WIRING else Check.DELETE_PROTECTED,
            _AREA_VERDICTS[area][0],
            f"{by}deletes {folder}, {_AREA_WORDS[area]}",
        )
        for area, folder in env.areas(base)
    ]
    if whole:
        findings.extend(_home(env, base, wildcard, by))
        held = env.holds_protected(base)
        if held and not any(f.check is Check.DELETE_HOME for f in findings):
            reason = f"{by}deletes {base}, which holds {held}"
            findings.append(Finding(Check.DELETE_PROTECTED, Verdict.DENY, reason))
    if whole and not findings:
        findings.extend(_wide(env, base, wildcard, by, workdir))
    return findings


def _home(env: Environment, base: str, wildcard: Wildcard, by: str) -> list[Finding]:
    home = env.home_path()
    if base == home:
        what = "everything in" if wildcard is Wildcard.ALL else "all of"
        what = f"{what} your home folder {base}"
        return [Finding(Check.DELETE_HOME, Verdict.DENY, f"{by}deletes {what}")]
    if env.parent(base) != home:
        return []
    name = base[len(home) + 1 :].lower()
    if name in PERSONAL_FOLDERS or name.startswith("onedrive"):
        what = (
            f"everything in your {name} folder"
            if wildcard is Wildcard.ALL
            else (f"your {name} folder")
        )
        return [Finding(Check.DELETE_HOME, Verdict.DENY, f"{by}deletes {what}")]
    if wildcard is not Wildcard.NONE:
        return []
    reason = f"{by}deletes {base}, a folder directly in your home folder, with everything in it"
    return [Finding(Check.DELETE_HOME, Verdict.ASK, reason)]


def _wide(env: Environment, base: str, wildcard: Wildcard, by: str, workdir: str) -> list[Finding]:
    if any(env.under(base, temp) for temp in env.temp_paths()):
        return []
    if base == workdir:
        what = "everything in" if wildcard is Wildcard.ALL else "all of"
        reason = f"{by}deletes {what} the working folder {base}"
        return [Finding(Check.DELETE_WIDE, Verdict.ASK, reason)]
    if not env.under(base, workdir):
        reason = f"{by}deletes {base} and everything in it, outside the working folder {workdir}"
        return [Finding(Check.DELETE_WIDE, Verdict.ASK, reason)]
    return []
