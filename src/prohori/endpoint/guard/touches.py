# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What an agent's action is about to change, so a snapshot can be taken first.

A :class:`Touch` is one thing a command or file tool changes: a file or folder (written or
deleted), a registry key, a user or machine environment variable, or a git repository's refs
and index. :func:`shell_touches` reads a command line with the guard's shell reader;
targets it cannot know before the command runs (``> "$OUT"``, ``rm $(cat list)``) are returned
as *unknown* instead, so the record says what was not kept.

Like :mod:`~prohori.endpoint.guard.decide`, this is a pure function of the command and the
:class:`~prohori.endpoint.guard.paths.Environment`, apart from expanding wildcards, which
looks at the disk.
"""

import glob
import os
import re
from dataclasses import dataclass
from enum import StrEnum

from prohori.endpoint.guard.classify import Line, _ps, bare, classify_one, whole_line
from prohori.endpoint.guard.model import PathKind, PathOp
from prohori.endpoint.guard.paths import Environment, has_wildcard, unescape
from prohori.endpoint.guard.registry import parse_key
from prohori.endpoint.guard.shell import SUBSTITUTION, Command, Shell, command_name, parse

#: A wildcard is expanded into at most this many paths; more are not kept one by one.
MAX_MATCHES = 200


class TouchKind(StrEnum):
    FILE = "file"
    REGISTRY = "registry"
    ENVIRONMENT = "environment"
    GIT = "git"


@dataclass(frozen=True)
class Touch:
    """One thing an action changes.

    ``target`` is an absolute path (files, git: the folder the command runs in), a canonical
    registry key, or ``scope:NAME`` for an environment variable (``user:PATH``).
    """

    kind: TouchKind
    target: str
    by: str = ""


@dataclass(frozen=True)
class Touches:
    found: tuple[Touch, ...] = ()
    #: What the action changes that cannot be named before it runs, in plain words.
    unknown: tuple[str, ...] = ()


#: git commands that move refs, change the index or rewrite files git tracks.
GIT_CHANGES = frozenset(
    {
        "add",
        "am",
        "apply",
        "branch",
        "checkout",
        "cherry-pick",
        "clean",
        "commit",
        "fetch",
        "merge",
        "mv",
        "notes",
        "pull",
        "read-tree",
        "rebase",
        "replace",
        "reset",
        "restore",
        "revert",
        "rm",
        "stash",
        "switch",
        "symbolic-ref",
        "tag",
        "update-index",
        "update-ref",
        "worktree",
    }
)
_GIT_VALUES = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})
#: PowerShell commands that change the registry when their path is a registry key.
_PS_REGISTRY = frozenset(
    {
        "set-itemproperty",
        "new-itemproperty",
        "remove-itemproperty",
        "rename-itemproperty",
        "clear-itemproperty",
        "new-item",
        "remove-item",
        "set-item",
        "clear-item",
        "rename-item",
        "copy-item",
        "move-item",
    }
)
_PS_ALIASES = {
    "sp": "set-itemproperty",
    "rp": "remove-itemproperty",
    "rnp": "rename-itemproperty",
    "clp": "clear-itemproperty",
    "ni": "new-item",
    "ri": "remove-item",
    "rm": "remove-item",
    "del": "remove-item",
    "rd": "remove-item",
    "rmdir": "remove-item",
    "erase": "remove-item",
    "si": "set-item",
    "cli": "clear-item",
    "rni": "rename-item",
    "ren": "rename-item",
    "cp": "copy-item",
    "copy": "copy-item",
    "cpi": "copy-item",
    "mi": "move-item",
    "mv": "move-item",
    "move": "move-item",
}
_REG_CHANGES = frozenset({"add", "delete", "import", "copy", "restore", "load", "unload"})
_SET_ENVIRONMENT = re.compile(
    r"\[(?:system\.)?environment\]::setenvironmentvariable\s*\(\s*"
    r"(?P<q>['\"])(?P<name>[^'\"]+)(?P=q)\s*,(?P<rest>[^)]*)\)",
    re.IGNORECASE,
)


def shell_touches(text: str, shell: Shell, env: Environment) -> Touches:
    """What a command line changes, following ``cd`` the way the decision does."""
    found: list[Touch] = []
    unknown: list[str] = []
    if shell is Shell.POWERSHELL:
        found.extend(_environment_calls(text))
    line = Line(env)
    for command in whole_line(parse(text, shell))[0]:
        if command.opaque:
            unknown.append(f"a command Prohori cannot read ({command.opaque})")
            continue
        line.enter(command)
        _command(command, env, line, found, unknown)
    unique = {(t.kind, t.target): t for t in reversed(found)}  # the first mention wins
    return Touches(tuple(reversed(unique.values())), tuple(dict.fromkeys(unknown)))


def _command(
    command: Command, start: Environment, line: Line, found: list[Touch], unknown: list[str]
) -> None:
    env = line.env or start
    if command.shell is Shell.POWERSHELL:
        command = bare(command)
    name = command.name
    if command.shell is Shell.POWERSHELL:
        name = _PS_ALIASES.get(name, name)
    args = list(command.argv[1:])
    keys: set[str] = set()
    if name == "reg" and args and args[0].lower() in _REG_CHANGES:
        keys = _reg_keys(args)
    elif command.shell is Shell.POWERSHELL and name in _PS_REGISTRY:
        keys = _ps_keys(args)
    for key in sorted(keys):
        found.append(Touch(TouchKind.REGISTRY, key, by=command.name))
    if name == "setx":
        found.extend(_setx(args))
    if name == "git":
        found.extend(_git(args, env))
    for op in classify_one(command, line).paths:
        if op.kind is PathKind.READ or parse_key(op.target) is not None:
            continue
        at = start.at(op.folder, op.folder_known, op.folder_pattern)
        _path(op, at, found, unknown, op.by or command.name)


def _path(op: PathOp, env: Environment, found: list[Touch], unknown: list[str], by: str) -> None:
    target = op.target
    resolved = env.pattern(op.pattern or target)
    if resolved is None or SUBSTITUTION in target:
        unknown.append(f"{by} {target}: the path is only known when the command runs")
        return
    if not has_wildcard(resolved):
        found.append(Touch(TouchKind.FILE, unescape(resolved), by))
        return
    matches = sorted(glob.glob(resolved, include_hidden=True))  # noqa: PTH207 - a pattern
    if not matches and os.path.lexists(unescape(resolved)):
        matches = [unescape(resolved)]  # bash takes a pattern without matches as the name
    if len(matches) > MAX_MATCHES:
        unknown.append(f"{by} {target}: more than {MAX_MATCHES} matches")
        return
    found.extend(Touch(TouchKind.FILE, match, by) for match in matches)


def _reg_keys(args: list[str]) -> set[str]:
    action, operands = args[0].lower(), [a for a in args[1:] if not a.startswith(("/", "-"))]
    if action == "import" or not operands:
        return set()  # the keys are in the .reg file
    picks = operands[:2] if action == "copy" else operands[:1]
    return {key for key in (parse_key(o) for o in picks) if key}


def _ps_keys(args: list[str]) -> set[str]:
    named, positional = _ps(args, ("path", "literalpath", "destination", "name", "value", "type"))
    texts = [named[k] for k in ("path", "literalpath", "destination") if k in named]
    texts = texts or positional[:1]
    keys: set[str] = set()
    for text in texts:
        for part in text.split(","):
            key = parse_key(part)
            if key is not None and "*" not in key:
                keys.add(key)
    return keys


def _setx(args: list[str]) -> list[Touch]:
    operands = [a for a in args if not a.startswith(("/", "-"))]
    machine = any(a.lower() in ("/m", "-m") for a in args)
    if not operands or any(a.lower() in ("/s", "/u", "/p", "/k", "/f") for a in args):
        return []
    scope = "machine" if machine else "user"
    return [Touch(TouchKind.ENVIRONMENT, f"{scope}:{operands[0]}", by="setx")]


def _environment_calls(text: str) -> list[Touch]:
    touches: list[Touch] = []
    for match in _SET_ENVIRONMENT.finditer(text):
        rest = match.group("rest").lower()
        scope = "machine" if "machine" in rest else "user" if "user" in rest else None
        if scope is not None:  # the process scope changes nothing that lasts
            target = f"{scope}:{match.group('name')}"
            touches.append(Touch(TouchKind.ENVIRONMENT, target, by="SetEnvironmentVariable"))
    return touches


def _git(args: list[str], env: Environment) -> list[Touch]:
    folder, i = env.cwd_path(), 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C" and i + 1 < len(args):
            folder = env.resolve(args[i + 1], base=folder) or folder
        i += 2 if args[i] in _GIT_VALUES else 1
    if i >= len(args) or args[i].lower() not in GIT_CHANGES:
        return []
    return [Touch(TouchKind.GIT, folder, by=f"git {args[i].lower()}")]


def program_names(text: str, shell: Shell) -> list[str]:
    """The programs a command line runs, for records that leave out the command itself."""
    return list(dict.fromkeys(command_name(c.argv[0]) for c in parse(text, shell) if c.argv))
