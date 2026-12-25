# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a line really runs when it first gives the program another name (step 90b).

A command can be hidden by a detour in the same line: a variable, an alias or a function that holds
its name, or a script that is written and then run. The commands are read in order, and what was
set on the way is put in its place, so the checks see the command itself. A name that is only made
when the line runs (``$(...)``) cannot be followed; the guard asks about it.

Only what the line itself says is used. A variable set earlier, or by the system, stays as written.
"""

import itertools
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from prohori.endpoint.guard.shell import (
    MAX_COMMANDS,
    MAX_LENGTH,
    SUBSTITUTION,
    Command,
    Shell,
    in_group,
    parse,
)

#: Programs that only tell where a program is: a name taken from them is no secret.
_FINDERS = frozenset(
    [
        "which", "command", "type", "where", "whence", "dirname", "realpath", "readlink", "pyenv",
        "npm", "git", "brew", "nvm", "asdf", "mise", "rustup", "xcrun", "get-command", "gcm",
        "join-path", "resolve-path", "split-path", "convert-path", "cygpath",
    ]
)  # fmt: skip
_SPEAKERS = frozenset({"echo", "printf", "write-output", "write-host", "cat", "tee"})
_WRITERS = frozenset({"set-content", "add-content", "out-file", "new-item", "tee-object"})
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "source", "."})
_ALIAS = frozenset({"set-alias", "new-alias", "sal", "nal"})
_VARIABLE = re.compile(
    r"^(?:\$\{(?P<a>\w+)\}|\$(?:env:)?(?P<b>\w+)|%(?P<c>\w+)%)(?P<rest>.*)$", re.IGNORECASE | re.S
)
_ASSIGNED = re.compile(r"^\$(?:env:)?(\w+)=(.*)$", re.IGNORECASE | re.S)


@dataclass
class _Known:
    """What the line has set so far."""

    values: dict[str, str] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    #: Files it wrote, with what is in them.
    files: dict[str, str] = field(default_factory=dict)
    #: Texts read already: the same one is used over and over.
    parsed: dict[tuple[str, Shell, int], list[Command]] = field(default_factory=dict)

    def parse(self, text: str, shell: Shell, depth: int) -> list[Command]:
        key = (text, shell, depth)
        if key not in self.parsed:
            self.parsed[key] = parse(text, shell, depth)
        return list(self.parsed[key])


@dataclass(frozen=True)
class Followed:
    commands: list[Command]
    #: Texts written into a file that the same line then hands to an interpreter.
    code: list[str]
    #: Whether a program's name is only made when the line runs.
    made_up: bool
    #: Whether names stand for more than is read: the rest is judged as written.
    more: bool = False


def follow(commands: Iterable[Command]) -> Followed:
    """The commands with every name put in its place."""
    given = list(commands)
    known, out = _Known(), []
    code: dict[str, None] = {}
    made_up = False
    # What names may still stand for: commands, and characters of scripts in other languages.
    left, room = MAX_COMMANDS, 4 * MAX_LENGTH
    for index, command in enumerate(given):
        _learn(command, known)
        if not command.argv:
            out.append(command)
            continue
        first = command.argv[0]
        if first == SUBSTITUTION:
            if not _found_by_a_finder(given, index):
                made_up = True
            out.append(command)
            continue
        inner = _instead(command, known) if left >= 0 else []
        left -= len(inner)
        # An alias may not count (bash: in the line that sets it, or in a script), so the command is
        # judged under both names. A variable always stands for its value.
        both = [*inner, command] if inner and first.lower() in known.aliases else inner or [command]
        out += both
        for one in both:
            script, shell = _script(one, known)
            if script is None or left < 0 or room < 0:
                continue
            if shell is None:
                room -= 0 if script in code else len(script)
                code[script] = None
                continue
            found = known.parse(script, shell, command.depth + 1)
            left -= max(len(found), 1)
            if one.name in ("source", "."):
                out += [replace(c, group=(*one.group, *c.group)) for c in found]
            else:  # a shell of its own
                out += in_group(found, one.group)
    return Followed(out, list(code), made_up, left < 0 or room < 0)


def _learn(command: Command, known: _Known) -> None:
    argv = command.argv
    if not argv:
        _assign(command.env, known)
        return
    name = command.name
    if name in ("export", "declare", "local", "readonly", "set", "typeset"):
        _assign(argv[1:], known)
    elif name == "alias":
        for word in argv[1:]:
            short, sep, long = word.partition("=")
            if sep:
                known.aliases[short.lower()] = long
    elif name in _ALIAS:
        words = [w for w in argv[1:] if not w.startswith("-")]
        if len(words) >= 2:
            known.aliases[words[0].lower()] = words[1]
    elif name == "doskey":
        _assign(argv[1:], _Known(known.aliases))
    elif command.shell is Shell.POWERSHELL and argv[0].startswith("$"):
        found = _ASSIGNED.match("".join(argv[:2]) + " ".join(argv[2:]))
        if found:
            known.values[found.group(1).lower()] = found.group(2)
    text = _text_of(command)
    if text:
        for target in _targets(command):
            known.files[_file(target)] = known.files.get(_file(target), "") + text + "\n"


def _assign(words: Iterable[str], known: _Known) -> None:
    for word in words:
        name, sep, value = word.partition("=")
        if sep and re.fullmatch(r"\w+", name):
            known.values[name.lower()] = value


def _instead(command: Command, known: _Known) -> list[Command]:
    """The command under its real name; nothing when the name is its own."""
    first, rest = command.argv[0], command.argv[1:]
    if command.name == "call" and rest:  # cmd reads the line once more
        first, rest = rest[0], rest[1:]
    alias = known.aliases.get(first.lower())
    if alias is not None and command.name != "alias":
        return _again(alias, rest, command, known)
    found = _VARIABLE.match(first)
    if found is None or _assigns(command):
        return []
    value = known.values.get(next(g for g in found.groups()[:3] if g).lower())
    if value is None or SUBSTITUTION in value or first.startswith(("$" + value, "%" + value)):
        return []
    return _again(value + found.group("rest"), rest, command, known)


def _assigns(command: Command) -> bool:
    """PowerShell's ``$x = ...`` sets the variable; it does not run what is in it."""
    if command.shell is not Shell.POWERSHELL:
        return False
    after = command.argv[1:2]
    return bool(_ASSIGNED.match(command.argv[0])) or (bool(after) and after[0].startswith("="))


def _again(text: str, rest: tuple[str, ...], command: Command, known: _Known) -> list[Command]:
    inner = known.parse(text, command.shell, command.depth + 1)
    if not inner or not inner[-1].argv:
        return []
    inner = [replace(c, group=(*command.group, *c.group)) for c in inner]
    last = inner[-1]
    # The words after the name belong to the last command of what it stands for.
    inner[-1] = replace(last, argv=(*last.argv, *rest), writes=(*last.writes, *command.writes))
    return inner


def _found_by_a_finder(commands: list[Command], index: int) -> bool:
    """Whether the name came from a program that only looks one up."""
    depth = commands[index].depth
    nested = [c for c in commands if c.depth > depth and c.argv]
    return bool(nested) and all(c.name in _FINDERS for c in nested if c.depth == depth + 1)


# ---------------------------------------------------------------- scripts


def _text_of(command: Command) -> str:
    """What a command that only speaks puts into a file."""
    if command.stdin and command.name in ("cat", "tee"):
        return command.stdin
    words = command.argv[1:]
    if command.name in _SPEAKERS - {"cat", "tee"}:
        text = " ".join(w for w in words if not w.startswith("-") or " " in w)
        return text.replace("\\n", "\n")
    if command.name in _WRITERS:
        for option, value in itertools.pairwise(words):
            if option.lower() in ("-value", "-inputobject"):
                return value
        plain = [w for w in words if not w.startswith("-")]
        return plain[1] if len(plain) > 1 else ""
    return ""


def _targets(command: Command) -> list[str]:
    if command.writes:
        return list(command.writes)
    words = command.argv[1:]
    for option, value in itertools.pairwise(words):
        if option.lower() in ("-path", "-literalpath", "-filepath"):
            return [value]
    return [w for w in words if not w.startswith("-")][:1]


def _file(path: str) -> str:
    return re.split(r"[\\/]", path)[-1].lower()


def _script(command: Command, known: _Known) -> tuple[str | None, Shell | None]:
    """The text a command runs, when the line wrote it: with the shell it is for, or ``None``
    for another language."""
    name, words = command.name, [w for w in command.argv[1:] if not w.startswith("-")]
    if command.stdin and name in _POSIX_SHELLS:
        return command.stdin, Shell.BASH
    if command.stdin and re.match(r"(?:python|py|node|perl|ruby|php)[\d.]*$", name):
        return command.stdin, None
    if not known.files:
        return None, None
    itself = known.files.get(name) if name in known.files else None
    if itself is not None:  # ./t.sh, .\t.ps1
        return itself, _shell_for(name, command.shell)
    if words and _file(words[0]) in known.files:
        text = known.files[_file(words[0])]
        if name in _POSIX_SHELLS:
            return text, Shell.BASH
        if name in ("powershell", "pwsh"):
            return text, Shell.POWERSHELL
        if name in ("cmd", "call"):
            return text, Shell.CMD
        if re.match(r"(?:python|py|node|perl|ruby|php|deno|bun)[\d.]*w?$", name):
            return text, None
    return None, None


def _shell_for(name: str, shell: Shell) -> Shell | None:
    if name.endswith(".ps1"):
        return Shell.POWERSHELL
    if name.endswith((".bat", ".cmd")):
        return Shell.CMD
    return Shell.BASH if name.endswith(".sh") or shell is Shell.BASH else None
