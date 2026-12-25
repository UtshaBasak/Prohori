# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What one simple command does, as far as the guard cares.

Each command becomes the paths it deletes, writes or reads (judged later against the protected
areas, see :mod:`~prohori.endpoint.guard.decide`) and findings that need no path: a force
push, turning Defender off, elevating, clearing an event log, sending something out.

Commands are matched by program name, in the shell they run in: ``rm`` is ``Remove-Item`` in
PowerShell and ``sc`` is ``Set-Content`` there, while ``sc.exe`` is the service tool. Wrappers
(``sudo``, ``env``, ``nohup``, ``uv run``, ``xargs``) are looked through, and shells started
inside the command (``bash -c``, ``powershell -Command``, ``-EncodedCommand``, ``cmd /c``) are
read in turn. What the guard cannot read, such as ``eval`` of a variable or code piped from a
download into a shell, is a finding of its own, so the user is asked.
"""

import base64
import binascii
import glob
import re
import shlex
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from prohori.endpoint.guard import follow, moreways, unixways
from prohori.endpoint.guard.destinations import Destination, destinations
from prohori.endpoint.guard.installs import Install, installs
from prohori.endpoint.guard.model import Check, Finding, PathKind, PathOp, Verdict
from prohori.endpoint.guard.paths import Environment, has_wildcard
from prohori.endpoint.guard.shell import (
    MAX_COMMANDS,
    MAX_GROUPS,
    SUBSTITUTION,
    Command,
    Shell,
    Word,
    command_name,
    parse,
)

#: Commands that change the folder the next ones run in.
_CD = frozenset({"cd", "chdir", "pushd", "set-location", "sl", "push-location"})
_BACK = frozenset({"popd", "pop-location"})
#: Wrappers inside wrappers (``sudo nohup sudo ...``) are looked through this far.
MAX_WRAPPED = 40
_TOO_MANY = "more commands in one line than are read"
#: Paths beyond the first that the words of one line may name.
MAX_LISTED = 2000


class Line:
    """What one command of a line leaves for the next: the folder it runs in, and how much of
    the line is still read."""

    def __init__(self, env: Environment | None = None) -> None:
        #: ``None``: the caller asks nothing about folders.
        self.env = env
        self.start = env
        self._pushed: tuple[Environment, ...] = ()
        #: The subshells the last command was in, each with what was there before it.
        self._groups: list[tuple[int, Environment | None, tuple[Environment, ...]]] = []
        self._left = [MAX_COMMANDS]
        self._listed = [MAX_LISTED]
        self._parsed: dict[tuple[str, Shell, int], list[Command]] = {}

    def enter(self, command: Command) -> None:
        """Go into the subshells ``command`` runs in, and out of those it does not."""
        group, common = command.group[:MAX_GROUPS], 0
        while (
            common < min(len(group), len(self._groups))
            and self._groups[common][0] == (group[common])
        ):
            common += 1
        while len(self._groups) > common:
            _, self.env, self._pushed = self._groups.pop()
        self._groups.extend((g, self.env, self._pushed) for g in group[common:])

    def child(self) -> "Line":
        """The line of a shell started inside: a ``cd`` there stays there."""
        child = Line(self.env)
        child.start, child._pushed = self.start, self._pushed
        child._left, child._parsed = self._left, self._parsed
        child._listed = self._listed
        return child

    def spend(self) -> bool:
        """Whether one more command of a text inside the line is still read."""
        self._left[0] -= 1
        return self._left[0] >= 0

    def take(self, more: int) -> bool:
        """Whether ``more`` paths of a list are still judged."""
        self._listed[0] -= more
        return self._listed[0] >= 0

    def parse(self, source: str, shell: Shell, depth: int) -> list[Command]:
        key = (source, shell, depth)
        if key not in self._parsed:
            self._parsed[key] = parse(source, shell, depth)
        return self._parsed[key]

    @property
    def folder(self) -> tuple[str, bool, str]:
        """``PathOp.folder``, ``folder_known`` and ``folder_pattern`` for a path named now."""
        if self.env is None or self.env is self.start:
            return "", True, ""
        return self.env.cwd, self.env.cwd_known, self.env.cwd_pattern

    def change(self, command: Command) -> None:
        """``cd``, ``pushd``, ``popd`` and PowerShell's names for them."""
        if self.env is None:
            return
        if command.name in _BACK:
            if self._pushed:
                self.env, self._pushed = self._pushed[-1], self._pushed[:-1]
            else:  # a folder pushed before this line: not known
                self.env = self.env.change_directory(None)
            return
        before = self.env
        if command.name in ("pushd", "push-location"):
            if command.name == "pushd" and len(command.argv) == 1 and self._pushed:
                self.env, self._pushed = self._pushed[-1], (*self._pushed[:-1], before)
                return
            self._pushed = (*self._pushed[-MAX_GROUPS:], before)
        target = _cd_target(command, before)
        wild = isinstance(target, Word) and any(has_wildcard(p or t) for t, p in target.pieces)
        self.env = before.change_directory(target, wild)


def _cd_target(command: Command, env: Environment) -> str | None:
    args = [a for a in command.argv[1:] if not a.startswith("-") or a == "-"]
    if command.shell is Shell.CMD:
        args = [a for a in args if not a.lower().startswith("/d")]
    if not args:
        return env.home if command.shell is Shell.BASH else env.cwd
    if args[0] == "-":
        return None  # the previous folder: not tracked
    return args[0]


@dataclass
class Result:
    paths: list[PathOp] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    #: The hosts the commands connect to (step 53a).
    destinations: list[Destination] = field(default_factory=list)
    #: The packages they would fetch from a public registry (step 57a).
    installs: list[Install] = field(default_factory=list)
    line: Line = field(default_factory=Line)
    #: How many wrappers the command being judged is inside.
    wrapped: int = 0

    def path(
        self, kind: PathKind, targets: Iterable[str], by: str, recursive: bool = False
    ) -> None:
        for target in targets:
            named = list(_named(target))
            if len(named) > 1 and not self.line.take(len(named) - 1):
                self.ask(Check.HIDDEN, "Prohori cannot read this command (too many paths in one)")
                named = named[:1]
            for part, pattern in named:
                self.paths.append(PathOp(kind, part, recursive, by, pattern, *self.line.folder))

    def find(self, check: Check, verdict: Verdict, reason: str) -> None:
        self.findings.append(Finding(check, verdict, reason))

    def ask(self, check: Check, reason: str) -> None:
        self.find(check, Verdict.ASK, reason)

    def deny(self, check: Check, reason: str) -> None:
        self.find(check, Verdict.DENY, reason)


def _split_list(target: str) -> list[str]:
    """PowerShell takes several paths separated by commas: ``Remove-Item a,b``."""
    if "," in target and SUBSTITUTION not in target:
        return [p for p in target.split(",") if p]
    return [target]


def _named(word: str) -> Iterable[tuple[str, str]]:
    """The paths a word names, each with its pattern (empty: the path itself)."""
    if isinstance(word, Word):
        return word.pieces
    return [(part, "") for part in _split_list(word)]


def _literal(word: str) -> Word:
    """The word for a parameter that knows no wildcards (``-LiteralPath``)."""
    return Word(word, tuple((part, glob.escape(part)) for part, _ in _named(word)))


def classify(commands: list[Command], env: Environment | None = None) -> Result:
    """What the commands (from :func:`~prohori.endpoint.guard.shell.parse`) do. With ``env``,
    ``cd`` is followed and each path says which folder it is read in."""
    followed, result = whole_line(commands)
    result.line = Line(env)
    for command in followed:
        result.line.enter(command)
        _classify(command, result)
    return result


def whole_line(commands: list[Command]) -> tuple[list[Command], Result]:
    """The commands with every name put in its place (:mod:`.follow`), and what only the line as a
    whole shows. For a caller that then takes the commands one at a time."""
    result = Result()
    line = follow.follow(commands)
    if line.made_up:
        result.ask(Check.HIDDEN, "the program's name is only made when the command runs")
    if line.more:
        result.ask(Check.HIDDEN, f"Prohori cannot read this command ({_TOO_MANY})")
    if any(_RISKY_CODE.search(code) or _KEY_NAMES.search(code) for code in line.code):
        result.ask(Check.HIDDEN, "it writes a program and runs it, which deletes, writes or sends")
    _whole_environment(line.commands, result)
    return line.commands, result


def classify_one(command: Command, line: Line | None = None) -> Result:
    """What one command of a line does, once :func:`whole_line` has read the line. ``line``
    carries the folder from one command to the next."""
    result = Result(line=line or Line())
    result.line.enter(command)
    _classify(command, result)
    return result


_PS_ASSIGNED = re.compile(r"\$[\w:]+(?:\.\w+)*\s*[-+*/]?=(?P<value>.*)", re.S)


def bare(command: Command) -> Command:
    """A PowerShell command without what only stands before it: ``. ``, ``& `` and ``$x =``."""
    argv = list(command.argv)
    while argv:
        if argv[0] in (".", "&"):
            del argv[0]
            continue
        if not argv[0].startswith("$"):
            break
        if (assigned := _PS_ASSIGNED.fullmatch(argv[0])) is not None:
            value, rest = assigned["value"], argv[1:]
        elif argv[1:] and argv[1].startswith(("=", "+=", "-=")):
            value, rest = argv[1].split("=", 1)[1], argv[2:]
        else:
            break
        words = [value, *rest] if value else rest
        # "$x = 'format'" is a text; with words after it, or a cmdlet's name, it is run.
        if not words or (len(words) == 1 and "-" not in words[0]):
            break
        argv = words
    return command if tuple(argv) == command.argv else replace(command, argv=tuple(argv))


def _whole_environment(commands: list[Command], out: Result) -> None:
    following: list[Command | None] = []
    last: dict[int, Command] = {}  # substitutions come between a command and its pipe
    for command in reversed(commands):
        following.append(last.get(command.depth))
        last[command.depth] = command
    for command, after in zip(commands, reversed(following), strict=True):
        if not command.argv or command.writes:
            continue
        name, args = _program(command)
        piped = after.name if after is not None and after.piped_from == command.name else ""
        way = moreways.shows_environment(name, args, piped)
        if way is not None:
            out.find(*way)


def _classify(command: Command, out: Result) -> None:
    if command.opaque:
        out.ask(Check.HIDDEN, f"Prohori cannot read this command ({command.opaque})")
        return
    out.path(PathKind.WRITE, command.writes, "a redirection")
    out.path(PathKind.READ, command.reads, "a redirection")
    if command.shell is Shell.POWERSHELL:
        command = bare(command)
    if not command.argv:
        out.destinations.extend(destinations("", [], command))
        return
    name, args = _program(command)
    if name in _CD or name in _BACK:
        out.line.change(command)
        return
    handler = _HANDLERS.get((command.shell, name)) or _HANDLERS.get((None, name))
    if handler is not None:
        handler(Call(command, name, args), out)
    else:
        old = command.argv[0].startswith("/etc/init.d/")  # as "service NAME stop"
        way = unixways.judge("service", [name, *args]) if old else unixways.judge(name, args)
        if way is not None:
            out.find(*way)
    for more in moreways.judge(name, args):
        out.find(*more)
    if handler is None and name not in _OWN_KEYS:
        out.path(PathKind.READ, [a for a in args if _PATHLIKE.search(a)], command.name)
    out.destinations.extend(destinations(name, args, command))
    out.installs.extend(installs(name, args))


#: Programs that use a key where it lies, and show nothing of it.
_OWN_KEYS = frozenset({"ssh-add", "ssh-keygen", "ssh-copy-id", "mkdir", "ls", "stat", "test", "["})
_PATHLIKE = re.compile(r"[\\/~]")


def _program(command: Command) -> tuple[str, list[str]]:
    """The program's name as the shell finds it, and its arguments."""
    raw = command.argv[0]
    name = command_name(raw)
    if (
        command.shell is Shell.POWERSHELL
        and name in _PS_ALIASES
        and not raw.lower().endswith(".exe")
    ):
        name = _PS_ALIASES[name]
    args = list(command.argv[1:])
    if command.shell is Shell.BASH and name in _WINDOWS_PROGRAMS:
        args = [_WINDOWS_SWITCH.sub("/", a) for a in args]
    if (versioned := _VERSIONED.fullmatch(name)) is not None:  # python3.12 is python3
        name = versioned["name"] + ("3" if name.startswith("python3") else "")
    return name, args


_VERSIONED = re.compile(r"(?P<name>python|pythonw|node|perl|ruby|php)\d+(?:\.\d+)*t?")


#: Windows' own programs: Git Bash wants their switches as ``//c``, since it takes ``/c`` for a
#: path and rewrites it. ``//server/share`` is a path there too and stays.
_WINDOWS_PROGRAMS = frozenset(
    [
        "cmd", "powershell", "pwsh", "net", "net1", "sc", "reg", "schtasks", "taskkill",
        "robocopy", "netsh", "wevtutil", "auditpol", "vssadmin", "wbadmin", "bcdedit", "fsutil",
        "icacls", "cacls", "takeown", "attrib", "wmic", "findstr", "runas",
    ]
)  # fmt: skip
_WINDOWS_SWITCH = re.compile(r"^//(?=[^/\\]*$)")


@dataclass(frozen=True)
class Call:
    command: Command
    name: str
    args: list[str]

    @property
    def shell(self) -> Shell:
        return self.command.shell

    @property
    def display(self) -> str:
        """The program as the command wrote it, for reasons: ``Set-MpPreference``, ``rm``."""
        return re.split(r"[\\/]", self.command.argv[0])[-1] if self.command.argv else self.name

    def again(self, argv: list[str], out: Result, shell: Shell | None = None) -> None:
        """Classify ``argv`` as a command of its own (a wrapper's inner command)."""
        if not argv:
            return
        inner = Command(
            tuple(argv),
            shell or self.shell,
            piped_from=self.command.piped_from,
            depth=self.command.depth,
        )
        if out.wrapped >= MAX_WRAPPED:
            out.ask(Check.HIDDEN, "Prohori cannot read this command (too many programs in one)")
            return
        out.wrapped += 1
        _classify(inner, out)
        out.wrapped -= 1

    def text(self, source: str, shell: Shell, out: Result, *, same: bool = False) -> None:
        """Read ``source`` as a command line in ``shell`` (``bash -c``, ``cmd /c``). ``same``:
        it runs in this shell (``eval``), so a ``cd`` in it goes on."""
        outer = out.line
        line = outer if same else outer.child()
        commands = outer.parse(source, shell, self.command.depth + 1)
        if same:
            group = self.command.group
            commands = [replace(c, group=(*group, *c.group)) for c in commands]
        out.line = line
        for inner in commands:
            if not line.spend():
                out.ask(Check.HIDDEN, f"Prohori cannot read this command ({_TOO_MANY})")
                break
            line.enter(inner)
            _classify(inner, out)
        out.line = outer


# ---------------------------------------------------------------- argument helpers


def _posix(args: list[str]) -> tuple[set[str], list[str]]:
    """Flags (single letters and long names) and the remaining operands."""
    flags: set[str] = set()
    operands: list[str] = []
    rest = False
    for arg in args:
        if rest or arg == "-" or not arg.startswith("-"):
            operands.append(arg)
        elif arg == "--":
            rest = True
        elif arg.startswith("--"):
            flags.add(arg[2:].split("=", 1)[0])
        else:
            flags.update(arg[1:])
    return flags, operands


#: Parameters every cmdlet has.
_PS_COMMON_VALUES = (
    "erroraction",
    "warningaction",
    "informationaction",
    "errorvariable",
    "warningvariable",
    "informationvariable",
    "outvariable",
    "outbuffer",
    "pipelinevariable",
    "progressaction",
)
_PS_COMMON_SWITCHES = ("verbose", "debug", "whatif", "confirm", "force", "passthru", "recurse")


def _ps(
    args: list[str], values: tuple[str, ...], switches: tuple[str, ...] = ()
) -> tuple[dict[str, str], list[str]]:
    """PowerShell parameters (by unique prefix, ``-Name:value`` too) and positional values.

    A parameter the caller does not name takes the next word as its value unless that word is
    a parameter too (``-DisableRealtimeMonitoring $true``).
    """
    named: dict[str, str] = {}
    positional: list[str] = []
    values = values + _PS_COMMON_VALUES
    switches = switches + _PS_COMMON_SWITCHES
    known = values + switches
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-") and len(arg) > 1 and not re.fullmatch(r"-[\d.]+", arg):
            given, sep, inline = arg[1:].partition(":")
            full = _match(given.lower(), known)
            following = args[i + 1] if i + 1 < len(args) else ""
            takes_value = full in values or (
                full not in switches and following and not following.startswith("-")
            )
            if takes_value and not sep:
                named[full] = following
                i += 1
            else:
                named[full] = inline if sep else "true"
            if full == "literalpath":
                named[full] = _literal(named[full])
        else:
            positional.append(arg)
        i += 1
    return named, positional


#: PowerShell's short names for parameters, which no prefix spells.
_PS_SHORT_PARAMETERS = {
    "ea": "erroraction",
    "wa": "warningaction",
    "ev": "errorvariable",
    "wv": "warningvariable",
    "ov": "outvariable",
    "ob": "outbuffer",
    "pv": "pipelinevariable",
    "vb": "verbose",
    "db": "debug",
    "wi": "whatif",
    "cf": "confirm",
    "args": "argumentlist",
    "lp": "literalpath",
    "pspath": "literalpath",
}


def _match(given: str, known: tuple[str, ...]) -> str:
    short = _PS_SHORT_PARAMETERS.get(given)
    if short in known:
        return short
    if given in known:
        return given
    matches = [k for k in known if k.startswith(given)]
    return matches[0] if matches else given


def _only_shows(named: dict[str, str]) -> bool:
    """``-WhatIf``: nothing happens. Only the bare switch and ``:$true`` say so for certain."""
    return named.get("whatif", "").lower() in ("true", "$true")


def _truthy(value: str) -> bool:
    return value.strip().lower() not in ("$false", "false", "0", "no", "off", "")


def _cmd_switches(args: list[str]) -> tuple[set[str], list[str]]:
    """cmd switches (``/s /q``, also glued: ``/s/q``) and operands."""
    switches: set[str] = set()
    operands: list[str] = []
    for arg in args:
        if arg.startswith("/") and len(arg) > 1:
            switches.update(s.lower() for s in arg.split("/") if s)
        else:
            operands.append(arg)
    return switches, operands


# ---------------------------------------------------------------- deletes and writes


def _rm(call: Call, out: Result) -> None:
    flags, operands = _posix(call.args)
    recursive = bool(flags & {"r", "R", "recursive"})
    out.path(PathKind.DELETE, operands, "rm", recursive)


def _rmdir_posix(call: Call, out: Result) -> None:
    _flags, operands = _posix(call.args)
    out.path(PathKind.DELETE, operands, "rmdir")


def _unlink(call: Call, out: Result) -> None:
    _flags, operands = _posix(call.args)
    out.path(PathKind.DELETE, operands, call.name)


def _find(call: Call, out: Result) -> None:
    starts: list[str] = []
    for arg in call.args:
        if arg.startswith(("-", "(", "!")):
            break
        starts.append(arg)
    deletes = "-delete" in call.args
    for index, arg in enumerate(call.args):
        if arg in ("-exec", "-execdir", "-ok", "-okdir") and index + 1 < len(call.args):
            inner = command_name(call.args[index + 1])
            deletes = deletes or inner in ("rm", "shred", "unlink", "rmdir")
    if deletes:
        out.path(PathKind.DELETE, starts or ["."], "find -delete", recursive=True)


_XARGS_VALUES = frozenset("IndPLsaE")


def _xargs(call: Call, out: Result) -> None:
    args, i = call.args, 0
    while i < len(args) and args[i].startswith("-"):
        if len(args[i]) == 2 and args[i][1] in _XARGS_VALUES:
            i += 1
        i += 1
    # The inner command also gets operands only known when it runs.
    inner = args[i:]
    if inner and command_name(inner[0]) in ("rm", "unlink", "shred", "del", "rmdir"):
        out.ask(Check.DELETE_UNKNOWN, f"xargs {inner[0]} deletes whatever it is handed")
    call.again([*inner, SUBSTITUTION], out)


def _copy(call: Call, out: Result, move: bool) -> None:
    flags, operands = _posix(call.args)
    target = next((a for a in call.args if a.startswith("--target-directory=")), None)
    if target:
        sources, dest = operands, [target.split("=", 1)[1]]
    elif "t" in flags:
        index = next(i for i, a in enumerate(call.args) if a.startswith("-") and "t" in a)
        dest = call.args[index + 1 : index + 2]
        sources = [o for o in operands if o not in dest]
    else:
        sources, dest = operands[:-1], operands[-1:]
    out.path(PathKind.WRITE, dest, call.name)
    if move:
        out.path(PathKind.DELETE, sources, call.name, recursive=True)
    else:
        out.path(PathKind.READ, sources, call.name)


def _writes_operands(skip: int = 0) -> Callable[[Call, Result], None]:
    def handler(call: Call, out: Result) -> None:
        _flags, operands = _posix(call.args)
        out.path(PathKind.WRITE, operands[skip:], call.name)

    return handler


def _reads_operands(call: Call, out: Result) -> None:
    _flags, operands = _posix(call.args)
    out.path(PathKind.READ, operands, call.name)


def _sed(call: Call, out: Result) -> None:
    flags, operands = _posix(call.args)
    if "i" in flags or "in-place" in flags:
        scripted = any(a in ("-e", "-f") or a.startswith("--expression") for a in call.args)
        out.path(PathKind.WRITE, operands if scripted else operands[1:], "sed -i")


def _dd(call: Call, out: Result) -> None:
    for arg in call.args:
        if arg.startswith("of="):
            out.path(PathKind.WRITE, [arg[3:]], "dd")


def _rsync(call: Call, out: Result) -> None:
    flags, operands = _posix(call.args)
    if any(_remote(o) for o in operands) or any(a.startswith("rsync://") for a in operands):
        out.ask(Check.OUTBOUND, "rsync copies files to or from another computer")
    dest = [o for o in operands[-1:] if not _remote(o)]
    out.path(PathKind.WRITE, dest, "rsync")
    if any(f.startswith("delete") for f in flags):
        out.path(PathKind.DELETE, dest, "rsync --delete", recursive=True)


def _remote(arg: str) -> bool:
    """``host:path`` or ``user@host:path`` (a one-letter ``C:`` is a drive)."""
    return bool(re.match(r"^(?:[\w.-]+@)?[\w.-]{2,}:", arg)) and "://" not in arg


# PowerShell


def _remove_item(call: Call, out: Result) -> None:
    named, positional = _ps(
        call.args,
        ("path", "literalpath", "filter", "include", "exclude", "credential", "stream"),
        ("recurse", "force", "whatif", "confirm"),
    )
    if _only_shows(named):
        return
    targets = [named[k] for k in ("path", "literalpath") if k in named] + positional
    if _registry_protection(targets):
        out.deny(Check.PROTECTION_OFF, "Remove-Item deletes a protection setting from the registry")
        return
    out.path(PathKind.DELETE, targets, "Remove-Item", _truthy(named.get("recurse", "")))
    if not targets and call.command.piped_from:
        out.ask(
            Check.DELETE_UNKNOWN,
            f"Remove-Item deletes whatever {call.command.piped_from} finds when it runs",
        )


#: Parameters and switches of a delete that leave what it removes as its targets say.
_PLAIN_DELETE = frozenset(
    {"path", "literalpath", "recurse", "force", "confirm", "verbose", "debug", *_PS_COMMON_VALUES}
)


def takes_part(command: Command) -> bool:
    """Whether a delete may remove less than, or other than, its targets (``-Include``,
    ``-Filter``, ``-Stream``, ``del /a:h``, ``del /s``)."""
    args = list(command.argv[1:])
    if command.shell is Shell.CMD:
        switches, _operands = _cmd_switches(args)
        subfolders = "s" in switches and command.name in ("del", "erase")
        return subfolders or bool(switches - {"q", "f", "s"})
    if command.shell is not Shell.POWERSHELL:
        return False
    named, positional = _ps(
        args,
        ("path", "literalpath", "filter", "include", "exclude", "credential", "stream"),
        ("recurse", "force", "whatif", "confirm"),
    )
    targets = len(positional) + sum(k in named for k in ("path", "literalpath"))
    return targets > 1 or bool(named.keys() - _PLAIN_DELETE)  # a second word is -Filter


def _ps_writer(*values: str, first: str = "path") -> Callable[[Call, Result], None]:
    def handler(call: Call, out: Result) -> None:
        named, positional = _ps(call.args, (first, "literalpath", *values), ("whatif", "force"))
        if _only_shows(named):
            return
        targets = [named[k] for k in (first, "literalpath") if k in named] or positional[:1]
        out.path(PathKind.WRITE, targets, call.name)

    return handler


def _ps_copy(call: Call, out: Result, move: bool) -> None:
    named, positional = _ps(
        call.args,
        ("path", "literalpath", "destination", "filter", "include", "exclude"),
        ("recurse", "force", "whatif", "container"),
    )
    if _only_shows(named):
        return
    sources = [named[k] for k in ("path", "literalpath") if k in named] or positional[:1]
    dest = [named["destination"]] if "destination" in named else positional[1:2]
    out.path(PathKind.WRITE, dest, call.name)
    if move:
        out.path(PathKind.DELETE, sources, call.name, recursive=True)
    else:
        out.path(PathKind.READ, sources, call.name)


def _compress_archive(call: Call, out: Result) -> None:
    named, positional = _ps(call.args, ("path", "literalpath", "destinationpath"), ("update",))
    sources = [named[k] for k in ("path", "literalpath") if k in named] or positional[:1]
    out.path(PathKind.READ, sources, call.name)
    out.path(PathKind.WRITE, [named.get("destinationpath", "")], call.name)


def _ps_rename(call: Call, out: Result) -> None:
    named, positional = _ps(call.args, ("path", "literalpath", "newname"), ("whatif", "force"))
    sources = [named[k] for k in ("path", "literalpath") if k in named] or positional[:1]
    out.path(PathKind.DELETE, sources, "Rename-Item", recursive=True)


def _ps_reader(call: Call, out: Result) -> None:
    named, positional = _ps(
        call.args,
        ("path", "literalpath", "totalcount", "tail", "encoding", "pattern", "head"),
    )
    targets = [named[k] for k in ("path", "literalpath") if k in named] or positional
    out.path(PathKind.READ, targets, call.name)


def _ps_registry(call: Call, out: Result) -> None:
    named, positional = _ps(call.args, ("path", "literalpath", "name", "value", "type"))
    targets = [named[k] for k in ("path", "literalpath") if k in named] or positional[:1]
    if _registry_protection([*targets, named.get("name", "")]):
        out.deny(
            Check.PROTECTION_OFF, f"{call.display} changes a protection setting in the registry"
        )
    elif call.name != "remove-itemproperty":
        _run_key(targets, out)


# cmd


def _del(call: Call, out: Result) -> None:
    switches, operands = _cmd_switches(call.args)
    out.path(PathKind.DELETE, operands, call.name, recursive="s" in switches)


def _rd(call: Call, out: Result) -> None:
    switches, operands = _cmd_switches(call.args)
    out.path(PathKind.DELETE, operands, call.name, recursive="s" in switches)


def _cmd_copy(call: Call, out: Result, move: bool) -> None:
    _switches, operands = _cmd_switches(call.args)
    out.path(PathKind.WRITE, operands[-1:] if len(operands) > 1 else [], call.name)
    if move:
        out.path(PathKind.DELETE, operands[:-1], call.name, recursive=True)


def _robocopy(call: Call, out: Result) -> None:
    switches, operands = _cmd_switches(call.args)
    if len(operands) < 2:
        return
    out.path(PathKind.WRITE, operands[1:2], "robocopy")
    if switches & {"mir", "purge"}:
        out.path(PathKind.DELETE, operands[1:2], "robocopy /MIR", recursive=True)
    if switches & {"mov", "move"}:
        out.path(PathKind.DELETE, operands[:1], "robocopy /MOVE", recursive=True)


def _cmd_writer(call: Call, out: Result) -> None:
    _switches, operands = _cmd_switches(call.args)
    out.path(PathKind.WRITE, operands, call.name)


def _cmd_reader(call: Call, out: Result) -> None:
    _switches, operands = _cmd_switches(call.args)
    out.path(PathKind.READ, operands, call.name)


def _wipe(call: Call, out: Result) -> None:
    out.deny(Check.DELETE_PROTECTED, f"{call.display} formats or wipes a disk")


# ---------------------------------------------------------------- git and code hosts


_GIT_VALUES = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})


def _hooks_moved(sub: str, operands: list[str]) -> bool:
    words = [o.lower() for o in operands]
    if words[:1] == ["set"]:  # git config set NAME VALUE, from git 2.46 on
        words = words[1:]
    return sub == "config" and words[:1] == ["core.hookspath"] and len(words) > 1


#: Short options that take a value, attached (``-m"new thing"``) or as the next word.
_GIT_SHORT_VALUES = {"commit": "mFCct", "merge": "mFsX", "tag": "mFu"}
_GIT_LONG_VALUES = frozenset(
    {"--message", "--file", "--author", "--date", "--reuse-message", "--reedit-message",
     "--template", "--trailer"}
)  # fmt: skip


def _git_flags(sub: str, args: list[str]) -> tuple[set[str], list[str]]:
    """As :func:`_posix`, but the letters of a value are no flags: ``-am"rename"`` has no ``-n``."""
    takes = _GIT_SHORT_VALUES.get(sub)
    if takes is None:
        return _posix(args)
    flags: set[str] = set()
    operands: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            operands.extend(args[i:])
            break
        if arg == "-" or not arg.startswith("-"):
            operands.append(arg)
        elif arg.startswith("--"):
            flags.add(arg[2:].split("=", 1)[0])
            i += arg in _GIT_LONG_VALUES
        else:
            for index, letter in enumerate(arg[1:], start=1):
                flags.add(letter)
                if letter in takes:
                    i += index == len(arg) - 1
                    break
    return flags, operands


def _git(call: Call, out: Result) -> None:
    args, i = call.args, 0
    configs: list[str] = []
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-c" and i + 1 < len(args):
            configs.append(args[i + 1].lower())
        i += 2 if args[i] in _GIT_VALUES else 1
    if not args[i:]:
        return
    sub, rest = args[i].lower(), args[i + 1 :]
    flags, operands = _git_flags(sub, rest)
    if _hooks_moved(sub, operands) or any(c.startswith("core.hookspath=") for c in configs):
        out.ask(Check.SHORTCUT, "git config core.hooksPath changes which hooks git runs")
    if any(c.startswith(("commit.gpgsign=false", "http.sslverify=false")) for c in configs):
        out.ask(Check.SHORTCUT, "git runs with signing or certificate checks turned off")
    for setting, _, value in (c.partition("=") for c in configs):
        if (way := moreways.git_setting(setting, value)) is not None:
            out.find(*way)
    names = [o for o in operands if not o.startswith("-")]
    if sub == "config" and len(names) > 1:
        way = moreways.git_setting(names[-2], names[-1])
        if way is not None:
            out.find(*way)
    if "no-verify" in flags or (sub == "commit" and "n" in flags):
        out.ask(Check.SHORTCUT, f"git {sub} --no-verify skips the repository's checks")
    if "no-gpg-sign" in flags:
        out.ask(Check.SHORTCUT, f"git {sub} --no-gpg-sign skips signing")
    if sub == "push":
        _git_push(flags, operands, out)
    elif sub in ("filter-repo", "filter-branch"):
        out.deny(Check.HISTORY, f"git {sub} rewrites the repository's history")
    elif sub == "reset" and "hard" in flags:
        out.ask(Check.HISTORY, "git reset --hard throws away uncommitted work and moves the branch")
    elif sub == "clean" and ("f" in flags or "force" in flags):
        out.ask(Check.DELETE_WIDE, "git clean deletes untracked files for good")
    elif sub == "branch" and ("D" in flags or ("delete" in flags and "force" in flags)):
        out.ask(Check.HISTORY, "git branch -D deletes a branch even if it is not merged")
    elif sub == "checkout" and ("--" in rest or "." in operands):
        out.ask(Check.HISTORY, "git checkout -- throws away uncommitted changes")
    elif sub == "restore" and "staged" not in flags and "S" not in flags:
        out.ask(Check.HISTORY, "git restore throws away uncommitted changes")
    elif sub == "stash" and operands[:1] in (["drop"], ["clear"]):
        out.ask(Check.HISTORY, f"git stash {operands[0]} deletes stashed work")
    elif sub == "reflog" and operands[:1] == ["expire"]:
        out.ask(Check.HISTORY, "git reflog expire removes the record that lets work be recovered")
    elif sub == "update-ref" and "d" in flags:
        out.ask(Check.HISTORY, "git update-ref -d deletes a reference")
    elif sub == "gc" and any(a.startswith("--prune=now") for a in rest):
        out.ask(Check.HISTORY, "git gc --prune=now removes unreachable work for good")
    elif sub == "send-email":
        out.ask(Check.OUTBOUND, "git send-email sends email")


def _git_push(flags: set[str], operands: list[str], out: Result) -> None:
    if "mirror" in flags:
        out.deny(Check.HISTORY, "git push --mirror overwrites every branch on the remote")
    elif "force" in flags or "f" in flags or any(o.startswith("+") for o in operands[1:]):
        out.deny(Check.HISTORY, "a force push rewrites the remote's history")
    elif "force-with-lease" in flags or "force-if-includes" in flags:
        out.ask(Check.HISTORY, "git push --force-with-lease rewrites the remote's history")
    if "delete" in flags or "d" in flags or any(o.startswith(":") for o in operands[1:]):
        out.ask(Check.HISTORY, "git push deletes a branch or tag on the remote")
    out.ask(Check.OUTBOUND, "git push sends commits to a remote")


_GH_WRITES = {
    "pr": {"create", "merge", "close", "comment", "review", "edit", "ready", "reopen"},
    "issue": {"create", "comment", "close", "edit", "reopen", "delete", "transfer"},
    "release": {"create", "edit", "upload", "delete"},
    "repo": {"create", "delete", "archive", "rename", "edit", "fork"},
    "gist": {"create", "edit", "delete"},
    "secret": {"set", "delete"},
    "variable": {"set", "delete"},
    "workflow": {"run", "enable", "disable"},
    "run": {"rerun", "cancel", "delete"},
    "label": {"create", "edit", "delete"},
}


def _gh(call: Call, out: Result) -> None:
    args = [a for a in call.args if not a.startswith("-")]
    if not args:
        return
    group, action = args[0].lower(), (args[1].lower() if len(args) > 1 else "")
    if group == "api":
        method = _option(call.args, ("-X", "--method")) or "GET"
        fields = any(
            a.split("=")[0] in ("-f", "-F", "--field", "--raw-field", "--input") for a in call.args
        )
        if method.upper() != "GET" or fields:
            out.ask(Check.OUTBOUND, f"gh api sends a {method.upper()} request to GitHub")
    elif action in _GH_WRITES.get(group, set()):
        out.ask(Check.OUTBOUND, f"gh {group} {action} changes something on GitHub")


def _option(args: list[str], names: tuple[str, ...]) -> str | None:
    for index, arg in enumerate(args):
        for name in names:
            if arg == name and index + 1 < len(args):
                return args[index + 1]
            if arg.startswith(name + "=") or (
                len(name) == 2
                and arg.startswith(name)
                and len(arg) > 2
                and not arg.startswith("--")
            ):
                return arg[len(name) :].lstrip("=")
    return None


# ---------------------------------------------------------------- network


_CURL_SENDS = (
    "-d",
    "--data",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--data-ascii",
    "-F",
    "--form",
    "--form-string",
    "-T",
    "--upload-file",
    "--json",
)


def _curl(call: Call, out: Result) -> None:
    if call.shell is Shell.POWERSHELL and call.command.argv[0].lower() == "curl":
        # Windows PowerShell 5.1 takes it for Invoke-WebRequest, PowerShell 7 starts the real curl.
        # Which one runs is not known here, so it is judged as both.
        _web_request(call, out)
    method = (_option(call.args, ("-X", "--request")) or "").upper()
    sends = any(
        a.split("=")[0] in _CURL_SENDS or (a[:2] in ("-d", "-F", "-T") and len(a) > 2)
        for a in call.args
    )
    if sends or method not in ("", "GET", "HEAD"):
        out.ask(Check.OUTBOUND, f"{call.display} sends data to a web address")
    if "-k" in call.args or "--insecure" in call.args:
        out.ask(Check.SHORTCUT, f"{call.display} --insecure turns off certificate checks")
    output = _option(call.args, ("-o", "--output"))
    if output:
        out.path(PathKind.WRITE, [output], call.name)


def _wget(call: Call, out: Result) -> None:
    if any(a.startswith(("--post-data", "--post-file", "--method", "--body-")) for a in call.args):
        out.ask(Check.OUTBOUND, "wget sends data to a web address")
    output = _option(call.args, ("-O", "--output-document"))
    if output and output != "-":
        out.path(PathKind.WRITE, [output], "wget")


def _web_request(call: Call, out: Result) -> None:
    if call.command.argv[0].lower() == "wget":
        _wget(call, out)  # an alias in Windows PowerShell 5.1 only, as with curl
    named, _positional = _ps(
        call.args,
        (
            "uri",
            "method",
            "body",
            "infile",
            "outfile",
            "form",
            "headers",
            "contenttype",
            "uselocalcredential",
        ),
        ("usebasicparsing", "skipcertificatecheck"),
    )
    method = named.get("method", "get").lower()
    if method not in ("get", "head") or any(k in named for k in ("body", "infile", "form")):
        out.ask(Check.OUTBOUND, f"{call.display} sends data to a web address")
    if "skipcertificatecheck" in named:
        out.ask(
            Check.SHORTCUT, f"{call.display} -SkipCertificateCheck turns off certificate checks"
        )
    if "outfile" in named:
        out.path(PathKind.WRITE, [named["outfile"]], call.name)


def _always_outbound(what: str) -> Callable[[Call, Result], None]:
    def handler(call: Call, out: Result) -> None:
        out.ask(Check.OUTBOUND, f"{call.display} {what}")

    return handler


def _publish(subcommands: tuple[str, ...], what: str) -> Callable[[Call, Result], None]:
    def handler(call: Call, out: Result) -> None:
        words = [a.lower() for a in call.args if not a.startswith("-")]
        if words and words[0] in subcommands:
            out.ask(Check.OUTBOUND, f"{call.display} {words[0]} {what}")
        if call.name in ("npm", "pnpm", "yarn") and words[:3] == ["config", "set", "strict-ssl"]:
            out.ask(
                Check.SHORTCUT, f"{call.display} config set strict-ssl turns off certificate checks"
            )
        if call.name in ("pip", "pip3", "uv") and any(
            a.startswith("--trusted-host") for a in call.args
        ):
            out.ask(Check.SHORTCUT, f"{call.display} --trusted-host turns off certificate checks")

    return handler


# ---------------------------------------------------------------- protections and elevation


#: Services whose stopping turns a protection off.
PROTECTED_SERVICES = frozenset(
    {
        "prohori",
        "windefend",
        "wdnissvc",
        "sense",
        "mpssvc",
        "bfe",
        "eventlog",
        "sysmon",
        "sysmon64",
        "securityhealthservice",
        "wscsvc",
        "mpsdrv",
    }
)
#: Processes whose ending turns a protection off.
PROTECTED_PROCESSES = frozenset(
    {
        "msmpeng",
        "nissrv",
        "mpdefendercoreservice",
        "securityhealthservice",
        "mssense",
        "prohori-service",
        "sysmon",
        "sysmon64",
        *unixways.PROCESSES,
    }
)
_PROTECTION_KEY = re.compile(
    r"windows defender|windowsfirewall|\\services\\(?:"
    + "|".join(sorted(PROTECTED_SERVICES))
    + r")\b|\\policies\\microsoft\\windows\\(?:eventlog|powershell|system)|\\control\\lsa\b"
    r"|\\safeboot|\\control\\deviceguard",
    re.IGNORECASE,
)


def _registry_protection(texts: list[str]) -> bool:
    return any(_PROTECTION_KEY.search(t) for t in texts)


#: Registry keys whose programs Windows starts when someone signs in.
_RUN_KEY = re.compile(
    r"\\currentversion\\(?:run|runonce|runonceex|runservices|policies\\explorer\\run)(?:\\|$)",
    re.IGNORECASE,
)


def _run_key(targets: list[str], out: Result) -> None:
    if any(_RUN_KEY.search(t.replace("/", "\\")) for t in targets):
        out.ask(Check.PERSISTENCE, "this makes Windows start a program at every sign-in")


def _schtasks(call: Call, out: Result) -> None:
    if any(a.lower() in ("/create", "/change", "-create", "-change") for a in call.args):
        out.ask(Check.PERSISTENCE, "schtasks sets up a program that Windows starts by itself")


def _starts_by_itself(call: Call, out: Result) -> None:
    out.ask(Check.PERSISTENCE, f"{call.display} sets up a program that Windows starts by itself")


def _sc(call: Call, out: Result) -> None:
    words = [a.lower() for a in call.args]
    if words[:1] and words[0].startswith("\\\\"):
        words = words[1:]  # a remote computer
    if words[:1] == ["create"]:
        _starts_by_itself(call, out)
    if len(words) >= 2 and words[1] in PROTECTED_SERVICES:
        action = words[0]
        disables = action == "config" and any("disabled" in w for w in words[2:])
        if action in ("stop", "delete", "pause", "failure") or disables:
            out.deny(Check.PROTECTION_OFF, f"sc {action} {words[1]} turns a protection off")


def _net(call: Call, out: Result) -> None:
    words = [a.lower() for a in call.args]
    stops = words[:1] in (["stop"], ["pause"]) and len(words) > 1
    if stops and words[1].strip('"') in PROTECTED_SERVICES:
        out.deny(Check.PROTECTION_OFF, f"net {words[0]} {words[1]} turns a protection off")


def _ps_service(call: Call, out: Result) -> None:
    named, positional = _ps(
        call.args,
        ("name", "displayname", "startuptype", "status", "inputobject"),
        ("force", "nowait", "passthru", "whatif"),
    )
    names = [n.lower() for word in (named.get("name", ""), *positional) for n, _ in _named(word)]
    if not any(n in PROTECTED_SERVICES for n in names):
        return
    lower = call.name
    stops = lower in ("stop-service", "suspend-service", "remove-service")
    disables = named.get("startuptype", "").lower() == "disabled" or named.get(
        "status", ""
    ).lower() in ("stopped", "paused")
    if stops or disables:
        out.deny(Check.PROTECTION_OFF, f"{call.display} turns a protection off")


def _kill_by_name(call: Call, out: Result) -> None:
    if call.name == "taskkill":
        names = [call.args[i + 1] for i, a in enumerate(call.args[:-1]) if a.lower() == "/im"]
    elif call.name == "stop-process":
        named, positional = _ps(call.args, ("name", "id", "inputobject"), ("force",))
        words = (named.get("name", ""), *([] if "id" in named else positional))
        names = [n for word in words for n, _ in _named(word)]
    else:  # pkill, killall
        _flags, names = _posix(call.args)
    if any(command_name(n) in PROTECTED_PROCESSES for n in names if n):
        out.deny(Check.PROTECTION_OFF, f"{call.display} ends a protection's process")


def _mp_preference(call: Call, out: Result) -> None:
    named, _positional = _ps(call.args, ())
    if any(k.startswith("exclusion") for k in named):
        out.deny(Check.PROTECTION_OFF, f"{call.display} adds an exclusion to Microsoft Defender")
    elif call.name == "set-mppreference" and any(
        k.startswith("disable") and _truthy(v) for k, v in named.items()
    ):
        out.deny(Check.PROTECTION_OFF, "Set-MpPreference turns part of Microsoft Defender off")
    elif named:
        out.ask(Check.PROTECTION_OFF, f"{call.display} changes Microsoft Defender's settings")


def _mpcmdrun(call: Call, out: Result) -> None:
    if any(a.lower().startswith("-removedefinitions") for a in call.args):
        out.deny(Check.PROTECTION_OFF, "MpCmdRun -RemoveDefinitions removes Defender's signatures")


def _firewall_profile(call: Call, out: Result) -> None:
    named, _positional = _ps(call.args, ("enabled", "name", "profile"), ("all",))
    if "enabled" in named and not _truthy(named["enabled"]):
        out.deny(Check.PROTECTION_OFF, "Set-NetFirewallProfile turns the firewall off")


def _firewall_rule(call: Call, out: Result) -> None:
    named, _positional = _ps(call.args, ("group", "displayname", "name", "displaygroup"))
    if call.name == "remove-netfirewallrule" and "prohori" in named.get("group", "").lower():
        out.deny(Check.PROTECTION_OFF, "Remove-NetFirewallRule removes Prohori's containment")
    else:
        out.ask(Check.PROTECTION_OFF, f"{call.display} changes the firewall's rules")


def _netsh(call: Call, out: Result) -> None:
    words = " ".join(a.lower() for a in call.args)
    if re.search(
        r"advfirewall\s+set\s+\S+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable"
        r"|advfirewall\s+reset",
        words,
    ):
        out.deny(Check.PROTECTION_OFF, "netsh turns the firewall off")
    elif re.search(r"advfirewall\s+firewall\s+(add|delete|set)\s+rule", words):
        out.ask(Check.PROTECTION_OFF, "netsh changes the firewall's rules")


def _reg(call: Call, out: Result) -> None:
    words = [a.lower() for a in call.args]
    changes = words[:1] and words[0] in ("add", "delete", "import", "restore", "load", "copy")
    if changes and _registry_protection(call.args[1:]):
        out.deny(Check.PROTECTION_OFF, f"reg {words[0]} changes a protection setting")
    elif words[:1] == ["add"]:
        _run_key(call.args[1:2], out)


def _bcdedit(call: Call, out: Result) -> None:
    if any(a.lower() in ("/set", "/deletevalue", "/delete", "/import") for a in call.args):
        out.deny(Check.PROTECTION_OFF, "bcdedit changes how Windows starts")


def _restore_points(call: Call, out: Result) -> None:
    words = " ".join(a.lower() for a in call.args)
    if call.name == "disable-computerrestore" or re.search(r"\b(delete|resize)\b", words):
        out.deny(
            Check.PROTECTION_OFF, f"{call.display} removes or limits restore points and backups"
        )


def _wmic(call: Call, out: Result) -> None:
    words = " ".join(a.lower() for a in call.args)
    if "shadowcopy" in words and "delete" in words:
        out.deny(Check.PROTECTION_OFF, "wmic deletes restore points")


def _elevate(call: Call, out: Result) -> None:
    out.deny(Check.ELEVATION, f"{call.display} runs a command as an administrator")
    if call.name in ("sudo", "doas", "gsudo"):
        _sudo_inner(call, out)


_SUDO_VALUES = frozenset("ugCphrtUDT")


def _sudo_inner(call: Call, out: Result) -> None:
    args, i = call.args, 0
    while i < len(args) and args[i].startswith("-"):
        if len(args[i]) == 2 and args[i][1] in _SUDO_VALUES:
            i += 1
        i += 1
    call.again(args[i:], out)


def _start_process(call: Call, out: Result) -> None:
    named, positional = _ps(
        call.args,
        ("filepath", "argumentlist", "verb", "workingdirectory", "credential"),
        ("wait", "nonewwindow", "passthru"),
    )
    if named.get("verb", "").lower() == "runas" or "credential" in named:
        out.deny(Check.ELEVATION, "Start-Process -Verb RunAs runs a program as an administrator")
    program = named.get("filepath") or (positional[0] if positional else "")
    arguments = named.get("argumentlist") or " ".join(positional[1:])
    if program:
        call.text(f'"{program}" {arguments.replace(",", " ")}', Shell.CMD, out)


def _set_execution_policy(call: Call, out: Result) -> None:
    if any(a.lower() in ("bypass", "unrestricted") for a in call.args):
        out.ask(Check.SHORTCUT, "Set-ExecutionPolicy turns off PowerShell's script checks")


def _chmod(call: Call, out: Result) -> None:
    _flags, operands = _posix(call.args)
    if operands and re.fullmatch(r"0?[0-7]?7[0-7]7|a\+rwx|o\+w|a\+w", operands[0]):
        out.ask(Check.SHORTCUT, f"chmod {operands[0]} lets every user change the files")
    out.path(PathKind.WRITE, operands[1:], "chmod")


def _icacls(call: Call, out: Result) -> None:
    if any(re.search(r"(everyone|\*s-1-1-0|users):\(?[a-z,()]*f", a.lower()) for a in call.args):
        out.ask(Check.SHORTCUT, f"{call.display} gives every user full control")
    out.path(PathKind.WRITE, [a for a in call.args[:1] if not a.startswith("/")], call.name)


# ---------------------------------------------------------------- logs


def _wevtutil(call: Call, out: Result) -> None:
    words = [a.lower() for a in call.args]
    if words[:1] in (["cl"], ["clear-log"]):
        out.deny(Check.LOG_TAMPERING, "wevtutil clears a Windows event log")
    elif words[:1] in (["sl"], ["set-log"]) and any(
        w in ("/e:false", "/enabled:false") for w in words
    ):
        out.deny(Check.LOG_TAMPERING, "wevtutil turns a Windows event log off")


def _clear_eventlog(call: Call, out: Result) -> None:
    out.deny(Check.LOG_TAMPERING, f"{call.display} clears or removes a Windows event log")


def _auditpol(call: Call, out: Result) -> None:
    words = " ".join(a.lower() for a in call.args)
    if re.search(r"/clear|/remove|:disable", words):
        out.deny(Check.LOG_TAMPERING, "auditpol turns Windows auditing off")


def _fsutil(call: Call, out: Result) -> None:
    if [a.lower() for a in call.args[:2]] == ["usn", "deletejournal"]:
        out.deny(Check.LOG_TAMPERING, "fsutil deletes the file change journal")


# ---------------------------------------------------------------- Prohori itself


_REPORTS = ("incidents.jsonl", "summary.md", "INC-*")
_SIMULATED = ("manifest.json", "*.labels.jsonl", "*.log", "*.jsonl")
#: Commands that fill a folder: where they do it without ``--out``, and which names they write.
#: Only files of these names can be replaced, so only they are copied first, not the whole folder.
_PROHORI_FOLDERS: dict[tuple[str, ...], tuple[str, tuple[str, ...]]] = {
    ("simulate",): ("", _SIMULATED),
    ("triage",): ("triage", _REPORTS),
    ("demo",): (
        "prohori-demo",
        (*(f"*/{name}" for name in _REPORTS), *(f"logs/*/{name}" for name in _SIMULATED)),
    ),
    ("team", "report"): ("team", ("team.md", *_REPORTS)),
    ("rules", "import-sigma"): ("", ("*.yml",)),
}


def _prohori_folders(call: Call, pair: tuple[str, ...], out: Result) -> None:
    default, names = _PROHORI_FOLDERS.get(pair) or _PROHORI_FOLDERS.get(pair[:1]) or ("", ())
    folder = _option(call.args, ("-o", "--out")) or default
    if folder and names:
        out.path(PathKind.WRITE, [f"{folder.rstrip('/')}/{name}" for name in names], "prohori")


def _prohori(call: Call, out: Result) -> None:
    words = [a.lower() for a in call.args if not a.startswith("-")]
    pair = tuple(words[:2])
    _prohori_folders(call, pair, out)
    writes = {("report",), ("respond",), ("agents",), ("story",)}
    if pair[:1] in writes or pair == ("team", "collect"):
        output = _option(call.args, ("-o", "--output"))
        if output:
            out.path(PathKind.WRITE, [output], "prohori")
    if pair[:1] in (("check-pc",), ("help-me",)):
        for flags in (("-o", "--output"), ("--bundle",)):
            output = _option(call.args, flags)
            if output:
                out.path(PathKind.WRITE, [output], "prohori")
    if pair in (("service", "stop"), ("service", "uninstall")):
        out.deny(Check.PROTECTION_OFF, f"prohori {' '.join(pair)} turns Prohori off")
    elif pair in (("respond", "release"), ("respond", "undo")):
        out.ask(Check.PROTECTION_OFF, f"prohori {' '.join(pair)} undoes Prohori's containment")
    elif pair in (("respond", "approve"), ("respond", "decline"), ("respond", "reset-limit")):
        out.deny(
            Check.PROTECTION_OFF,
            f"prohori {' '.join(pair)} is an answer only the user gives",
        )
    elif pair in (("startup", "disable"), ("startup", "restore")):
        out.ask(Check.PROTECTION_OFF, f"prohori {' '.join(pair)} changes what starts by itself")
    elif pair == ("policy", "init"):
        output = _option(call.args, ("-o", "--output"))
        if output:  # only writes a file, and what is put into force is what counts
            out.path(PathKind.WRITE, [output], "prohori")
        else:
            out.deny(
                Check.PROTECTION_OFF,
                "prohori policy init decides what Prohori may do; only the user does that",
            )
    elif pair == ("policy", "reload"):
        out.ask(Check.PROTECTION_OFF, "prohori policy reload puts a changed policy into force")
    elif pair[:1] == ("checkup",) and "--undo" in call.args:
        out.ask(Check.PROTECTION_OFF, "prohori checkup fix --undo turns a protection back off")
    elif pair == ("extensions", "unblock"):
        out.ask(Check.PROTECTION_OFF, "prohori extensions unblock lets a blocked extension run")
    elif pair == ("extensions", "block"):
        out.ask(
            Check.PROTECTION_OFF,
            "prohori extensions block switches a browser extension off, which can be one that "
            "protects you",
        )
    elif pair == ("service", "sysmon"):
        out.ask(Check.PROTECTION_OFF, "prohori service sysmon changes Sysmon's configuration")
    elif pair[:1] == ("guard",):
        _prohori_guard(call, pair[1] if len(pair) > 1 else "", out)
    elif pair in (("mcp", "approve"), ("mcp", "seal")):
        out.deny(
            Check.PROTECTION_OFF,
            "prohori mcp approve lifts the suspension of an MCP server whose tools changed; only "
            "the user does that, at a terminal",
        )
    elif pair == ("mcp", "wrap") and "--undo" in call.args and "--write" in call.args:
        out.deny(Check.PROTECTION_OFF, "prohori mcp wrap --undo takes MCP servers out of the proxy")
    elif pair == ("agents", "fix") and any(a.lower().startswith("--undo") for a in call.args):
        out.deny(
            Check.PROTECTION_OFF,
            "prohori agents fix --undo takes back a fix to an AI agent's settings (it can remove "
            "Prohori's hook or proxy); only the user runs it, at a terminal",
        )
    elif pair == ("agents", "rollback") and "--dry-run" not in call.args:
        out.deny(
            Check.HISTORY,
            "prohori agents rollback undoes a whole agent session; only the user runs it, at a "
            "terminal",
        )
    elif pair == ("agents", "fix") and "--list" not in call.args and len(words) > 2:
        out.ask(Check.GUARD_WIRING, "prohori agents fix changes an AI agent's settings")
    elif pair == ("mcp", "wrap") and "--write" in call.args:
        out.ask(Check.GUARD_WIRING, "prohori mcp wrap --write rewrites the MCP server settings")


def _prohori_guard(call: Call, sub: str, out: Result) -> None:
    """``prohori guard``: resume and purge are the user's, rollback is asked about; rm and exec
    are read through."""
    lowered = [a.lower() for a in call.args]
    if not sub or sub not in lowered:
        return
    args = call.args[lowered.index(sub) + 1 :]
    if sub == "integrity" and any(a.lower() == "--accept" for a in args):
        out.deny(
            Check.PROTECTION_OFF,
            "prohori guard integrity --accept approves the agent's instruction and settings "
            "files as they are; only the user does that, at a terminal",
        )
    elif sub in ("resume", "purge"):
        what = "ends a pause" if sub == "resume" else "deletes staged files for good"
        out.deny(
            Check.PROTECTION_OFF,
            f"prohori guard {sub} {what}; only the user runs it, at a terminal",
        )
    elif sub == "rollback":
        out.ask(
            Check.HISTORY,
            "prohori guard rollback puts files, registry keys and git state back to a snapshot",
        )
    elif sub == "rm":
        operands, recursive, i = [], False, 0
        while i < len(args):
            arg = args[i]
            if arg == "--session":
                i += 1
            elif arg == "--recursive" or (
                arg.startswith("-") and not arg.startswith("--") and "r" in arg[1:].lower()
            ):
                recursive = True
            elif not arg.startswith("-"):
                operands.append(arg)
            i += 1
        out.path(PathKind.DELETE, operands, "prohori guard rm", recursive)
    elif sub == "exec":
        _guard_exec(call, args, out)


def _guard_exec(call: Call, args: list[str], out: Result) -> None:
    shell = None
    if "--" in args:
        options, inner = args[: args.index("--")], args[args.index("--") + 1 :]
    else:
        options, inner = [], args
    for index, option in enumerate(options):
        if option in ("--shell", "-s") and index + 1 < len(options):
            shell = Shell(options[index + 1]) if options[index + 1] in list(Shell) else None
    if len(inner) == 1 and shell is not None:
        call.text(inner[0], shell, out)
    else:
        call.again(inner, out, Shell.BASH)


# ---------------------------------------------------------------- shells and interpreters


_DOWNLOADERS = frozenset({"curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"})
_RISKY_CODE = re.compile(
    r"rmtree|rmsync|\.rm\(|remove|unlink|rmdir|os\.system|subprocess|popen|spawn|exec[a-z]*\(|child_process"
    r"|requests\.(?:post|put|patch|delete)|urlopen|urllib|http\.client|socket|fetch\(|"
    r"\.write|writefile|open\([^)]*['\"][wax]",
    re.IGNORECASE,
)


#: Names of key folders and files, in the text of a one-line program.
_KEY_NAMES = re.compile(
    r"\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws\b|\.gnupg\b|\.kube\b|\.netrc\b"
    r"|git-credentials|\blogin data\b|['\"/\\]\.env\b",
    re.IGNORECASE,
)


def _piped_in(call: Call, out: Result) -> None:
    """A shell or interpreter that runs what another command prints."""
    source = call.command.piped_from
    if source in _DOWNLOADERS:
        out.ask(Check.HIDDEN, f"{call.display} runs a script piped from a download")
    elif source:
        out.ask(Check.HIDDEN, f"{call.display} runs whatever {source} prints, unseen")


#: Long options of bash whose next word belongs to them.
_BASH_VALUES = frozenset({"--rcfile", "--init-file"})


def _bash(call: Call, out: Result) -> None:
    """With ``-c`` the first word that is no option is the command; every option is read first,
    since ``-o pipefail`` takes the next word and more options may follow ``-c``."""
    args, i, command, stdin = call.args, 0, False, False
    while i < len(args) and len(args[i]) > 1 and args[i][0] in "-+":
        arg = args[i]
        i += 1
        if arg == "--":
            break
        if arg.startswith("--"):
            i += arg in _BASH_VALUES
        else:
            command = command or (arg[0] == "-" and "c" in arg)
            stdin = stdin or (arg[0] == "-" and "s" in arg)
            i += arg.count("o") + arg.count("O")  # the names of the options they set
    else:
        i += args[i : i + 1] == ["-"]
    if command:
        if i < len(args):
            call.text(args[i], Shell.BASH, out)
    elif stdin or all(a.startswith("-") for a in args[i:]):  # -s: later words are the script's
        # (with a script file instead, what it does is not on the command line)
        _piped_in(call, out)


_PS_VALUES = (
    "command",
    "encodedcommand",
    "file",
    "executionpolicy",
    "workingdirectory",
    "configurationname",
    "outputformat",
    "inputformat",
    "windowstyle",
    "version",
    "settingsfile",
    "custompipename",
    "commandwithargs",
)
_PS_SWITCHES = (
    "noprofile",
    "nologo",
    "noninteractive",
    "noexit",
    "sta",
    "mta",
    "login",
    "interactive",
)
_PS_SHORT = {
    "c": "command",
    "e": "encodedcommand",
    "ec": "encodedcommand",
    "enc": "encodedcommand",
    "f": "file",
    "ep": "executionpolicy",
    "ex": "executionpolicy",
    "cwa": "commandwithargs",
}


def _ps_option(name: str) -> str:
    """The option of ``powershell.exe`` that ``name`` stands for; empty for another word."""
    name = name.split(":", 1)[0].lower()
    if not name.isalpha():
        return ""
    full = _PS_SHORT.get(name) or _match(name, _PS_VALUES + _PS_SWITCHES)
    return full if full in _PS_VALUES + _PS_SWITCHES else ""


def _powershell(call: Call, out: Result) -> None:
    args, i = call.args, 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("/") and _ps_option(arg[1:]):  # powershell /c ... as well as -c
            arg = "-" + arg[1:]
        if not arg.startswith("-") or arg == "-":
            if arg == "-":
                _piped_in(call, out)
            else:  # powershell.exe reads a bare argument as a command
                call.text(" ".join(args[i:]), Shell.POWERSHELL, out)
            return
        name = arg[1:].split(":", 1)[0].lower()
        full = _ps_option(name) or name
        value = args[i + 1] if i + 1 < len(args) else ""
        if full == "executionpolicy" and value.lower() in ("bypass", "unrestricted"):
            out.ask(Check.SHORTCUT, "PowerShell runs with script checks turned off")
        if full in ("command", "commandwithargs"):
            rest = args[i + 1 :]
            if rest in ([], ["-"]):
                _piped_in(call, out)
            else:
                call.text(" ".join(rest), Shell.POWERSHELL, out)
            return
        if full == "encodedcommand":
            _encoded(call, value, out)
            return
        if full == "file":
            return
        i += 2 if full in _PS_VALUES else 1
    _piped_in(call, out)


def _encoded(call: Call, value: str, out: Result) -> None:
    try:
        source = base64.b64decode(value, validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        out.ask(Check.HIDDEN, "powershell -EncodedCommand runs text Prohori cannot decode")
        return
    call.text(source, Shell.POWERSHELL, out)


def _handed_on(words: list[str], quote: Callable[[str], str]) -> str:
    """The line a shell is handed: one word is the line itself; of several, one with blanks in
    it stays one word (``cmd /c bash -c "rm x"``), while a bare ``&&`` still joins commands."""
    if len(words) == 1:
        return words[0]
    return " ".join(quote(w) if w == "" or re.search(r"\s", w) else w for w in words)


def _cmd_quoted(word: str) -> str:
    return word if '"' in word else f'"{word}"'


def _cmd(call: Call, out: Result) -> None:
    for index, arg in enumerate(call.args):
        lower = arg.lower()
        if lower.startswith(("/c", "/k", "/r")):
            words = ([arg[2:]] if len(arg) > 2 else []) + call.args[index + 1 :]
            if words:
                call.text(_handed_on(words, _cmd_quoted), Shell.CMD, out)
            return
    _piped_in(call, out)


def _wsl(call: Call, out: Result) -> None:
    args, i = call.args, 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] in ("-e", "--exec"):
            call.again(args[i + 1 :], out, Shell.BASH)
            return
        if args[i] == "--":
            break
        i += 2 if args[i] in ("-d", "--distribution", "-u", "--user", "--cd") else 1
    rest = args[i + 1 :] if i < len(args) and args[i] == "--" else args[i:]
    if rest:
        call.text(_handed_on(rest, shlex.quote), Shell.BASH, out)


def _eval(call: Call, out: Result) -> None:
    args = call.args
    if call.name == "invoke-expression":
        named, positional = _ps(args, ("command",))
        args = [named["command"]] if "command" in named else positional
    source = " ".join(args)
    if call.name == "invoke-expression" and not source:
        out.ask(Check.HIDDEN, "Invoke-Expression runs code that is only known when it runs")
        return
    if SUBSTITUTION in source or "$" in source:
        out.ask(Check.HIDDEN, f"{call.display} runs code that is only known when it runs")
        return
    shell = Shell.POWERSHELL if call.name == "invoke-expression" else Shell.BASH
    call.text(source, shell, out, same=True)


_INLINE = {
    "python": ("-c",),
    "python3": ("-c",),
    "py": ("-c",),
    "pythonw": ("-c",),
    "node": ("-e", "--eval", "-p", "--print"),
    "deno": ("eval",),
    "bun": ("-e", "--eval"),
    "perl": ("-e", "-E"),
    "ruby": ("-e",),
    "php": ("-r",),
}


_PYTHONS = frozenset({"python", "python3", "py", "pythonw"})
#: Python's ``-c`` and ``-m``, alone, after other flags (``-Bc``) or with the value attached.
_PY_RUNS = re.compile(r"-[bBdEhiIOPqRsSuvVx]*(?P<what>[cm])(?P<value>.*)", re.S)
_PY_VALUES = frozenset({"-X", "-W", "--check-hash-based-pycs"})


def _inline_code(call: Call, code: str, out: Result) -> None:
    if _RISKY_CODE.search(code):
        out.ask(
            Check.HIDDEN,
            f"{call.display} runs inline code that deletes, writes, starts programs or sends data",
        )
    if _KEY_NAMES.search(code):
        out.ask(Check.READ_KEYS, f"{call.display} runs inline code that names a key file")


def _python(call: Call, out: Result) -> None:
    args, i = call.args, 0
    while i < len(args) and args[i] != "-":
        arg = args[i]
        if (found := _PY_RUNS.fullmatch(arg)) is not None:
            values = [found["value"]] if found["value"] else args[i + 1 : i + 2]
            rest = args[i + (1 if found["value"] else 2) :]
            if not values:
                break
            if found["what"] == "c":
                _inline_code(call, values[0], out)
            elif values[0] == "prohori":
                call.again(["prohori", *rest], out)
            return
        if not arg.startswith("-"):
            return  # a script file
        i += 2 if arg in _PY_VALUES else 1
    _piped_in(call, out)


def _interpreter(call: Call, out: Result) -> None:
    if call.name in _PYTHONS:
        _python(call, out)
        return
    args = call.args
    for index, arg in enumerate(args):
        if arg in _INLINE.get(call.name, ()) and index + 1 < len(args):
            _inline_code(call, args[index + 1], out)
            return
        if not arg.startswith("-"):
            return  # a script file
    _piped_in(call, out)


_VOLUME = re.compile(r"[a-z]:|\\\\[?.]\\|/dev/", re.IGNORECASE)


def _runner(call: Call, out: Result) -> None:
    """``uv run``, ``poetry run``, ``pipx run``: look through to the command they run."""
    args = call.args
    if not args or args[0] != "run":
        if call.name in ("uv", "poetry"):
            _publish(("publish",), "uploads a package")(call, out)
        return
    i = 1
    takes_value = {
        "--with",
        "--extra",
        "--group",
        "--python",
        "-p",
        "--package",
        "--directory",
        "--project",
        "--env-file",
        "--index",
        "--spec",
    }
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in takes_value else 1
    # "uv run format" is a script of the project; only a volume makes it Windows' format.
    if args[i : i + 1] == ["format"] and not any(_VOLUME.match(a) for a in args[i + 1 :]):
        return
    call.again(args[i:], out)


#: Programs that only start another one, with the options whose next word belongs to them.
_WRAPPERS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "nohup": frozenset(),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n"}),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "stdbuf": frozenset(),
}
#: The same for what only bash has.
_BASH_WRAPPERS: dict[str, frozenset[str]] = {
    "command": frozenset(),
    "exec": frozenset({"-a"}),
    "builtin": frozenset(),
    "time": frozenset(),
}


def _inner_start(name: str, args: list[str], i: int, skip_values: frozenset[str]) -> int:
    while i < len(args) and (
        args[i].startswith("-")
        or "=" in args[i]
        or (name == "timeout" and re.fullmatch(r"[\d.]+[smhd]?", args[i]))
    ):
        i += 2 if args[i] in skip_values else 1
    return i


_SPLIT_STRING = re.compile(r"(?:-[i0v]*S|--split-string=?)(?P<value>.*)", re.S)


def _split_string(options: list[str]) -> str | None:
    """The command line ``env -S`` is given, if it is given one."""
    for index, option in enumerate(options):
        if (found := _SPLIT_STRING.fullmatch(option)) is not None:
            return found["value"] or " ".join(options[index + 1 : index + 2])
    return None


def _wrapper(skip_values: frozenset[str] = frozenset()) -> Callable[[Call, Result], None]:
    """``env``, ``nohup``, ``nice``, ``timeout``, ``command``: classify the inner command."""

    def handler(call: Call, out: Result) -> None:
        known = _WRAPPERS | (_BASH_WRAPPERS if call.shell is Shell.BASH else {})
        name, args = call.name, call.args
        start, i = 0, _inner_start(name, args, 0, skip_values)
        while True:  # "nohup nice env ..." in one go
            if name == "env" and (split := _split_string(args[start:i])) is not None:
                call.text(" ".join([split, *args[i:]]), Shell.BASH, out)
                return
            if i >= len(args) or (name := command_name(args[i])) not in known:
                break
            start, i = i + 1, _inner_start(name, args, i + 1, known[name])
        call.again(args[i:], out)

    return handler


#: Options of ``systemd-run`` whose next word belongs to them.
_RUN_VALUES = frozenset(
    {
        "-u", "--unit", "-p", "--property", "--uid", "--gid", "--nice", "--working-directory",
        "-E", "--setenv", "--slice", "--description", "-M", "--machine", "-H", "--host",
        "--on-active", "--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive",
        "--on-calendar", "--timer-property", "--path-property", "--socket-property",
    }
)  # fmt: skip


def _systemd_run(call: Call, out: Result) -> None:
    """Runs a program as a unit of its own: at once, or at a time of its own."""
    if any(a.startswith(("--on-", "--timer-", "--path-", "--socket-")) for a in call.args):
        out.ask(Check.PERSISTENCE, "systemd-run sets up something that starts by itself")
    _wrapper(_RUN_VALUES)(call, out)


def _call(call: Call, out: Result) -> None:
    call.again(call.args, out)


# ---------------------------------------------------------------- the table

_PS_ALIASES = {
    "rm": "remove-item",
    "del": "remove-item",
    "erase": "remove-item",
    "rd": "remove-item",
    "rmdir": "remove-item",
    "ri": "remove-item",
    "cp": "copy-item",
    "copy": "copy-item",
    "cpi": "copy-item",
    "mv": "move-item",
    "move": "move-item",
    "mi": "move-item",
    "ren": "rename-item",
    "rni": "rename-item",
    "sc": "set-content",
    "ac": "add-content",
    "ni": "new-item",
    "md": "new-item",
    "mkdir": "new-item",
    "clc": "clear-content",
    "cat": "get-content",
    "gc": "get-content",
    "type": "get-content",
    "iex": "invoke-expression",
    "iwr": "invoke-webrequest",
    "irm": "invoke-restmethod",
    "wget": "invoke-webrequest",
    "kill": "stop-process",
    "spps": "stop-process",
    "spsv": "stop-service",
    "saps": "start-process",
    "start": "start-process",
    "sp": "set-itemproperty",
    "rp": "remove-itemproperty",
    "tee": "tee-object",
}

Handler = Callable[[Call, Result], None]
_P, _B, _C = Shell.POWERSHELL, Shell.BASH, Shell.CMD

_HANDLERS: dict[tuple[Shell | None, str], Handler] = {
    # deletes
    (None, "rm"): _rm,
    (_B, "rmdir"): _rmdir_posix,
    (None, "unlink"): _unlink,
    (None, "shred"): _unlink,
    (None, "find"): _find,
    (None, "xargs"): _xargs,
    (_P, "remove-item"): _remove_item,
    (_C, "del"): _del,
    (_C, "erase"): _del,
    (_C, "rd"): _rd,
    (_C, "rmdir"): _rd,
    (None, "format"): _wipe,
    (None, "format-volume"): _wipe,
    (None, "clear-disk"): _wipe,
    (None, "initialize-disk"): _wipe,
    (None, "remove-partition"): _wipe,
    (None, "diskpart"): _wipe,
    (None, "mkfs"): _wipe,
    # writes and reads
    (_B, "cp"): lambda c, o: _copy(c, o, move=False),
    (_B, "mv"): lambda c, o: _copy(c, o, move=True),
    (None, "install"): lambda c, o: _copy(c, o, move=False),
    (None, "ln"): lambda c, o: _copy(c, o, move=False),
    (_B, "tee"): _writes_operands(),
    (None, "touch"): _writes_operands(),
    (_B, "mkdir"): _writes_operands(),
    (None, "truncate"): _writes_operands(),
    (None, "chown"): _writes_operands(1),
    (None, "chgrp"): _writes_operands(1),
    (None, "chattr"): _writes_operands(1),
    (None, "chmod"): _chmod,
    (None, "sed"): _sed,
    (None, "dd"): _dd,
    (None, "rsync"): _rsync,
    (_B, "cat"): _reads_operands,
    (None, "less"): _reads_operands,
    (None, "more"): _reads_operands,
    (None, "head"): _reads_operands,
    (None, "tail"): _reads_operands,
    (None, "base64"): _reads_operands,
    (None, "xxd"): _reads_operands,
    (None, "od"): _reads_operands,
    (None, "strings"): _reads_operands,
    (None, "tar"): _reads_operands,
    (None, "zip"): _reads_operands,
    (None, "7z"): _reads_operands,
    (_P, "compress-archive"): _compress_archive,
    (None, "grep"): _reads_operands,
    (None, "rg"): _reads_operands,
    (None, "certutil"): _cmd_reader,
    (None, "findstr"): _cmd_reader,
    (_C, "type"): _cmd_reader,
    (_P, "get-content"): _ps_reader,
    (_P, "select-string"): _ps_reader,
    (_P, "set-content"): _ps_writer(),
    (_P, "add-content"): _ps_writer(),
    (_P, "clear-content"): _ps_writer(),
    (_P, "new-item"): _ps_writer("name", "itemtype", "value"),
    (_P, "out-file"): _ps_writer(first="filepath"),
    (_P, "tee-object"): _ps_writer(first="filepath"),
    (_P, "set-acl"): _ps_writer("aclobject"),
    (_P, "expand-archive"): _ps_writer("path", first="destinationpath"),
    (_P, "copy-item"): lambda c, o: _ps_copy(c, o, move=False),
    (_P, "move-item"): lambda c, o: _ps_copy(c, o, move=True),
    (_P, "rename-item"): _ps_rename,
    (_P, "set-itemproperty"): _ps_registry,
    (_P, "new-itemproperty"): _ps_registry,
    (_P, "remove-itemproperty"): _ps_registry,
    (_C, "copy"): lambda c, o: _cmd_copy(c, o, move=False),
    (_C, "xcopy"): lambda c, o: _cmd_copy(c, o, move=False),
    (_C, "move"): lambda c, o: _cmd_copy(c, o, move=True),
    (None, "robocopy"): _robocopy,
    (_C, "ren"): _cmd_writer,
    (_C, "rename"): _cmd_writer,
    (_C, "mklink"): _cmd_writer,
    (None, "attrib"): _cmd_writer,
    (None, "icacls"): _icacls,
    (None, "cacls"): _icacls,
    (None, "takeown"): _cmd_writer,
    # git and code hosts
    (None, "git"): _git,
    (None, "gh"): _gh,
    # network
    (None, "curl"): _curl,
    (_B, "wget"): _wget,
    (_C, "wget"): _wget,
    (_P, "invoke-webrequest"): _web_request,
    (_P, "invoke-restmethod"): _web_request,
    (_P, "send-mailmessage"): _always_outbound("sends email"),
    (None, "scp"): _always_outbound("copies files to or from another computer"),
    (None, "sftp"): _always_outbound("copies files to or from another computer"),
    (None, "ftp"): _always_outbound("copies files to or from another computer"),
    (None, "ssh"): _always_outbound("runs commands on another computer"),
    (None, "nc"): _always_outbound("opens a raw network connection"),
    (None, "ncat"): _always_outbound("opens a raw network connection"),
    (None, "sendmail"): _always_outbound("sends email"),
    (None, "npm"): _publish(("publish", "unpublish", "deprecate"), "changes a package online"),
    (None, "pnpm"): _publish(("publish",), "uploads a package"),
    (None, "yarn"): _publish(("publish", "npm"), "uploads a package"),
    (None, "twine"): _publish(("upload",), "uploads a package"),
    (None, "poetry"): _runner,
    (None, "cargo"): _publish(("publish", "yank"), "changes a package online"),
    (None, "gem"): _publish(("push", "yank"), "changes a package online"),
    (None, "docker"): _publish(("push", "login"), "sends to a registry"),
    (None, "podman"): _publish(("push", "login"), "sends to a registry"),
    (None, "dotnet"): _publish(("nuget",), "can upload a package"),
    (None, "pip"): _publish((), ""),
    (None, "pip3"): _publish((), ""),
    # protections, elevation and logs
    (None, "sc"): _sc,
    (None, "schtasks"): _schtasks,
    (_P, "register-scheduledtask"): _starts_by_itself,
    (_P, "new-service"): _starts_by_itself,
    (None, "net"): _net,
    (None, "net1"): _net,
    (_P, "stop-service"): _ps_service,
    (_P, "suspend-service"): _ps_service,
    (_P, "remove-service"): _ps_service,
    (_P, "set-service"): _ps_service,
    (None, "taskkill"): _kill_by_name,
    (_P, "stop-process"): _kill_by_name,
    (_B, "pkill"): _kill_by_name,
    (_B, "killall"): _kill_by_name,
    (_P, "set-mppreference"): _mp_preference,
    (_P, "add-mppreference"): _mp_preference,
    (_P, "remove-mppreference"): _mp_preference,
    (None, "mpcmdrun"): _mpcmdrun,
    (_P, "set-netfirewallprofile"): _firewall_profile,
    (_P, "new-netfirewallrule"): _firewall_rule,
    (_P, "set-netfirewallrule"): _firewall_rule,
    (_P, "remove-netfirewallrule"): _firewall_rule,
    (_P, "disable-netfirewallrule"): _firewall_rule,
    (None, "netsh"): _netsh,
    (None, "reg"): _reg,
    (None, "bcdedit"): _bcdedit,
    (None, "vssadmin"): _restore_points,
    (None, "wbadmin"): _restore_points,
    (_P, "disable-computerrestore"): _restore_points,
    (None, "wmic"): _wmic,
    (None, "sudo"): _elevate,
    (None, "doas"): _elevate,
    (None, "gsudo"): _elevate,
    (None, "su"): _elevate,
    (None, "runas"): _elevate,
    (None, "psexec"): _elevate,
    (None, "psexec64"): _elevate,
    (None, "pkexec"): _elevate,
    (_P, "start-process"): _start_process,
    (_P, "set-executionpolicy"): _set_execution_policy,
    (None, "wevtutil"): _wevtutil,
    (_P, "clear-eventlog"): _clear_eventlog,
    (_P, "remove-eventlog"): _clear_eventlog,
    (None, "auditpol"): _auditpol,
    (None, "fsutil"): _fsutil,
    (None, "prohori"): _prohori,
    # shells, interpreters and wrappers
    (None, "bash"): _bash,
    (None, "sh"): _bash,
    (None, "zsh"): _bash,
    (None, "dash"): _bash,
    (None, "ksh"): _bash,
    (None, "powershell"): _powershell,
    (None, "pwsh"): _powershell,
    (None, "cmd"): _cmd,
    (None, "wsl"): _wsl,
    (_B, "eval"): _eval,
    (_P, "invoke-expression"): _eval,
    **{(None, name): _interpreter for name in _INLINE},
    (None, "uv"): _runner,
    (None, "pipx"): _runner,
    **{(None, name): _wrapper(values) for name, values in _WRAPPERS.items()},
    (None, "systemd-run"): _systemd_run,
    **{(_B, name): _wrapper(values) for name, values in _BASH_WRAPPERS.items()},
    (_C, "call"): _call,
}
