# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Split a command line into the simple commands it runs, in bash, PowerShell or cmd.

The guard needs to know which programs a line runs and with which words, not what the shell
would print, so this is a reader, not a shell: quotes are removed, escapes applied, and
variables are kept as written (``$HOME``, ``$env:USERPROFILE``, ``%USERPROFILE%``) for
:mod:`~prohori.endpoint.guard.paths` to resolve. What runs inside a command substitution
(``$(...)``, backticks, a PowerShell ``(...)`` or ``{...}`` block) is read as commands of its
own, and the word that held it becomes ``$(...)``, which no path resolves.

The reader never raises: a line it cannot read (an unclosed quote, too long, nested too deep)
becomes an *opaque* command, which the guard asks about.
"""

import re
from dataclasses import dataclass, field, replace
from enum import StrEnum

#: Longer lines are not read; the guard asks about them.
MAX_LENGTH = 64 * 1024
#: Commands read in one line; the guard asks about what comes after. Agents go on without a hook
#: that takes too long (30 seconds), so a line of 20,000 commands must not keep it busy.
MAX_COMMANDS = 2000
#: Shells inside shells (``bash -c``, ``powershell -Command``, ``cmd /c``) and substitutions are
#: read this many levels deep; deeper is opaque.
MAX_DEPTH = 4
#: What a substitution's word becomes: a value the guard cannot know in advance.
SUBSTITUTION = "$(...)"


class Shell(StrEnum):
    BASH = "bash"
    POWERSHELL = "powershell"
    CMD = "cmd"


@dataclass(frozen=True)
class Command:
    """One simple command: a program and its words, with what its redirections write."""

    argv: tuple[str, ...]
    shell: Shell
    #: Files the command's output redirections write (``> file``, ``>> file``).
    writes: tuple[str, ...] = ()
    #: The name of the command whose output this one reads in a pipeline (``curl ... | sh``).
    piped_from: str = ""
    #: Why the guard cannot see what this runs; empty for a command it can read.
    opaque: str = ""
    depth: int = 0
    #: Variables set for this command only (``HTTPS_PROXY=... curl``), as ``NAME=VALUE``.
    env: tuple[str, ...] = ()
    #: The here-document it reads.
    stdin: str = ""

    @property
    def name(self) -> str:
        return command_name(self.argv[0]) if self.argv else ""


_EXTENSIONS = (".exe", ".com", ".cmd", ".bat")


def command_name(word: str) -> str:
    """The program a word names: its last path part, lower case, without ``.exe`` and the like."""
    base = re.split(r"[\\/]", word)[-1].lower()
    for ext in _EXTENSIONS:
        if base.endswith(ext) and len(base) > len(ext):
            return base[: -len(ext)]
    return base


def parse(text: str, shell: Shell, depth: int = 0) -> list[Command]:
    """The simple commands ``text`` runs, nested ones included (never raises)."""
    if depth > MAX_DEPTH:
        return [Command((), shell, opaque="commands nested too deeply to read", depth=depth)]
    if len(text) > MAX_LENGTH:
        return [Command((), shell, opaque="a command line too long to read", depth=depth)]
    try:
        if shell is Shell.BASH:
            commands = _Bash(text, depth).run()
        elif shell is Shell.POWERSHELL:
            commands = _PowerShell(text, depth).run()
        else:
            commands = _Cmd(text, depth).run()
    except _UnreadableError as exc:
        return [Command((), shell, opaque=str(exc), depth=depth)]
    if len(commands) > MAX_COMMANDS:
        rest = Command((), shell, opaque="more commands in one line than are read", depth=depth)
        return [*commands[:MAX_COMMANDS], rest]
    return commands


class _UnreadableError(Exception):
    pass


@dataclass
class _Builder:
    """Collects words into commands as a reader walks the text."""

    shell: Shell
    depth: int
    commands: list[Command] = field(default_factory=list)
    words: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    word: list[str] | None = None
    #: What the next word is: an output file (``write``), an input or a descriptor (``skip``).
    redirect: str = ""
    piped_from: str = ""
    nested: list[Command] = field(default_factory=list)

    def add(self, text: str) -> None:
        if self.word is None:
            self.word = []
        self.word.append(text)

    def end_word(self) -> None:
        if self.word is None:
            return
        text = "".join(self.word)
        self.word = None
        if self.redirect == "write":
            self.writes.append(text)
        elif self.redirect != "skip":
            self.words.append(text)
        self.redirect = ""

    def end_command(self, pipe: bool = False) -> None:
        self.end_word()
        self.redirect = ""
        if self.words or self.writes:
            command = Command(
                tuple(self.words),
                self.shell,
                tuple(self.writes),
                piped_from=self.piped_from,
                depth=self.depth,
            )
            self.commands.append(command)
            self.piped_from = command.name if pipe else ""
        elif not pipe:
            self.piped_from = ""
        self.words, self.writes = [], []

    def substitute(self, inner: str, shell: Shell) -> None:
        """Read ``inner`` as commands of its own; the current word holds an unknown value."""
        self.nested.extend(parse(inner, shell, self.depth + 1))
        self.add(SUBSTITUTION)

    def result(self) -> list[Command]:
        self.end_command()
        return self.commands + self.nested


def _closing(text: str, start: int, opening: str, closing: str, escape: str) -> int:
    """The index of the bracket that closes the one at ``start``, skipping quoted text."""
    depth, i, n = 0, start, len(text)
    while i < n:
        c = text[i]
        if c == escape:
            i += 2
            continue
        if c in "'\"":
            end = text.find(c, i + 1)
            if end < 0:
                raise _UnreadableError("an unclosed quote")
            i = end + 1
            continue
        if c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    msg = f"an unclosed {opening!r}"
    raise _UnreadableError(msg)


class _Bash:
    _ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")

    def __init__(self, text: str, depth: int) -> None:
        self.text = text
        self.b = _Builder(Shell.BASH, depth)
        self.heredocs: list[tuple[str, bool, int]] = []
        #: Their texts, by the number of the command that reads them.
        self.texts: dict[int, str] = {}

    def run(self) -> list[Command]:
        text, b, i = self.text, self.b, 0
        n = len(text)
        while i < n:
            c = text[i]
            nxt = text[i + 1 : i + 2]
            if c == "\\":
                if nxt and nxt != "\n":
                    b.add(nxt)
                i += 2
            elif c == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    raise _UnreadableError("an unclosed quote")
                b.add(text[i + 1 : end])
                i = end + 1
            elif c == '"':
                i = self._double(i + 1)
            elif c == "$" and nxt == "(":
                end = _closing(text, i + 1, "(", ")", "\\")
                inner = text[i + 2 : end]
                if inner.startswith("(") and inner.endswith(")"):
                    b.add(SUBSTITUTION)  # arithmetic: $(( ... ))
                else:
                    b.substitute(inner, Shell.BASH)
                i = end + 1
            elif c == "`":
                end = self._backtick_end(i)
                b.substitute(text[i + 1 : end], Shell.BASH)
                i = end + 1
            elif c in "<>" and nxt == "(" and b.word is None:
                end = _closing(text, i + 1, "(", ")", "\\")
                b.substitute(text[i + 2 : end], Shell.BASH)
                i = end + 1
            elif c == "#" and b.word is None:
                end = text.find("\n", i)
                i = n if end < 0 else end
            elif c in " \t\r":
                b.end_word()
                i += 1
            elif c == "\n":
                b.end_command()
                i = self._skip_heredocs(i + 1)
            elif c in ";&|()":
                i = self._operator(i)
            elif c in "<>":
                i = self._redirect(i)
            else:
                b.add(c)
                i += 1
        found = b.result()
        for number, said in self.texts.items():
            if number < len(found):
                found[number] = replace(found[number], stdin=said)
        stripped = [self._strip(command) for command in found]
        return [c for c in stripped if c.argv or c.writes or c.opaque or c.env]

    def _double(self, i: int) -> int:
        text, b = self.text, self.b
        b.add("")
        while i < len(text):
            c = text[i]
            if c == '"':
                return i + 1
            if c == "\\" and text[i + 1 : i + 2] in ('"', "\\", "$", "`", "\n"):
                b.add(text[i + 1])
                i += 2
            elif c == "$" and text[i + 1 : i + 2] == "(":
                end = _closing(text, i + 1, "(", ")", "\\")
                b.substitute(text[i + 2 : end], Shell.BASH)
                i = end + 1
            elif c == "`":
                end = self._backtick_end(i)
                b.substitute(text[i + 1 : end], Shell.BASH)
                i = end + 1
            else:
                b.add(c)
                i += 1
        raise _UnreadableError("an unclosed quote")

    def _backtick_end(self, i: int) -> int:
        j = i + 1
        while j < len(self.text):
            if self.text[j] == "\\":
                j += 2
                continue
            if self.text[j] == "`":
                return j
            j += 1
        raise _UnreadableError("an unclosed backtick")

    def _operator(self, i: int) -> int:
        text, b = self.text, self.b
        two = text[i : i + 2]
        if two == "&>":
            b.end_word()
            b.redirect = "write"
            return i + (3 if text[i + 2 : i + 3] == ">" else 2)
        if two in ("&&", "||", ";;"):
            b.end_command()
            return i + 2
        if two == "|&":
            b.end_command(pipe=True)
            return i + 2
        b.end_command(pipe=text[i] == "|")
        return i + 1

    def _redirect(self, i: int) -> int:
        text, b = self.text, self.b
        if b.word is not None and "".join(b.word).isdigit():
            b.word = None  # a descriptor number: 2>file
        b.end_word()
        if text.startswith("<<<", i):
            b.redirect = "skip"
            return i + 3
        if text.startswith("<<", i):
            dash = text[i + 2 : i + 3] == "-"
            return self._heredoc_word(i + (3 if dash else 2), dash)
        if text.startswith((">&", "<&"), i):
            b.redirect = "skip"
            return i + 2
        if text.startswith((">>", ">|", "<>"), i):
            b.redirect = "write"
            return i + 2
        b.redirect = "write" if text[i] == ">" else "skip"
        return i + 1

    def _heredoc_word(self, i: int, dash: bool) -> int:
        text = self.text
        while i < len(text) and text[i] in " \t":
            i += 1
        start = i
        while i < len(text) and text[i] not in " \t\r\n;&|<>()":
            i += 1
        delimiter = re.sub(r"[\"'\\]", "", text[start:i])
        if not delimiter:
            raise _UnreadableError("a here-document without a delimiter")
        self.heredocs.append((delimiter, dash, len(self.b.commands)))
        return i

    def _skip_heredocs(self, i: int) -> int:
        text = self.text
        for delimiter, dash, number in self.heredocs:
            begin, last = i, i
            while i < len(text):
                end = text.find("\n", i)
                line = text[i:] if end < 0 else text[i:end]
                i = len(text) if end < 0 else end + 1
                if (line.lstrip("\t") if dash else line).rstrip("\r") == delimiter:
                    break
                last = i
            self.texts[number] = text[begin:last]
        self.heredocs.clear()
        return i

    _KEYWORDS = frozenset(
        {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time", "function"}
    )

    def _strip(self, command: Command) -> Command:
        """Drop leading keywords and variable assignments: ``if``, ``{``, ``FOO=1 cmd``."""
        argv = list(command.argv)
        env: list[str] = []
        while argv and (argv[0] in self._KEYWORDS or self._ASSIGNMENT.match(argv[0])):
            word = argv.pop(0)
            if word not in self._KEYWORDS:
                env.append(word)
        if len(argv) == len(command.argv):
            return command
        return Command(
            tuple(argv),
            command.shell,
            command.writes,
            command.piped_from,
            command.opaque,
            command.depth,
            tuple(env),
            command.stdin,
        )


class _PowerShell:
    def __init__(self, text: str, depth: int) -> None:
        self.text = text
        self.b = _Builder(Shell.POWERSHELL, depth)

    def run(self) -> list[Command]:
        text, b, i = self.text, self.b, 0
        n = len(text)
        while i < n:
            c = text[i]
            nxt = text[i + 1 : i + 2]
            if c == "`":
                if nxt and nxt not in "\r\n":
                    b.add(nxt)
                i += 2
            elif c == "'":
                i = self._single(i + 1)
            elif c == '"':
                i = self._double(i + 1)
            elif c == "@" and nxt in ("'", '"') and text[i + 2 : i + 3] in ("\n", "\r"):
                end = text.find("\n" + nxt + "@", i + 2)
                if end < 0:
                    raise _UnreadableError("an unclosed here-string")
                b.add(text[i + 3 : end].lstrip("\n"))
                i = end + 3
            elif c == "<" and nxt == "#":
                end = text.find("#>", i + 2)
                if end < 0:
                    raise _UnreadableError("an unclosed comment")
                i = end + 2
            elif c == "#" and b.word is None:
                end = text.find("\n", i)
                i = n if end < 0 else end
            elif c in "$@" and nxt == "(":
                end = _closing(text, i + 1, "(", ")", "`")
                b.substitute(text[i + 2 : end], Shell.POWERSHELL)
                i = end + 1
            elif c == "$" and nxt == "{":
                end = text.find("}", i)
                if end < 0:
                    raise _UnreadableError("an unclosed variable name")
                b.add(text[i : end + 1])
                i = end + 1
            elif c == "(":
                end = _closing(text, i, "(", ")", "`")
                b.substitute(text[i + 1 : end], Shell.POWERSHELL)
                i = end + 1
            elif c == "{" or (c == "@" and nxt == "{"):
                start = i + (1 if c == "@" else 0)
                end = _closing(text, start, "{", "}", "`")
                b.substitute(text[start + 1 : end], Shell.POWERSHELL)
                i = end + 1
            elif c in " \t\r":
                b.end_word()
                i += 1
            elif c in "\n;":
                b.end_command()
                i += 1
            elif c == "|":
                b.end_command(pipe=nxt != "|")
                i += 2 if nxt == "|" else 1
            elif c == "&":
                i = self._ampersand(i)
            elif c == ">" or (c in "*0123456" and nxt == ">" and b.word is None):
                i = self._redirect(i)
            elif text.startswith("--%", i) and b.word is None:
                end = text.find("\n", i)
                rest = text[i + 3 :] if end < 0 else text[i + 3 : end]
                b.words.extend(rest.split())
                i = n if end < 0 else end
            else:
                b.add(c)
                i += 1
        return b.result()

    def _single(self, i: int) -> int:
        text, parts = self.text, []
        while True:
            end = text.find("'", i)
            if end < 0:
                raise _UnreadableError("an unclosed quote")
            parts.append(text[i:end])
            if text[end + 1 : end + 2] == "'":
                parts.append("'")
                i = end + 2
                continue
            self.b.add("".join(parts))
            return end + 1

    def _double(self, i: int) -> int:
        text, b = self.text, self.b
        b.add("")
        while i < len(text):
            c = text[i]
            if c == '"':
                if text[i + 1 : i + 2] == '"':
                    b.add('"')
                    i += 2
                    continue
                return i + 1
            if c == "`" and i + 1 < len(text):
                b.add(text[i + 1])
                i += 2
            elif c == "$" and text[i + 1 : i + 2] == "(":
                end = _closing(text, i + 1, "(", ")", "`")
                b.substitute(text[i + 2 : end], Shell.POWERSHELL)
                i = end + 1
            else:
                b.add(c)
                i += 1
        raise _UnreadableError("an unclosed quote")

    def _ampersand(self, i: int) -> int:
        b = self.b
        if self.text[i + 1 : i + 2] == "&":
            b.end_command()
            return i + 2
        b.end_word()
        if b.words:
            b.end_command()  # a trailing & runs the command in the background
        return i + 1  # otherwise the call operator: & 'C:\tool.exe' args

    def _redirect(self, i: int) -> int:
        text, b = self.text, self.b
        b.end_word()
        if text[i] != ">":
            i += 1  # the stream number or *
        if text.startswith(">>", i):
            i += 2
        else:
            i += 1
        if text[i : i + 1] == "&":
            b.redirect = "skip"  # 2>&1
            return i + 2
        b.redirect = "write"
        return i


class _Cmd:
    def __init__(self, text: str, depth: int) -> None:
        self.text = text
        self.b = _Builder(Shell.CMD, depth)

    def run(self) -> list[Command]:
        text, b, i = self.text, self.b, 0
        n = len(text)
        while i < n:
            c = text[i]
            nxt = text[i + 1 : i + 2]
            if c == "^":
                if nxt and nxt not in "\r\n":
                    b.add(nxt)
                i += 2
            elif c == '"':
                end = text.find('"', i + 1)
                end = n if end < 0 else end  # cmd reads an unclosed quote to the end
                b.add(text[i + 1 : end])
                i = end + 1
            elif c == "@" and b.word is None and not b.words:
                i += 1
            elif c in " \t\r,;":
                b.end_word()
                i += 1
            elif c in "\n()":
                b.end_command()
                i += 1
            elif c == "&":
                b.end_command()
                i += 2 if nxt == "&" else 1
            elif c == "|":
                b.end_command(pipe=nxt != "|")
                i += 2 if nxt == "|" else 1
            elif c in "<>":
                i = self._redirect(i)
            else:
                b.add(c)
                i += 1
        return b.result()

    def _redirect(self, i: int) -> int:
        text, b = self.text, self.b
        if b.word is not None and "".join(b.word).isdigit():
            b.word = None
        b.end_word()
        if text[i] == "<":
            b.redirect = "skip"
            return i + 1
        i += 2 if text.startswith(">>", i) else 1
        if text[i : i + 1] == "&":
            b.redirect = "skip"
            return i + 1
        b.redirect = "write"
        return i
