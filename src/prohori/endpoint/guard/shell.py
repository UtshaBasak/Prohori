# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Split a command line into the simple commands it runs, in bash, PowerShell or cmd.

The guard needs to know which programs a line runs and with which words, not what the shell
would print, so this is a reader, not a shell: quotes are removed, escapes applied, and
variables are kept as written (``$HOME``, ``$env:USERPROFILE``, ``%USERPROFILE%``) for
:mod:`~prohori.endpoint.guard.paths` to resolve. What runs inside a command substitution
(``$(...)``, backticks, a PowerShell ``(...)`` or ``{...}`` block) is read as commands of its
own, and the word that held it becomes ``$(...)``, which no path resolves.

A word with characters that a pattern or a list is made of is a :class:`Word`: it knows which of
them were quoted, so ``"app/[id]"`` in bash and ``'a,b'`` in PowerShell are one literal name.

The reader never raises: a line it cannot read (an unclosed quote, too long, nested too deep)
becomes an *opaque* command, which the guard asks about.
"""

import glob
import itertools
import re
from dataclasses import dataclass, field, replace
from enum import StrEnum

from prohori.endpoint.pwsh import DASHES, DOUBLE, SINGLE

#: Longer lines are not read; the guard asks about them.
MAX_LENGTH = 64 * 1024
#: Commands read in one line; the guard asks about what comes after. Agents go on without a hook
#: that takes too long (30 seconds), so a line of 20,000 commands must not keep it busy.
MAX_COMMANDS = 2000
#: Shells inside shells (``bash -c``, ``powershell -Command``, ``cmd /c``) and substitutions are
#: read this many levels deep; deeper is opaque.
MAX_DEPTH = 4
#: Subshells inside subshells are told apart this deep.
MAX_GROUPS = 32
_GROUPS = itertools.count(1)
#: What ``>&`` duplicates, rather than a file it writes.
_DESCRIPTOR = re.compile(r"\d*-?")
#: What a substitution's word becomes: a value the guard cannot know in advance.
SUBSTITUTION = "$(...)"


class Shell(StrEnum):
    BASH = "bash"
    POWERSHELL = "powershell"
    CMD = "cmd"


class Word(str):
    """A word as written, and the paths it names when a command takes it for a path.

    Each piece is ``(path, pattern)``: ``pattern`` is the path with what the shell does not read as
    a wildcard escaped (``[[]``), or empty when the path is its own pattern.
    """

    pieces: tuple[tuple[str, str], ...]

    def __new__(cls, text: str, pieces: tuple[tuple[str, str], ...] = ()) -> "Word":
        word = super().__new__(cls, text)
        word.pieces = pieces
        return word


#: What makes a word more than a name: wildcards, lists and braces.
_SPECIAL = re.compile(r"[*?\[{,]")
#: One word's braces are expanded into at most this many words.
_MAX_BRACES = 64
#: Characters the words of one line's braces may take together, each word counting as 64 at least.
_BRACE_ROOM = MAX_LENGTH

#: A word in parts, each with whether it was quoted.
_Parts = list[tuple[str, bool]]


@dataclass
class _Braces:
    """What is left for the braces of one line, and whether some were not expanded."""

    room: int = _BRACE_ROOM
    unread: bool = False


def _word(parts: _Parts, shell: Shell, braces: _Braces) -> str:
    text = "".join(part for part, _ in parts)
    if not _SPECIAL.search(text) or SUBSTITUTION in text:
        return text
    if shell is Shell.BASH:
        return Word(text, tuple(_bash_piece(chars) for chars in _expanded(parts, braces)))
    if shell is Shell.CMD:  # [ is never a wildcard there
        return Word(text, ((text, text.replace("[", "[[]")),))
    return Word(text, tuple((piece, "") for piece in _listed(parts)))


def _bash_piece(parts: _Parts) -> tuple[str, str]:
    text = "".join(part for part, _ in parts)
    return text, "".join(glob.escape(part) if quoted else part for part, quoted in parts)


def _listed(parts: _Parts) -> list[str]:
    """PowerShell takes several paths separated by commas; a quoted comma is part of a name."""
    pieces = [""]
    for part, quoted in parts:
        first, *rest = [part] if quoted else part.split(",")
        pieces[-1] += first
        pieces.extend(rest)
    return [p for p in pieces if p]


def _expanded(parts: _Parts, braces: _Braces) -> list[_Parts]:
    """What bash makes of ``{a,b}``. A word that would be too many is kept as it is, and said to
    be unread."""
    # A quoted part stays in one piece: only what is unquoted is looked at letter by letter.
    start = [
        (piece, quoted) for part, quoted in parts for piece in ([part] if quoted else list(part))
    ]
    if not any(c == "{" and not quoted for c, quoted in start):
        return [parts]
    words = [start]
    done: list[_Parts] = []
    size = max(64, sum(len(part) for part, _ in parts))
    while words:
        chars = words.pop()
        group = _brace_group(chars)
        if group is None:
            done.append(chars)
            braces.room -= size
            continue
        opening, commas, closing = group
        edges = [opening, *commas, closing]
        count = len(done) + len(words) + len(edges) - 1
        if count > _MAX_BRACES or count * size > braces.room:
            braces.unread = True
            return [parts]
        words.extend(
            chars[:opening] + chars[a + 1 : b] + chars[closing + 1 :]
            for a, b in zip(edges[-2::-1], edges[:0:-1], strict=True)
        )
    return done


def _brace_group(chars: _Parts) -> tuple[int, list[int], int] | None:
    """The first unquoted ``{...}`` with a comma of its own: where it opens, splits and closes."""
    stack: list[tuple[int, list[int]]] = []
    found: tuple[int, list[int], int] | None = None
    for i, (c, quoted) in enumerate(chars):
        if quoted:
            continue
        if c == "{":
            stack.append((i, []))
        elif c == "," and stack:
            stack[-1][1].append(i)
        elif c == "}" and stack:
            start, commas = stack.pop()
            if commas and (found is None or start < found[0]):
                found = (start, commas, i)
    return found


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
    #: Files its input redirections read (``< file``).
    reads: tuple[str, ...] = ()
    #: The here-document it reads.
    stdin: str = ""
    #: The subshells it runs in, the outermost first: a ``cd`` in one ends with it.
    group: tuple[int, ...] = ()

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


def parse(
    text: str, shell: Shell, depth: int = 0, braces: "_Braces | None" = None
) -> list[Command]:
    """The simple commands ``text`` runs, nested ones included (never raises)."""
    if depth > MAX_DEPTH:
        return [Command((), shell, opaque="commands nested too deeply to read", depth=depth)]
    if len(text) > MAX_LENGTH:
        return [Command((), shell, opaque="a command line too long to read", depth=depth)]
    first, braces = braces is None, braces or _Braces()
    try:
        if shell is Shell.BASH:
            commands = _Bash(text, depth, braces).run()
        elif shell is Shell.POWERSHELL:
            commands = _PowerShell(text, depth, braces).run()
        else:
            commands = _Cmd(text, depth, braces).run()
    except _UnreadableError as exc:
        return [Command((), shell, opaque=str(exc), depth=depth)]
    if len(commands) > MAX_COMMANDS:
        rest = Command((), shell, opaque="more commands in one line than are read", depth=depth)
        commands = [*commands[:MAX_COMMANDS], rest]
    if first and braces.unread:
        reason = "braces that make more words than are read"
        commands = [*commands, Command((), shell, opaque=reason, depth=depth)]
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
    reads: list[str] = field(default_factory=list)
    word: _Parts | None = None
    #: What the next word is: an output file (``write``), an input file (``read``), an output
    #: file or a descriptor (``dup``, after ``>&``) or neither (``skip``).
    redirect: str = ""
    piped_from: str = ""
    #: What substitutions in the current command run: before the command itself.
    pending: list[Command] = field(default_factory=list)
    #: Where each command of this text is in ``commands``, substitutions left out.
    own: list[int] = field(default_factory=list)
    group: tuple[int, ...] = ()
    #: Subshells beyond :data:`MAX_GROUPS`.
    deeper: int = 0
    braces: _Braces = field(default_factory=lambda: _Braces())
    #: How deep in subshells each open ``case`` is: a ``)`` there ends a pattern, no subshell.
    cases: list[int] = field(default_factory=list)

    def add(self, text: str, *, quoted: bool = False) -> None:
        if self.word is None:
            self.word = []
        self.word.append((text, quoted))

    def written(self) -> str:
        """The word so far."""
        return "".join(part for part, _ in self.word or ())

    def end_word(self) -> None:
        if self.word is None:
            return
        text = _word(self.word, self.shell, self.braces)
        self.word = None
        if self.redirect == "write" or (self.redirect == "dup" and not _DESCRIPTOR.fullmatch(text)):
            self.writes.append(text)
        elif self.redirect == "read":
            self.reads.append(text)
        elif self.redirect not in ("skip", "dup"):
            self.words.append(text)
        self.redirect = ""

    def end_command(self, pipe: bool = False) -> None:
        self.end_word()
        self.redirect = ""
        self.commands.extend(self.pending)
        self.pending = []
        if self.words or self.writes or self.reads:
            command = Command(
                tuple(self.words),
                self.shell,
                tuple(self.writes),
                reads=tuple(self.reads),
                piped_from=self.piped_from,
                depth=self.depth,
                group=self.group,
            )
            self.own.append(len(self.commands))
            self.commands.append(command)
            if self.shell is Shell.BASH:
                self._case(command.argv)
            self.piped_from = command.name if pipe else ""
        elif not pipe:
            self.piped_from = ""
        self.words, self.writes, self.reads = [], [], []

    def _case(self, argv: tuple[str, ...]) -> None:
        start = 0
        while start < len(argv) and argv[start] in ("if", "then", "else", "do", "{", "!"):
            start += 1
        if argv[start : start + 1] == ("case",):
            self.cases.append(len(self.group))
        elif argv[start : start + 1] == ("esac",) and self.cases:
            self.cases.pop()

    def substitute(self, inner: str, shell: Shell) -> None:
        """Read ``inner`` as commands of its own; the current word holds an unknown value."""
        found = parse(inner, shell, self.depth + 1, self.braces)
        if shell is Shell.BASH:  # $(...) is a subshell; PowerShell's (...) is not
            found = in_group(found, self.group)
        else:
            found = [replace(c, group=self.group) for c in found]
        self.pending.extend(found)
        self.add(SUBSTITUTION)

    def open_group(self) -> None:
        if len(self.group) < MAX_GROUPS:
            self.group = (*self.group, next(_GROUPS))
        else:
            self.deeper += 1

    def close_group(self) -> None:
        if self.cases and len(self.group) <= self.cases[-1]:
            return
        if self.deeper:
            self.deeper -= 1
        else:
            self.group = self.group[:-1]

    def result(self) -> list[Command]:
        self.end_command()
        return self.commands


def in_group(commands: list[Command], outer: tuple[int, ...]) -> list[Command]:
    """The commands as a subshell of their own inside ``outer``."""
    group = (*outer, next(_GROUPS))
    return [replace(c, group=(*group, *c.group)[:MAX_GROUPS]) for c in commands]


#: A here-document's start inside ``$(...)``; ``$((1<<2))`` is none.
_HEREDOC = re.compile(r"<<(?P<dash>-?)[ \t]*(?P<q>['\"]?)\\?(?P<word>[A-Za-z_][\w.-]*)(?P=q)")
#: Here-documents looked for inside one substitution.
_MAX_HEREDOCS = 50


_PS_SINGLE = re.compile(f"[{SINGLE}]")


def _after_ps_quote(text: str, i: int, same: str) -> int:
    """Past PowerShell's quoted text that starts at ``i``: any quote of its kind ends it, two
    of them stand for one, and in double quotes a backtick takes the next letter's meaning away."""
    i += 1
    while i < len(text):
        if text[i] == "`" and same == DOUBLE:
            i += 2
        elif text[i] in same:
            if text[i + 1 : i + 2] and text[i + 1] in same:
                i += 2
                continue
            return i + 1
        else:
            i += 1
    raise _UnreadableError("an unclosed quote")


def _closing(text: str, start: int, opening: str, closing: str, escape: str) -> int:
    """The index of the bracket that closes the one at ``start``, skipping quoted text and, in
    bash, the bodies of here-documents (an apostrophe there opens no quote)."""
    depth, i, n = 0, start, len(text)
    documents: list[re.Match[str]] = []
    looked = 0
    while i < n:
        c = text[i]
        if c == escape:
            i += 2
            continue
        if c == "\n" and documents:
            i = _after_documents(text, i + 1, documents)
            documents = []
            continue
        if c == "<" and escape == "\\" and text.startswith("<<", i):
            found = None if text.startswith("<<<", i) else _HEREDOC.match(text, i)
            if found is not None and looked < _MAX_HEREDOCS:
                documents.append(found)
                looked += 1
            i += 3 if text.startswith("<<<", i) else 2
            continue
        if escape == "`" and c in SINGLE + DOUBLE:
            i = _after_ps_quote(text, i, SINGLE if c in SINGLE else DOUBLE)
            continue
        if c in "'\"":
            end = text.find(c, i + 1)
            escapes = c == '"' or text[i - 1 : i] == "$"  # not in '...', but in $'...'
            while escapes and end > 0 and escape == "\\" and _escaped(text, end):
                end = text.find(c, end + 1)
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


def _escaped(text: str, i: int) -> bool:
    """Whether an odd number of backslashes stands before ``text[i]``."""
    j = i
    while j > 0 and text[j - 1] == "\\":
        j -= 1
    return (i - j) % 2 == 1


def _after_documents(text: str, i: int, documents: list[re.Match[str]]) -> int:
    """Past the bodies that start at ``i``; a document whose end is not there is none."""
    for found in documents:
        tabs = r"\t*" if found["dash"] else ""
        end = re.compile(rf"^{tabs}{re.escape(found['word'])}\r?$", re.MULTILINE).search(text, i)
        if end is None:
            break
        i = end.end() + 1
    return i


class _Bash:
    _ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")

    def __init__(self, text: str, depth: int, braces: _Braces) -> None:
        self.text = text
        self.b = _Builder(Shell.BASH, depth, braces=braces)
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
                    b.add(nxt, quoted=True)
                i += 2
            elif c == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    raise _UnreadableError("an unclosed quote")
                b.add(text[i + 1 : end], quoted=True)
                i = end + 1
            elif c == '"':
                i = self._double(i + 1)
            elif c == "$" and nxt == "'":
                i = self._ansi(i + 2)
            elif c == "$" and nxt == '"':
                i += 1  # $"..." reads like "..."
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
            if number < len(b.own):
                found[b.own[number]] = replace(found[b.own[number]], stdin=said)
        stripped = [self._strip(command) for command in found]
        return [c for c in stripped if c.argv or c.writes or c.reads or c.opaque or c.env]

    def _ansi(self, i: int) -> int:
        """``$'...'``: a quote in which ``\\'`` is a quote. Other escapes stay as written
        (a documented limit, ``docs/ENDPOINT.md``)."""
        text = self.text
        end = text.find("'", i)
        while end > 0 and _escaped(text, end):
            end = text.find("'", end + 1)
        if end < 0:
            raise _UnreadableError("an unclosed quote")
        self.b.add(text[i:end].replace("\\'", "'"), quoted=True)
        return end + 1

    def _double(self, i: int) -> int:
        text, b = self.text, self.b
        b.add("")
        while i < len(text):
            c = text[i]
            if c == '"':
                return i + 1
            if c == "\\" and text[i + 1 : i + 2] in ('"', "\\", "$", "`", "\n"):
                b.add(text[i + 1], quoted=True)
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
                b.add(c, quoted=True)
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
        # A cd in a pipeline or in the background runs in a subshell of its own.
        alone = b.words[:1] in (["cd"], ["pushd"], ["popd"]) and (
            text[i] in "|&" or bool(b.piped_from)
        )
        if alone:
            b.open_group()
        b.end_command(pipe=text[i] == "|")
        if alone:
            b.close_group()
        if text[i] == "(":
            b.open_group()
        elif text[i] == ")":
            b.close_group()
        return i + 1

    def _redirect(self, i: int) -> int:
        text, b = self.text, self.b
        if b.word is not None and b.written().isdigit():
            b.word = None  # a descriptor number: 2>file
        b.end_word()
        if text.startswith("<<<", i):
            b.redirect = "skip"
            return i + 3
        if text.startswith("<<", i):
            dash = text[i + 2 : i + 3] == "-"
            return self._heredoc_word(i + (3 if dash else 2), dash)
        if text.startswith((">&", "<&"), i):
            b.redirect = "dup" if text[i] == ">" else "skip"
            return i + 2
        if text.startswith((">>", ">|", "<>"), i):
            b.redirect = "write"
            return i + 2
        b.redirect = "write" if text[i] == ">" else "read"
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
        self.heredocs.append((delimiter, dash, len(self.b.own)))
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
            elif word == "function" and argv:
                argv.pop(0)  # the function's name; its body follows
            elif word == "time":
                while argv[:1] in (["-p"], ["--"]):
                    argv.pop(0)
        if len(argv) == len(command.argv):
            return command
        return replace(command, argv=tuple(argv), env=tuple(env))


class _PowerShell:
    def __init__(self, text: str, depth: int, braces: _Braces) -> None:
        self.text = text
        self.b = _Builder(Shell.POWERSHELL, depth, braces=braces)

    def run(self) -> list[Command]:
        text, b, i = self.text, self.b, 0
        n = len(text)
        while i < n:
            c = text[i]
            nxt = text[i + 1 : i + 2]
            if c == "`":
                if nxt and nxt not in "\r\n":
                    b.add(nxt, quoted=True)
                i += 3 if text.startswith("\r\n", i + 1) else 2
            elif c in SINGLE:
                i = self._single(i + 1)
            elif c in DOUBLE:
                i = self._double(i + 1)
            elif (
                c == "@" and nxt and nxt in SINGLE + DOUBLE and text[i + 2 : i + 3] in ("\n", "\r")
            ):
                same = SINGLE if nxt in SINGLE else DOUBLE
                found = re.compile(f"\n[{same}]@").search(text, i + 2)
                if found is None:
                    raise _UnreadableError("an unclosed here-string")
                b.add(text[i + 3 : found.start()].lstrip("\n"), quoted=True)
                i = found.end()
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
                i = self._space(i)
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
                # A long dash before a parameter is a dash; in a name it stays what it is.
                b.add("-" if c in DASHES and b.word is None else c)
                i += 1
        return b.result()

    def _space(self, i: int) -> int:
        """Skip the blanks at ``i``; they end the word unless a list goes on over them
        (``a, b``)."""
        text, b = self.text, self.b
        while i < len(text) and text[i] in " \t\r":
            i += 1
        comma = (",", False)
        if b.word is not None and b.word[-1] != comma and text[i : i + 1] != ",":
            b.end_word()
        return i

    def _single(self, i: int) -> int:
        text, parts = self.text, []
        while True:
            quote = _PS_SINGLE.search(text, i)
            if quote is None:
                raise _UnreadableError("an unclosed quote")
            end = quote.start()
            parts.append(text[i:end])
            after = text[end + 1 : end + 2]
            if after and after in SINGLE:
                parts.append(after)
                i = end + 2
                continue
            self.b.add("".join(parts), quoted=True)
            return end + 1

    def _double(self, i: int) -> int:
        text, b = self.text, self.b
        b.add("")
        while i < len(text):
            c = text[i]
            if c in DOUBLE:
                after = text[i + 1 : i + 2]
                if after and after in DOUBLE:
                    b.add(after, quoted=True)
                    i += 2
                    continue
                return i + 1
            if c == "`" and i + 1 < len(text):
                b.add(text[i + 1], quoted=True)
                i += 2
            elif c == "$" and text[i + 1 : i + 2] == "(":
                end = _closing(text, i + 1, "(", ")", "`")
                b.substitute(text[i + 2 : end], Shell.POWERSHELL)
                i = end + 1
            else:
                b.add(c, quoted=True)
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


#: cmd's own commands take their switches without a space: ``rd/s/q``.
_GLUED = re.compile(
    r"(?P<name>rd|rmdir|del|erase|copy|move|ren|rename|format|xcopy|type|cd|chdir|md|mkdir)"
    r"(?P<switches>/.*)",
    re.IGNORECASE,
)
_COMPARISONS = frozenset({"==", "equ", "neq", "lss", "leq", "gtr", "geq"})


def _condition(argv: list[str]) -> int:
    """How many words ``if``'s condition takes, the ``if`` itself included."""
    i = 1
    while i < len(argv) and argv[i].lower() in ("/i", "not"):
        i += 1
    word = argv[i].lower() if i < len(argv) else ""
    if word in ("exist", "errorlevel", "defined", "cmdextversion"):
        return i + 2
    if i + 1 < len(argv) and argv[i + 1].lower() in _COMPARISONS:
        return i + 3
    if word.endswith("==") or (i + 1 < len(argv) and argv[i + 1].startswith("==")):
        return i + (3 if i + 1 < len(argv) and argv[i + 1] == "==" else 2)
    return i + 1


def _unwrapped(command: Command) -> Command:
    """The command cmd runs, without ``if ...``, ``else`` and ``for``'s ``do`` before it."""
    argv = list(command.argv)
    start = 0
    while start < len(argv):
        word = argv[start].lower()
        if word == "if":
            start += _condition(argv[start : start + 6])
        elif word in ("do", "else"):
            start += 1
        else:
            break
    argv = argv[start:]
    if argv and (glued := _GLUED.fullmatch(argv[0])):
        argv = [glued["name"], glued["switches"], *argv[1:]]
    if not argv or tuple(argv) == command.argv:
        return command  # a condition alone stays as written
    return replace(command, argv=tuple(argv))


class _Cmd:
    def __init__(self, text: str, depth: int, braces: _Braces) -> None:
        self.text = text
        self.b = _Builder(Shell.CMD, depth, braces=braces)

    def run(self) -> list[Command]:
        text, b, i = self.text, self.b, 0
        n = len(text)
        while i < n:
            c = text[i]
            nxt = text[i + 1 : i + 2]
            if c == "^":
                if nxt and nxt not in "\r\n":
                    b.add(nxt)
                i += 3 if text.startswith("\r\n", i + 1) else 2
            elif c == '"':
                end = text.find('"', i + 1)
                end = n if end < 0 else end  # cmd reads an unclosed quote to the end
                b.add(text[i + 1 : end], quoted=True)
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
        return [_unwrapped(command) for command in b.result()]

    def _redirect(self, i: int) -> int:
        text, b = self.text, self.b
        if b.word is not None and b.written().isdigit():
            b.word = None
        b.end_word()
        if text[i] == "<":
            b.redirect = "read"
            return i + 1
        i += 2 if text.startswith(">>", i) else 1
        if text[i : i + 1] == "&":
            b.redirect = "skip"
            return i + 1
        b.redirect = "write"
        return i
