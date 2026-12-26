# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What starts by itself on Linux, who may sign in, and who may do everything (step 91a, ADR-0179).

Read from the files that decide it, as root or as the user; nothing is started and no tool is run:

- **units** of systemd that an administrator put in place, with what is added to units of packages
  (``NAME.service.d``), and those of each user;
- **cron**: every line of every table, and the scripts in ``cron.daily`` and the like;
- **shells**: only the lines of their start-up files that look like an attack. Everybody has other
  lines of their own there, which are nobody's business;
- **scripts that root runs** on other occasions (a sign-in, a network change, an update);
- **libraries loaded into every program** (``ld.so.preload``), programs of the desktop's autostart;
- **keys** that let somebody sign in without a password, accounts, and administrators.

What belongs to a package is left out, unless a line in it looks like an attack: distributions add
units and jobs with every update. Files in home folders are opened without following links, since
their owner could lead root anywhere.
"""

# Plain os calls: what is read may be changed by its owner at any moment.
# ruff: noqa: PTH116, PTH208

import contextlib
import hashlib
import itertools
import os
import re
import stat
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from prohori.endpoint.lookback.places import Autostart, Oddity, Place, Places
from prohori.endpoint.os.base import OSActionError, PathError

MAX_FILE = 256 * 1024
MAX_FILES = 2000
MAX_OF_A_PERSON = 1000
FIRST_USER = 1000
#: An account with this shell cannot sign in.
_NO_SHELL = re.compile(r"/(?:nologin|false|sync|shutdown|halt)$")
#: Members of these may become root, some with one more step.
_FULL = frozenset({"sudo", "wheel", "admin", "root", "docker", "lxd", "disk"})
#: Units of packages. What lies there and came with none was put there by somebody.
_PACKAGE_UNITS = "usr/lib/systemd/system"
_UNITS = ("etc/systemd/system", "usr/local/lib/systemd/system", _PACKAGE_UNITS)
#: Where units of the system lie: a link that leads there is an alias.
_OWN_UNITS = re.compile(r"(?:(?:/usr|/usr/local)?/lib/systemd|/etc/systemd|/dev/null)(?:/|$)")
_TABLES = ("etc/crontab", "etc/anacrontab")
_TABLE_FOLDERS = ("etc/cron.d", "var/spool/cron/crontabs", "var/spool/cron")
#: Folders whose scripts root runs by itself, and single ones.
_SCRIPTS = (
    "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly",
    "etc/profile.d", "etc/update-motd.d", "etc/NetworkManager/dispatcher.d", "etc/init.d",
    "etc/X11/Xsession.d", "etc/systemd/system-generators", "etc/networkd-dispatcher",
    "etc/apt/apt.conf.d", "etc/udev/rules.d", "etc/pam.d", "etc/modules-load.d",
)  # fmt: skip
_SINGLE = (
    "etc/rc.local", "etc/profile", "etc/bash.bashrc", "etc/bashrc", "etc/zsh/zshrc",
    "etc/zsh/zshenv", "etc/zshrc", "etc/environment",
)  # fmt: skip
SHELL_FILES = (
    ".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zshenv",
    ".zprofile", ".zlogin", ".xprofile", ".xsession", ".xinitrc", ".config/fish/config.fish",
)  # fmt: skip
#: In these a script is run as it is; in the others a line of a setting may run one.
_RUN_WHOLE = re.compile(
    r"/etc/(?:cron\.|update-motd|NetworkManager|init\.d|networkd|systemd|rc\.local)"
)
#: Folders that every program may write to and that nobody looks into.
TEMPORARY = re.compile(r"^(?:/tmp|/var/tmp|/dev/shm|/run/user/\d+|/run/shm)/")
#: Lines that hide what they do, fetch and run, or give a shell away.
_RISKY = re.compile(
    r"\b(?:curl|wget|fetch)\b[^#\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:ba|z|da)?sh\b\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b"
    r"|\bbase64\s+(?:-d|-D|--decode)\b|\bxxd\s+-r\b|\bopenssl\s+enc\b[^#\n]{0,80}\s-d\b"
    r"|/dev/(?:tcp|udp)/|\b(?:ba|z|da)?sh\s+-i\b[^#\n]{0,40}>"
    r"|\bn(?:c|cat|etcat)\b[^#\n]{0,80}\s-(?:e|c)\s|\bsocat\b[^#\n]{0,120}\bexec:"
    r"|\b(?:python[\d.]*|perl|ruby|php)\s+-(?:c|e|r)\b[^#\n]{0,300}(?:socket|b64decode|fsockopen|exec\()"
    r"|\bLD_PRELOAD\s*=|\balias\s+(?:sudo|su|ssh|passwd)\s*="
    r"|(?:[;&|]\s*|\b(?:ba|z|da)?sh\s+|\b(?:exec|source|sudo|nohup|setsid|python[\d.]*|perl)\s+)"
    r"(?:/tmp|/var/tmp|/dev/shm|/run/shm)/[\w./-]+",
    re.IGNORECASE,
)
#: A line that begins with a program or script in such a folder.
_BEGINS_THERE = re.compile(r"(?:\.\s+)?(?:/tmp|/var/tmp|/dev/shm|/run/shm)/[\w./-]+")
_KEY_KIND = re.compile(r"(?:sk-)?(?:ssh|ecdsa)-[\w@.-]+")
_OPTIONS = re.compile(r"^[@+!:|-]+")
#: When a job of cron runs: ``@daily``, or five fields.
_TIMES = re.compile(r"[\w*/,\-]+")


@dataclass
class Tree:
    """The files below ``root`` (``/`` but in tests). ``packages``: whether a file came with one."""

    root: Path = Path("/")
    packaged: Callable[[str], bool] = lambda _path: False
    not_read: dict[str, str] = field(default_factory=dict)

    def text(self, path: str, *, theirs: bool = False) -> str | None:
        """The text of a plain file, as :meth:`data` reads it."""
        data = self.data(path, theirs=theirs)
        return data.decode("utf-8", "replace") if data is not None else None

    def data(self, path: str, *, theirs: bool = False) -> bytes | None:
        """What is in a plain file. ``theirs``: it lies in somebody's home folder, so no link on
        the way is followed."""
        try:
            with self._opened(path, theirs) as fd:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    return None
                if info.st_size > MAX_FILE:
                    self.not_read[path] = "too large"
                    return None
                return os.read(fd, MAX_FILE)
        except PermissionError:
            self.not_read[path] = "needs root"
        except PathError:
            return None
        except OSActionError as error:  # a link in somebody's home folder, or no right to look
            self.not_read[path] = "needs root" if "ermission" in str(error) else str(error)
        except (OSError, ValueError):
            return None
        return None

    @contextlib.contextmanager
    def _opened(self, path: str, theirs: bool) -> Iterator[int]:
        extra = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        extra |= getattr(os, "O_BINARY", 0)
        if theirs and os.name == "posix":
            from prohori.endpoint.os.linux import parent_folder

            with parent_folder(str(self.root / path.lstrip("/"))) as (folder, name):
                flags = os.O_RDONLY | extra | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(name, flags, dir_fd=folder)
        else:
            fd = os.open(self.root / path.lstrip("/"), os.O_RDONLY | extra)
        try:
            yield fd
        finally:
            os.close(fd)

    def names(self, folder: str) -> list[str]:
        """The files in a folder, as full paths."""
        try:
            found = sorted(os.listdir(self.root / folder.lstrip("/")))[:MAX_FILES]
        except PermissionError:
            self.not_read["/" + folder.strip("/")] = "needs root"
            return []
        except OSError:
            return []
        return [f"/{folder.strip('/')}/{name}" for name in found if name != ".placeholder"]

    def changeable(self, path: str) -> bool:
        """Whether somebody other than root may change the file or a folder above it."""
        at = path
        while at not in ("", "/"):
            try:
                info = os.stat(self.root / at.lstrip("/"))
            except OSError:
                return False
            sticky = stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
            if info.st_uid != 0 or (info.st_mode & stat.S_IWOTH and not sticky):
                return True
            at = at.rpartition("/")[0]
        return False


@dataclass(frozen=True)
class Account:
    name: str
    number: int
    home: str
    shell: str

    @property
    def has_shell(self) -> bool:
        return self.number != 65534 and not _NO_SHELL.search(self.shell)

    @property
    def person(self) -> bool:
        """Not one that a package made for its own program, some of which have a shell too."""
        return self.number >= FIRST_USER or self.number == 0


def accounts(text: str) -> list[Account]:
    found = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2].isdigit():
            found.append(Account(parts[0], int(parts[2]), parts[5], parts[6].strip()))
    return found


def read(tree: Tree) -> Places:
    """Everything, as the service and ``prohori check-pc`` want it."""
    known = tree.text("/etc/passwd")
    if not known:
        msg = "/etc/passwd could not be read"
        raise OSActionError(msg)  # else everything would look new at the next look
    shells = [a for a in accounts(known) if a.has_shell]
    places = Places(remote_desktop=None, not_read=tree.not_read)
    found: list[Autostart] = [
        *_units(tree),
        *_cron(tree),
        *_scripts(tree),
        *_preloaded(tree),
    ]
    for account in shells:
        # Everybody has a share, so that one with very many entries does not hide the others'.
        found += itertools.islice(_of_a_person(tree, account), MAX_OF_A_PERSON)
    places.autostarts = found
    places.admins = _administrators(tree)
    places.accounts = [
        Autostart(Place.ACCOUNT, a.name, f"number {a.number}, {a.shell}", "/etc/passwd")
        for a in shells
        if a.person
    ]
    return places


# ---------------------------------------------------------------------- judging


def oddity(tree: Tree) -> Callable[[Autostart], Oddity | None]:
    """Why an entry of this PC is worth a look, if it is."""

    def judge(entry: Autostart) -> Oddity | None:
        if entry.place is Place.KEY:
            return Oddity.KEY
        if entry.place is Place.PRELOAD:
            return Oddity.INJECTED
        program = program_of(entry.command)
        if TEMPORARY.match(program):
            return Oddity.TEMPORARY
        if risky(entry.command):
            return Oddity.HIDDEN
        roots = entry.place in {Place.UNIT, Place.CRON, Place.SCRIPT} and not entry.trigger
        if roots and program.startswith("/") and tree.changeable(program):
            return Oddity.CHANGEABLE
        return None

    return judge


def risky(line: str) -> bool:
    return _RISKY.search(line) is not None or _BEGINS_THERE.match(line) is not None


def program_of(command: str) -> str:
    """The program of a command line, past what stands before it."""
    for word in command.split():
        bare = word.strip("\"'")
        if "=" in bare.split("/")[0] or bare in ("env", "/usr/bin/env", "exec", "nice", "sudo"):
            continue
        return bare
    return ""


# ---------------------------------------------------------------------- systemd


def _setting(text: str, name: str) -> list[str]:
    joined = re.sub(r"\\\r?\n[ \t]*", " ", text)
    values = re.findall(rf"(?m)^[ \t]*{name}[ \t]*=(.*)$", joined)
    return [v.strip() for v in values if v.strip()]


def _command_of(text: str) -> str:
    """What a unit starts: its programs, or for a timer what it wakes and when."""
    starts = [
        _OPTIONS.sub("", value)
        for name in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload")
        for value in _setting(text, name)
    ]
    if starts:
        return "; ".join(starts)
    when = [
        f"{n}={v}"
        for n in ("OnCalendar", "OnBootSec", "OnUnitActiveSec")
        for v in _setting(text, n)
    ]
    return " ".join(when)


def _units(tree: Tree) -> Iterator[Autostart]:
    for folder in _UNITS:
        paths = tree.names(folder)
        if folder == _PACKAGE_UNITS and not any(tree.packaged(path) for path in paths):
            continue  # this distribution does not tell what belongs to a package
        for path in paths:
            name = path.rpartition("/")[2]
            if re.search(r"\.(?:service|timer|socket|path)$", name):
                if tree.packaged(path) or _is_alias(tree, path):
                    continue
                command = _command_of(tree.text(path) or "")
                if command:
                    yield Autostart(Place.UNIT, name, command, path)
            elif name.endswith(".d"):
                for part in tree.names(path):
                    command = _command_of(tree.text(part) or "")
                    if part.endswith(".conf") and command:
                        yield Autostart(Place.UNIT, f"{name[:-2]}, changed", command, part)


def _is_alias(tree: Tree, path: str) -> bool:
    """Another name for a unit, or one that is masked. A link to anywhere else is none."""
    try:
        target = str((tree.root / path.lstrip("/")).readlink())
    except OSError:
        return False
    return "/" not in target or _OWN_UNITS.match(target) is not None


# ---------------------------------------------------------------------- cron and scripts


def item_line(path: str, line: str) -> str:
    """How one line of a file is named: ``/etc/crontab#0123456789ab``."""
    return f"{path}#{hashlib.sha256(line.strip().encode()).hexdigest()[:12]}"


def lines_of(text: str) -> Iterator[str]:
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            yield line


def _cron(tree: Tree) -> Iterator[Autostart]:
    tables = [f"/{t}" for t in _TABLES]
    tables += [p for folder in _TABLE_FOLDERS for p in tree.names(folder)]
    for path in dict.fromkeys(tables):
        if tree.packaged(path) and not odd_lines(tree.text(path) or ""):
            continue
        whose = path.rpartition("/")[2] if "/spool/" in path else ""
        for line in lines_of(tree.text(path) or ""):
            when, command = cron_job(line)
            if not command:
                continue  # a variable
            if not whose:  # these tables name the user before the command
                command = command.partition(" ")[2] or command
            if tree.packaged(path) and not risky(command):
                continue
            # A table of an ordinary user runs with that user's rights only.
            yield Autostart(
                Place.CRON,
                f"{whose or path}: {when}",
                command.strip(),
                item_line(path, line),
                trigger=whose if whose not in ("", "root") else "",
            )


def cron_job(line: str) -> tuple[str, str]:
    """When a line of cron's table runs, and what; empty for a line that is no job."""
    fields = 1 if line.startswith("@") else 5
    words = line.split(None, fields)
    times = words[:fields]
    known = line.startswith("@") or all(_TIMES.fullmatch(word) for word in times)
    if len(words) <= fields or not known:
        return "", ""
    return " ".join(times), words[fields]


def odd_lines(text: str) -> list[str]:
    return [line for line in lines_of(text) if risky(line)]


def _scripts(tree: Tree) -> Iterator[Autostart]:
    files = [f"/{f}" for f in _SINGLE]
    files += [p for folder in _SCRIPTS for p in tree.names(folder)]
    for path in files:
        text = tree.text(path)
        if text is None:
            continue
        odd = odd_lines(text)
        for line in odd:
            yield Autostart(Place.SCRIPT, path, line, item_line(path, line))
        if not odd and _RUN_WHOLE.match(path) and not tree.packaged(path):
            digest = hashlib.sha256(text.encode()).hexdigest()[:12]
            yield Autostart(Place.SCRIPT, path, f"{path} ({digest})", path)


def _preloaded(tree: Tree) -> Iterator[Autostart]:
    path = "/etc/ld.so.preload"
    for line in lines_of(tree.text(path) or ""):
        yield Autostart(Place.PRELOAD, line[:200], line, item_line(path, line))


# ---------------------------------------------------------------------- each person


def _of_a_person(tree: Tree, account: Account) -> Iterable[Autostart]:
    home = account.home.rstrip("/")
    if not home.startswith("/"):
        return
    if not (tree.root / home.lstrip("/")).is_dir():
        tree.not_read[home] = "not there"  # an encrypted home of somebody who is not signed in
        return
    for name in SHELL_FILES:
        path = f"{home}/{name}"
        for line in odd_lines(tree.text(path, theirs=True) or ""):
            yield Autostart(Place.SHELL, path, line, item_line(path, line), trigger=account.name)
    for name in ("authorized_keys", "authorized_keys2"):
        path = f"{home}/.ssh/{name}"
        for line in lines_of(tree.text(path, theirs=True) or ""):
            yield Autostart(
                Place.KEY, f"{account.name}: {key_name(line)}", line, item_line(path, line)
            )
    for path in tree.names(f"{home}/.config/autostart"):
        command = " ".join(_setting(tree.text(path, theirs=True) or "", "Exec"))
        if path.endswith(".desktop") and command:
            yield Autostart(Place.DESKTOP, path.rpartition("/")[2], command, path, account.name)
    for path in tree.names(f"{home}/.config/systemd/user"):
        command = _command_of(tree.text(path, theirs=True) or "")
        if command and re.search(r"\.(?:service|timer|socket|path)$", path):
            yield Autostart(Place.UNIT, path.rpartition("/")[2], command, path, account.name)


def key_name(line: str) -> str:
    """The kind and the comment of a key, never the key: ``ssh-ed25519 AAAA... me@pc``."""
    words = line.split()
    at = next((n for n, word in enumerate(words) if _KEY_KIND.fullmatch(word)), None)
    if at is None or at + 1 >= len(words):
        return "a key"
    mark = hashlib.sha256(words[at + 1].encode()).hexdigest()[:8]
    return f"{words[at]} {mark} {' '.join(words[at + 2 :])[:80]}".strip()


def _administrators(tree: Tree) -> list[Autostart]:
    """Everybody who may become root: number 0, and members of groups that lead there."""
    found: dict[str, str] = {}
    known = accounts(tree.text("/etc/passwd") or "")
    first: dict[str, str] = {}
    for line in (tree.text("/etc/group") or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] in _FULL:
            first[parts[2]] = parts[0]
            for name in filter(None, parts[3].strip().split(",")):
                found.setdefault(name, f"group {parts[0]}")
    for account in known:
        if account.number == 0:
            found[account.name] = "number 0, which is root"
    return [Autostart(Place.ADMIN, name, why) for name, why in sorted(found.items())]
