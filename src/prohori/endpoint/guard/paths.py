# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Resolve the paths a command names, and say which protected area each one is in.

A path is resolved the way the shell would see it: ``~``, ``$HOME``, ``$env:USERPROFILE`` and
``%USERPROFILE%`` become the home folder, Git Bash's ``/c/...`` and WSL's ``/mnt/c/...`` become
``C:\\...``, a relative path is joined to the agent's working folder, ``..`` is collapsed, and on
Windows letter case is ignored. A path that depends on something only known when the command
runs (an unknown variable, a command substitution) does not resolve, and the guard treats it
as unknown rather than guessing.
"""

# The guard's paths stay strings: nothing may follow a link by itself (Path.resolve does).
# ruff: noqa: PTH100, PTH118, PTH120, PTH208

import glob
import ntpath
import os
import posixpath
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path

from prohori.endpoint.guard.shell import SUBSTITUTION
from prohori.endpoint.protected import KEY_PROTECTED_PATHS, SYSTEM_PROTECTED_PATHS

#: Single files with sign-in tokens, next to the key folders.
KEY_FILES = (
    "%USERPROFILE%\\.git-credentials",
    "%USERPROFILE%\\.netrc",
    "%USERPROFILE%\\_netrc",
    "%USERPROFILE%\\.npmrc",
    "%USERPROFILE%\\.pypirc",
    "%USERPROFILE%\\.config\\gh\\hosts.yml",
)
#: Files that run by themselves, at sign-in or whenever a terminal opens (step 89c). In every home
#: folder, since Git Bash and WSL read them on Windows too.
STARTUP_FILES = (
    "%USERPROFILE%\\.bashrc",
    "%USERPROFILE%\\.bash_profile",
    "%USERPROFILE%\\.bash_login",
    "%USERPROFILE%\\.profile",
    "%USERPROFILE%\\.zshrc",
    "%USERPROFILE%\\.zshenv",
    "%USERPROFILE%\\.zprofile",
    "%USERPROFILE%\\.zlogin",
    "%USERPROFILE%\\.xprofile",
    "%USERPROFILE%\\.xsession",
    "%USERPROFILE%\\.config\\fish\\config.fish",
    "%USERPROFILE%\\.config\\fish\\conf.d",
    "%USERPROFILE%\\.config\\autostart",
    "%USERPROFILE%\\.config\\systemd\\user",
    "%USERPROFILE%\\.config\\environment.d",
    "%USERPROFILE%\\Library\\LaunchAgents",
    "%USERPROFILE%\\Documents\\PowerShell\\profile.ps1",
    "%USERPROFILE%\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1",
    "%USERPROFILE%\\Documents\\WindowsPowerShell\\profile.ps1",
    "%USERPROFILE%\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1",
    "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
)
#: Browser profiles: saved passwords and sign-in cookies.
BROWSER_PROFILES = (
    "%LOCALAPPDATA%\\Google\\Chrome\\User Data",
    "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data",
    "%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data",
    "%APPDATA%\\Mozilla\\Firefox\\Profiles",
)

#: The folder at the top of another drive where deletes from that drive are staged.
STAGING_FOLDER = ".prohori-staging"

#: Folders of the operating system on Linux and macOS.
POSIX_SYSTEM_PATHS = ("/etc", "/usr", "/bin", "/sbin", "/boot", "/lib", "/lib64", "/System")

#: Defaults when a variable is not set (tests, unusual sessions).
_WINDOWS_DEFAULTS = {
    "systemroot": "C:\\Windows",
    "windir": "C:\\Windows",
    "programfiles": "C:\\Program Files",
    "programfiles(x86)": "C:\\Program Files (x86)",
    "programdata": "C:\\ProgramData",
}

_VARIABLE = re.compile(
    r"\$\{env:(?P<a>[A-Za-z0-9_()]+)\}|\$env:(?P<b>[A-Za-z0-9_]+)|\$\{(?P<c>[A-Za-z0-9_]+)\}"
    r"|\$(?P<d>[A-Za-z_][A-Za-z0-9_]*)|%(?P<e>[A-Za-z0-9_()]+)%",
    re.IGNORECASE,
)
_GLOB = re.compile(r"[*?\[]")
#: A character that stands for itself in a pattern, as :func:`glob.escape` writes it.
_ESCAPED = re.compile(r"\[([*?\[])\]")
_NULL_DEVICES = frozenset(
    {"/dev/null", "nul", "nul:", "$null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
)


class Area(StrEnum):
    """Kinds of protected place, each with its own verdicts (see ``decide``)."""

    SYSTEM = "system"
    KEYS = "keys"
    GIT = "git"
    EXTRA = "policy"
    WIRING = "guard wiring"
    STARTUP = "start-up"


#: Places outside the project folder an agent's work normally writes to (step 53b): package
#: caches and the agents' own folders. The temporary folders are added from the environment.
OUTSIDE_ALLOWED = (
    "%USERPROFILE%\\.cache",
    "%USERPROFILE%\\.npm",
    "%APPDATA%\\npm",
    "%APPDATA%\\npm-cache",
    "%LOCALAPPDATA%\\npm-cache",
    "%LOCALAPPDATA%\\pip",
    "%LOCALAPPDATA%\\uv",
    "%LOCALAPPDATA%\\pnpm",
    "%LOCALAPPDATA%\\Yarn",
    "%USERPROFILE%\\.cargo",
    "%USERPROFILE%\\.rustup",
    "%USERPROFILE%\\go",
    "%USERPROFILE%\\.m2",
    "%USERPROFILE%\\.gradle",
    "%USERPROFILE%\\.nuget",
    "%USERPROFILE%\\.bun",
    "%USERPROFILE%\\.claude",
    "%USERPROFILE%\\.cursor",
    "%USERPROFILE%\\.gemini",
    "%USERPROFILE%\\.codex",
    "%USERPROFILE%\\.cline",
)


@dataclass(frozen=True)
class Environment:
    """What the guard knows about where a command runs."""

    cwd: str
    home: str
    variables: Mapping[str, str] = field(default_factory=dict)
    windows: bool = True
    #: The policy's ``protected_paths``, as written there.
    extra_protected: tuple[str, ...] = ()
    #: False after a ``cd`` to a folder only known when the command runs: relative paths are
    #: then unknown too.
    cwd_known: bool = True
    #: ``cwd`` where a wildcard led to it, to be matched; empty: a name, whatever it holds.
    cwd_pattern: str = ""
    #: The agent's project folder (step 53b); empty: no boundary.
    project: str = ""
    #: ``ask`` or ``deny`` for a write or delete outside the project folder (``off``: none).
    boundary: str = "ask"
    #: The policy's ``guard.boundary.allow_paths``: more places outside the project allowed.
    boundary_allow: tuple[str, ...] = ()

    @classmethod
    def from_os(
        cls,
        cwd: str | None = None,
        extra_protected: tuple[str, ...] = (),
        *,
        project: str = "",
        boundary: str = "ask",
        boundary_allow: tuple[str, ...] = (),
    ) -> "Environment":
        windows = sys.platform == "win32"
        home = os.environ.get("USERPROFILE" if windows else "HOME") or str(Path.home())
        return cls(
            cwd=cwd or str(Path.cwd()),
            home=home,
            variables=dict(os.environ),
            windows=windows,
            extra_protected=extra_protected,
            project=project,
            boundary=boundary,
            boundary_allow=boundary_allow,
        )

    def variable(self, name: str) -> str | None:
        lower = name.lower()
        if lower in ("home", "userprofile"):
            return self.home
        if lower == "pwd":
            return self.cwd
        for key, value in self.variables.items():
            if (key.lower() == lower) if self.windows else (key == name):
                return value
        return _WINDOWS_DEFAULTS.get(lower) if self.windows else None

    # ---------------------------------------------------------------- resolving

    def resolve(self, text: str, *, base: str | None = None) -> str | None:
        """The canonical absolute form of ``text``, or ``None`` when it is not known in advance."""
        path = text.strip()
        if not path or SUBSTITUTION in path or path.lower() in _NULL_DEVICES:
            return None
        path = re.sub(r"^(?:Microsoft\.PowerShell\.Core\\)?FileSystem::", "", path, flags=re.I)
        if re.match(r"^[A-Za-z]{2,}:", path):
            return None  # a PowerShell drive other than a disk: HKLM:, Env:, Cert:
        if path == "~" or path.startswith(("~/", "~\\")):
            path = self.home + path[1:]
        expanded = self._expand(path)
        if expanded is None:
            return None
        return self._normalise(expanded, base or self.cwd)

    def _expand(self, path: str) -> str | None:
        unknown = False

        def value(match: re.Match[str]) -> str:
            nonlocal unknown
            name = next(g for g in match.groups() if g)
            found = self.variable(name)
            if found is None:
                unknown = True
                return ""
            return found

        expanded = _VARIABLE.sub(value, path)
        if unknown or "$" in expanded:
            return None
        return expanded

    def _normalise(self, path: str, base: str) -> str | None:
        if not self.cwd_known and base == self.cwd and not _absolute(path):
            return None
        if not self.windows:
            return posixpath.normpath(posixpath.join(base, path))
        path = path.replace("/", "\\")
        if path.startswith(("\\\\?\\UNC\\", "\\\\?\\unc\\")):
            path = "\\\\" + path[8:]
        elif path.startswith(("\\\\?\\", "\\\\.\\")):
            path = path[4:]
        # Git Bash (/c/...) and WSL (/mnt/c/...) spellings of a drive.
        drive = re.match(r"^\\(?:mnt\\)?([A-Za-z])(\\|$)", path)
        if drive:
            path = f"{drive.group(1)}:\\{path[drive.end() :]}"
        if not ntpath.isabs(path) and not path.startswith("\\"):
            path = ntpath.join(base.replace("/", "\\"), path)
        path = ntpath.normpath(path).lower()
        return path if re.fullmatch(r"[a-z]:\\|\\", path) else path.rstrip("\\")

    # ---------------------------------------------------------------- areas

    def sep(self) -> str:
        return "\\" if self.windows else "/"

    def _template(self, template: str) -> str | None:
        """A protected path from its ``%VARIABLE%`` form, resolved; ``None`` if unknown."""
        text = template
        if not self.windows:
            text = text.replace("%USERPROFILE%", self.home).replace("\\", "/")
        return self.resolve(text, base=self.home)

    def system_paths(self) -> list[str]:
        """Windows (or the system folders elsewhere), Program Files and Prohori's data."""
        templates = SYSTEM_PROTECTED_PATHS if self.windows else POSIX_SYSTEM_PATHS
        found = [p for p in map(self._template, templates) if p]
        return [*found, self.prohori_user_path()]

    def prohori_user_path(self) -> str:
        """Prohori's own folder in the home folder (``~/.prohori``): the guard's state and staged
        deletes."""
        if self.windows:
            return self._normalise(ntpath.join(self.home, ".prohori"), self.home) or self.home
        return posixpath.normpath(posixpath.join(self.home, ".prohori"))

    def key_paths(self) -> list[str]:
        return [
            p for p in map(self._template, KEY_PROTECTED_PATHS + KEY_FILES + BROWSER_PROFILES) if p
        ]

    def startup_paths(self) -> list[str]:
        return [p for p in map(self._template, STARTUP_FILES) if p]

    def extra_paths(self) -> list[str]:
        return [p for p in map(self._template, self.extra_protected) if p]

    def home_path(self) -> str:
        return self._normalise(self.home, self.home) or self.home

    def cwd_path(self) -> str:
        return self._normalise(self.cwd, self.home) or self.cwd

    def change_directory(self, target: str | None, wild: bool = False) -> "Environment":
        """The environment after ``cd target``; ``None`` (unknown target) makes the cwd unknown."""
        if target is None:
            return replace(self, cwd_known=False)
        path = self.resolve(target)
        if path is None:
            return replace(self, cwd_known=False)
        pattern = path if wild or self.cwd_pattern else ""
        return replace(self, cwd=path, cwd_known=True, cwd_pattern=pattern)

    def at(self, folder: str, known: bool, pattern: str = "") -> "Environment":
        """The environment a path of a command line is read in (``PathOp.folder``)."""
        if not folder and known:
            return self
        return replace(self, cwd=folder or self.cwd, cwd_known=known, cwd_pattern=pattern)

    def pattern(self, text: str) -> str | None:
        """:meth:`resolve` for a pattern: what the folder and the home folder bring to it is a
        name, so ``app/[id]`` as the working folder matches nothing else."""
        if not (_GLOB.search(self.cwd) or _GLOB.search(self.home)):
            return self.resolve(text)
        cwd = self.cwd_pattern or glob.escape(self.cwd)
        return replace(self, cwd=cwd, home=glob.escape(self.home)).resolve(text)

    def temp_paths(self) -> list[str]:
        """The user's temporary folders (``TEMP``, ``TMP``, ``TMPDIR``)."""
        found = [self.variable(n) for n in ("TEMP", "TMP", "TMPDIR")]
        paths = [self.resolve(p) for p in found if p]
        return [p for p in paths if p]

    def project_path(self) -> str | None:
        """The project folder, resolved; ``None`` when there is no boundary."""
        if not self.project or self.boundary == "off":
            return None
        return self._normalise(self.project, self.home)

    def outside_project(self, path: str) -> str | None:
        """The project folder when ``path`` is outside it and outside the places an agent's
        work normally writes to (temporary folders, package caches, the agents' own folders,
        the policy's ``allow_paths``); otherwise ``None``."""
        project = self.project_path()
        if project is None or self.under(path, project):
            return None
        templates = OUTSIDE_ALLOWED if self.windows else _posix_templates(OUTSIDE_ALLOWED)
        allowed = [*self.temp_paths(), *map(self._template, templates)]
        allowed += [self.resolve(p, base=self.home) for p in self.boundary_allow]
        # /tmp and /var/tmp: Git Bash's (on Windows, the user's TEMP) or the system's. Only
        # compared with, never written to.
        sep = self.sep()
        allowed += [sep + sep.join(parts) for parts in _SHARED_TEMP]
        if any(folder and self.under(path, folder) for folder in allowed):
            return None
        return project

    def under(self, path: str, folder: str) -> bool:
        """Whether ``path`` is ``folder`` or inside it."""
        sep = self.sep()
        return path == folder or path.startswith(folder.rstrip(sep) + sep)

    def areas(self, path: str) -> list[tuple[Area, str]]:
        """Each protected area ``path`` is in, with the protected folder or file."""
        found: list[tuple[Area, str]] = []
        for area, folders in (
            (Area.SYSTEM, self.system_paths()),
            (Area.KEYS, self.key_paths()),
            (Area.EXTRA, self.extra_paths()),
            (Area.STARTUP, self.startup_paths()),
        ):
            found.extend((area, f) for f in folders if self.under(path, f))
        parts = path.split(self.sep())
        if STAGING_FOLDER in parts:
            found.append((Area.SYSTEM, self.sep().join(parts[: parts.index(STAGING_FOLDER) + 1])))
        if ".git" in parts:
            found.append((Area.GIT, self.sep().join(parts[: parts.index(".git") + 1])))
        if len(parts) >= 2 and parts[-2] == ".claude" and _is_settings(parts[-1]):
            found.append((Area.WIRING, path))
        if self.windows and parts[-1] == "managed-settings.json":
            found.append((Area.WIRING, path))
        if other_agent_hooks(parts):
            found.append((Area.WIRING, path))
        return found

    def holds_protected(self, path: str) -> str | None:
        """A protected folder (or the home folder) that ``path`` contains, if any."""
        for folder in [*self.system_paths(), *self.key_paths(), *self.extra_paths()]:
            if folder != path and self.under(folder, path):
                return folder
        home = self.home_path()
        return home if home != path and self.under(home, path) else None

    def is_root(self, path: str) -> bool:
        return path == "/" or bool(re.fullmatch(r"[a-z]:\\", path)) or path == "\\"

    def parent(self, path: str) -> str:
        return str((ntpath if self.windows else posixpath).dirname(path))


#: The shared temporary folders, as parts: ``/tmp`` and ``/var/tmp``.
_SHARED_TEMP = (("tmp",), ("var", "tmp"))


def _posix_templates(templates: tuple[str, ...]) -> tuple[str, ...]:
    """The home-folder entries of ``templates`` (``%APPDATA%`` and the like are Windows only)."""
    return tuple(t for t in templates if t.startswith("%USERPROFILE%"))


def _absolute(path: str) -> bool:
    """Rooted (``/x``, ``\\x``) or with a drive (``C:\\x``, ``C:/x``)."""
    return path.startswith(("/", "\\")) or bool(re.match(r"^[A-Za-z]:[\\/]", path))


#: Where other agents keep the hooks that run the guard (step 52a): Cursor's and Codex CLI's
#: ``hooks.json`` (user, project or system), Codex's ``config.toml`` (which can hold hooks too),
#: Gemini CLI's ``settings.json`` (user, project or ``/etc/gemini-cli``) and Cline's hook script.
_OTHER_AGENT_HOOKS = {
    "hooks.json": frozenset({".cursor", "cursor", ".codex", "codex"}),
    "config.toml": frozenset({".codex"}),
    "settings.json": frozenset({".gemini", "gemini-cli"}),
    "pretooluse": frozenset({"hooks"}),
    "pretooluse.ps1": frozenset({"hooks"}),
}


def other_agent_hooks(parts: list[str]) -> bool:
    """Whether a path (split into its parts) is another agent's hook settings or script."""
    if len(parts) < 2:
        return False
    folders = _OTHER_AGENT_HOOKS.get(parts[-1].lower())
    return folders is not None and parts[-2].lower() in folders


def _is_settings(name: str) -> bool:
    return name.startswith("settings") and name.endswith(".json")


class Wildcard(StrEnum):
    NONE = "none"
    #: Some names in a folder: ``*.tmp``, ``build-?``.
    SOME = "some"
    #: Every name in a folder: ``*``, ``*.*``, ``.*``, ``**``, or a wildcard above the last part.
    ALL = "all"


def glob_base(path: str, sep: str) -> tuple[str, Wildcard]:
    """The folder a wildcard path stays inside, and how much of it the wildcard covers."""
    parts = path.split(sep)
    for index, part in enumerate(parts):
        if has_wildcard(part):
            base = unescape(sep.join(parts[:index])) or sep
            if re.fullmatch(r"[a-z]:", base):
                base += sep
            last = index == len(parts) - 1
            whole = part in ("*", "*.*", ".*", "**") or not last
            return base, Wildcard.ALL if whole else Wildcard.SOME
    return unescape(path), Wildcard.NONE


def has_wildcard(pattern: str) -> bool:
    """Whether a pattern can match more than the one name written."""
    return _GLOB.search(_ESCAPED.sub("", pattern)) is not None


def unescape(pattern: str) -> str:
    """The name a pattern without wildcards stands for."""
    return _ESCAPED.sub(r"\1", pattern)


def real_folder(path: str) -> str:
    """The folder ``path`` is in, with every link and junction on the way followed."""
    return os.path.realpath(os.path.dirname(path))


def redirected(path: str, recorded: str) -> bool:
    """Whether writing to ``path`` now would reach another folder than ``recorded`` (its
    :func:`real_folder` when a copy was taken): a folder on the way became a link. Without a
    record, any link on the way counts."""
    then = recorded or os.path.abspath(os.path.dirname(path))
    return os.path.normcase(real_folder(path)) != os.path.normcase(then)


def native_path(path: str) -> str:
    """``path`` with the letter case it has on disk (the guard keeps paths in lower case on
    Windows); unchanged where it does not exist. Links are not followed."""
    if os.name != "nt":
        return path
    parts = os.path.normpath(path).split("\\")
    if not parts or not parts[0].endswith(":"):
        return path
    current = parts[0].upper() + "\\"
    for index, part in enumerate(parts[1:], start=1):
        if not part:
            continue
        try:
            names = os.listdir(current)
        except OSError:
            return os.path.join(current, *parts[index:])
        match = next((n for n in names if n.lower() == part.lower()), part)
        current = os.path.join(current, match)
    return current
