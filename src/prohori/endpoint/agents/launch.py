# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""How an MCP server is started: which package it fetches, and whether that is pinned (step 51a).

``npx -y some-server`` downloads the newest ``some-server`` from npm every time it starts, so
whoever publishes the next version runs code on this PC the next time the agent starts, with
no prompt. A pinned version (``some-server@1.4.2``) only changes when the user changes it. The
same holds for ``uvx``, ``pipx run``, ``pnpm dlx``, ``bunx`` and ``yarn dlx``. A package taken
from a web address or a git repository rather than a registry is reported as an unknown source.
"""

import ntpath
import re
from dataclasses import dataclass

from prohori.endpoint.agents import secrets
from prohori.endpoint.guard import dlp

#: Runners that fetch an npm package, as (program, words after it).
_NPM_RUNNERS = {
    ("npx", ()),
    ("pnpx", ()),
    ("bunx", ()),
    ("pnpm", ("dlx",)),
    ("yarn", ("dlx",)),
    ("bun", ("x",)),
    ("npm", ("exec",)),
}
#: Runners that fetch a Python package.
_PY_RUNNERS = {("uvx", ()), ("uv", ("tool", "run")), ("pipx", ("run",))}
#: Their options that take a value (the value is not the package).
_VALUE_OPTIONS = frozenset(
    {
        "-p",
        "--package",
        "--from",
        "--with",
        "--python",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--spec",
        "-c",
        "--call",
        "--registry",
        "--cache",
        "--userconfig",
    }
)
#: Options whose value is the package to fetch.
_PACKAGE_OPTIONS = frozenset({"-p", "--package", "--from", "--spec"})

_EXACT_NPM = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_EXACT_PY = re.compile(r"^(?:==|@)\s*[0-9][0-9A-Za-z.!+-]*$")
_REMOTE = re.compile(r"^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?://|ssh://)", re.I)
_SHELLS = frozenset({"cmd", "powershell", "pwsh", "sh", "bash"})
#: The user name and password part of a web address (``https://user:token@host``).
#: (Up to the last ``@`` before a space: a password may hold a ``/``, so more may go than
#: needed, never less.)
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{0,20}://)[^@\s]{1,200}@")


@dataclass(frozen=True)
class Package:
    #: ``npm`` or ``python``.
    registry: str
    #: The package as written (``@scope/name@1.2.3``, ``name==1.0``).
    spec: str
    pinned: bool
    #: From a web address or a git repository, not a registry.
    remote: bool


def program_name(command: str) -> str:
    """``C:\\nodejs\\npx.cmd`` -> ``npx``."""
    base = ntpath.basename(command.replace("/", "\\")).casefold()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def _unshell(command: str, args: list[str]) -> tuple[str, list[str]]:
    """``cmd /c npx -y pkg`` -> (``npx``, [``-y``, ``pkg``])."""
    name = program_name(command)
    if name in _SHELLS and args:
        rest = list(args)
        while rest and rest[0].casefold() in {"/c", "/k", "/s", "-c", "-command", "-noprofile"}:
            rest.pop(0)
        if len(rest) == 1 and " " in rest[0]:
            rest = rest[0].split()
        if rest:
            return program_name(rest[0]), rest[1:]
    return name, list(args)


def _runner(name: str, args: list[str]) -> tuple[str, list[str]] | None:
    for registry, runners in (("npm", _NPM_RUNNERS), ("python", _PY_RUNNERS)):
        for program, words in runners:
            if name == program and [a.casefold() for a in args[: len(words)]] == list(words):
                return registry, args[len(words) :]
    return None


def _spec(args: list[str]) -> str:
    """The package an npx-like command fetches: a ``--package`` value, or the first word."""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return args[i + 1] if i + 1 < len(args) else ""
        option, has_value, value = arg.partition("=")
        if option in _PACKAGE_OPTIONS:
            return value if has_value else (args[i + 1] if i + 1 < len(args) else "")
        if arg.startswith("-"):
            i += 2 if option in _VALUE_OPTIONS and not has_value else 1
            continue
        return arg
    return ""


def _local(spec: str) -> bool:
    """A folder or a file on this PC (``./server``, ``C:\\tools\\x.tgz``), not fetched."""
    if spec.startswith((".", "/", "\\", "~", "file:")) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return True
    return spec.endswith((".tgz", ".tar.gz", ".whl")) and not _REMOTE.match(spec)


def _npm_pinned(spec: str) -> bool:
    at = spec.rfind("@")
    return at > 0 and bool(_EXACT_NPM.match(spec[at + 1 :]))


def _python_pinned(spec: str) -> bool:
    match = re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*(.*)$", spec)
    return bool(match and _EXACT_PY.match(match.group(1).strip()))


def package(command: str, args: list[str]) -> Package | None:
    """The package an MCP server's command fetches, or ``None`` (a local program)."""
    name, rest = _unshell(command, args)
    found = _runner(name, rest)
    if found is None:
        return None
    registry, rest = found
    spec = _spec(rest)
    if not spec or _local(spec):
        return None
    if _REMOTE.match(spec) or (registry == "npm" and "/" in spec and not spec.startswith("@")):
        return Package(registry, clean(spec), pinned=False, remote=True)  # a URL, or user/repo
    pinned = _npm_pinned(spec) if registry == "npm" else _python_pinned(spec)
    return Package(registry, clean(spec), pinned=pinned, remote=False)


def clean(text: str) -> str:
    """``text`` with secrets and the password part of web addresses redacted."""
    return dlp.redact(_USERINFO.sub(r"\1[REDACTED]@", text))


def shown(command: str, args: list[str], limit: int = 200) -> str:
    """The command line to show: any secret in it redacted, never printed."""
    flagged: set[int] = set()
    for found in secrets.find(args):
        place = found.where[1 : found.where.find("]")]
        if place.isdigit():
            flagged.add(int(place))
    words = [command]
    hide_next = False
    for index, arg in enumerate(args):
        option, has_value, _value = arg.partition("=")
        stripped = _USERINFO.sub(r"\1[REDACTED]@", arg)
        if index in flagged and stripped != arg and not secrets.find([stripped]) and not hide_next:
            words.append(stripped)  # only the password part of a web address
        elif hide_next or (index in flagged and not has_value):
            words.append("[REDACTED]")
        elif has_value and (
            index in flagged or secrets.SECRET_OPTION.match(option) or secrets.secret_name(option)
        ):
            words.append(f"{option}=[REDACTED]")
        else:
            words.append(arg)
        hide_next = not has_value and bool(secrets.SECRET_OPTION.match(arg))
    line = clean(" ".join(words))
    return line if len(line) <= limit else line[: limit - 1] + "…"
