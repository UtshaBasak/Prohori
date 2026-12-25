# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Per-tool allow-lists for MCP calls (step 50b), from the installed policy's ``guard.mcp``.

Only administrators can change the policy file, so an agent cannot widen what a tool may reach.
A tool no rule names is not limited. For a tool with ``paths``, every argument that looks like
a path must be inside one of the folders: an absolute path, ``~``, a ``file:`` URL, or a
relative path with a separator or a leading ``.``, which is read from the server's working
folder (the proxy's). A bare file name is read from there too, and is not checked. Text with
spaces counts as a path only under an argument named for one (``path``, ``file``, ``dir``,
``source``, ``target``, ``uri`` and the like) or when it is a Windows path, since a file's
content often holds slashes. For a tool
with ``hosts``, every argument that is a URL must name one of the hosts (``*.example.com`` takes
its subdomains); a host name given on its own, without a scheme, is not checked. ``deny``
refuses the tool. Arguments are read whole, nested ones too, keys included.
"""

import ntpath
import os
import posixpath
import re
from collections.abc import Iterable, Iterator
from urllib.parse import unquote, urlsplit

from prohori.endpoint.guard.destinations import allowed as host_allowed
from prohori.endpoint.guard.destinations import host_of
from prohori.endpoint.guard.settings import McpRule

_URL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]{0,20}://")
_WINDOWS = re.compile(r"^(?:[a-zA-Z]:[\\/]|\\\\)")
#: At most this many argument strings are read per call.
MAX_STRINGS = 2000
MAX_DEPTH = 20


def rules_for(rules: Iterable[McpRule], server: str, tool: str) -> list[McpRule]:
    return [r for r in rules if r.server == server and r.tool in {tool, "*"}]


#: Argument names that hold a path or a place: their values are read as paths even with spaces.
PLACE_KEY = re.compile(r"(?i)path|file|dir|folder|source|src|dest|target|root|cwd|location|uri")


def _readable(value: object) -> bool:
    """Whether :func:`strings` gives every string: what it leaves out must not pass unseen."""
    waiting, seen = [(value, 0)], 0
    while waiting:
        item, depth = waiting.pop()
        seen += 1
        if depth > MAX_DEPTH or seen > 4 * MAX_STRINGS:
            return False
        if isinstance(item, dict):
            waiting.extend((part, depth + 1) for part in item.values())
        elif isinstance(item, list):
            waiting.extend((part, depth + 1) for part in item)
    return True


def strings(value: object, key: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """Each string in the arguments, with the name of the argument it is under."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for name, item in value.items():
            yield "", str(name)
            yield from strings(item, str(name), depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item, key, depth + 1)


def _path(text: str, cwd: str, place: bool = True) -> str | None:
    """``text`` as a normalised path if it looks like one, else ``None``. Unless ``place`` (an
    argument named for a path), text with spaces is taken for words, not a path, except a
    Windows path: a file's content often holds slashes."""
    if "\n" in text or len(text) > 4096:
        return None
    if not place and " " in text.strip() and not _WINDOWS.match(text):
        return None
    if text.lower().startswith("file:"):
        text = unquote(urlsplit(text).path)
        if re.match(r"^/[a-zA-Z]:[\\/]", text):
            text = text[1:]
    elif _URL.match(text):
        return None
    if _WINDOWS.match(text):
        return ntpath.normcase(ntpath.normpath(text)).replace("\\", "/")
    if text.startswith(("/", "~")):
        return posixpath.normpath(text)
    if text.startswith(".") or "/" in text or "\\" in text:
        if not (_WINDOWS.match(cwd) or cwd.startswith("/")):
            return None  # no working folder to read it from
        joined = cwd.rstrip("\\/") + "/" + text.replace("\\", "/")
        return _path(joined, cwd)
    return None


def _inside(path: str, folder: str, cwd: str) -> bool:
    if path.startswith("..") or "/../" in f"/{path}/":
        return False
    folder = (_path(folder, cwd) or folder).rstrip("/")
    return path == folder or path.startswith(folder + "/")


def refusal(
    rules: Iterable[McpRule], server: str, tool: str, arguments: object, cwd: str | None = None
) -> str | None:
    """Why the policy refuses this call, or ``None``; relative paths are read from ``cwd``
    (the server's working folder, which is the proxy's)."""
    cwd = cwd or os.getcwd()  # noqa: PTH109
    applying = rules_for(rules, server, tool)
    if not applying:
        return None
    if any(r.deny for r in applying):
        return f"the policy does not allow the MCP tool {tool!r} of {server!r}"
    if not _readable(arguments):
        return (
            f"the call to {tool!r} of {server!r} holds more than Prohori can check for the policy"
        )
    texts = list(strings(arguments))
    for rule in applying:
        if rule.paths is not None:
            for key, text in texts:
                path = _path(text, cwd, bool(PLACE_KEY.search(key)))
                if path is not None and not any(_inside(path, f, cwd) for f in rule.paths):
                    return f"{tool!r} of {server!r} may not reach {text[:200]!r} (policy paths)"
        if rule.hosts is not None:
            for _key, text in texts:
                if not _URL.match(text) or text.lower().startswith("file:"):
                    continue
                host = host_of(text.strip()) or ""
                if not host_allowed(host, rule.hosts):
                    return f"{tool!r} of {server!r} may not reach {host!r} (policy hosts)"
    return None
