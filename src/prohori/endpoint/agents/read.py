# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Read an agent's configuration file without trusting it (step 51a).

Only reads. A file is read when it is a plain file of at most :data:`MAX_BYTES`; a link, a
junction or another reparse point is not followed. Each format has its own parser, and what is
not understood is reported as not checked, with the reason, rather than guessed:

- ``json``: strict JSON (Claude Code, Claude Desktop, Cursor and Windsurf MCP files).
- ``jsonc``: JSON with ``//`` and ``/* */`` comments and trailing commas (VS Code and its forks,
  Gemini CLI).
- ``toml``: Codex CLI. ``yaml``: Aider, Continue.
"""

# ruff: noqa: PTH116, PTH123
import json
import os
import stat
import tomllib
from dataclasses import dataclass
from typing import Any

import yaml

#: Larger files are not read (configuration files are a few kilobytes).
MAX_BYTES = 4 * 1024 * 1024

FORMATS = ("json", "jsonc", "toml", "yaml")


class Unreadable(Exception):  # noqa: N818 - a reason, shown to the user
    """Why a file could not be checked."""


@dataclass(frozen=True)
class Parsed:
    data: Any
    text: str


def is_link(path: str) -> bool:
    """A symbolic link, a junction or another reparse point."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_text(path: str) -> str:
    """The text of a plain file; raises :class:`Unreadable` (or ``FileNotFoundError``)."""
    if is_link(path):
        raise Unreadable("a link (not followed)")
    try:
        info = os.stat(path)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise Unreadable(f"cannot be read: {error.strerror or error}") from None
    if not stat.S_ISREG(info.st_mode):
        raise Unreadable("not a plain file")
    if info.st_size > MAX_BYTES:
        raise Unreadable(f"larger than {MAX_BYTES // (1024 * 1024)} MB")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise Unreadable(f"cannot be read: {error.strerror or error}") from None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Unreadable("not UTF-8 text") from None


def strip_jsonc(text: str) -> str:
    """``text`` without ``//`` and ``/* */`` comments or trailing commas, strings untouched.

    Positions are kept (comments become spaces), so a JSON error still points at the right
    line and column.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if char == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(c if c == "\n" else " " for c in text[i:j]))
            i = j
        else:
            out.append(char)
            i += 1
    return _drop_trailing_commas("".join(out))


def _drop_trailing_commas(text: str) -> str:
    out = list(text)
    in_string = False
    i = 0
    while i < len(out):
        char = out[i]
        if in_string:
            if char == "\\":
                i += 2
                continue
            if char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == ",":
            j = i + 1
            while j < len(out) and out[j] in " \t\r\n":
                j += 1
            if j < len(out) and out[j] in "]}":
                out[i] = " "
        i += 1
    return "".join(out)


def parse(text: str, fmt: str) -> Any:  # noqa: ANN401 - a parsed document
    """``text`` parsed as ``fmt``; raises :class:`Unreadable` with what is wrong."""
    try:
        if fmt == "json":
            return json.loads(text)
        if fmt == "jsonc":
            return json.loads(strip_jsonc(text)) if text.strip() else {}
        if fmt == "toml":
            return tomllib.loads(text)
        if fmt == "yaml":
            loaded = yaml.safe_load(text)
            return {} if loaded is None else loaded
    except json.JSONDecodeError as error:
        raise Unreadable(f"not valid JSON: line {error.lineno}, column {error.colno}") from None
    except tomllib.TOMLDecodeError as error:
        raise Unreadable(f"not valid TOML: {str(error)[:120]}") from None
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f": line {mark.line + 1}" if mark is not None else ""
        raise Unreadable(f"not valid YAML{where}") from None
    except RecursionError:
        raise Unreadable("nested too deeply") from None
    msg = f"unknown format {fmt!r}"
    raise ValueError(msg)


def load(path: str, fmt: str) -> Parsed:
    """A file read and parsed; its top level must be a mapping.

    Raises ``FileNotFoundError`` when it is not there and :class:`Unreadable` otherwise.
    """
    text = read_text(path)
    data = parse(text, fmt)
    if not isinstance(data, dict):
        raise Unreadable("not the expected layout (the top level is not a set of settings)")
    return Parsed(data, text)
