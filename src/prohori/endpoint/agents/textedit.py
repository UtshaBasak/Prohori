# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Change one setting in a file's text and leave the rest as it is (step 89b, ADR-0175).

Settings files hold comments, and a file that is read and written again loses them. So the one
value is changed in the text itself, for JSON (also with comments), TOML and YAML.

The place is found by trying: every spot where the value stands under its name is a candidate, and
one counts only when the text with the change **reads as exactly the document that is wanted**. A
spot in a comment or in another section fails that test. If none passes, nothing is changed.
"""

import copy
import json
import re
from collections.abc import Iterator
from typing import Any

from prohori.endpoint.agents import read

#: No file of settings has a value in more places than this.
MAX_TRIES = 300
_BLANK = " \t"


class EditError(Exception):
    """The value cannot be changed in the text, in words for the user."""


def format_of(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".toml"):
        return "toml"
    return "yaml" if lower.endswith((".yml", ".yaml")) else "jsonc"


def value_at(text: str, fmt: str, pointer: list[Any]) -> Any:  # noqa: ANN401 - settings
    """The value under ``pointer``; :class:`EditError` when there is none."""
    node = _parse(text, fmt)
    for key in pointer:
        try:
            node = node[key]
        except (KeyError, IndexError, TypeError):
            raise EditError(f"{show(pointer)} is no longer there; run the check again") from None
    return node


def show(pointer: list[Any]) -> str:
    return ".".join(f"[{p}]" if isinstance(p, int) else str(p) for p in pointer) or "(file)"


def replace(text: str, fmt: str, pointer: list[Any], old: Any, new: Any) -> str:  # noqa: ANN401
    """``text`` with ``new`` in the place of the single value ``old``."""
    if value_at(text, fmt, pointer) != old:
        raise EditError(f"{show(pointer)} changed since it was checked; run the check again")
    wanted = _with(text, fmt, pointer, new)
    tries = (
        text[:start] + _written(new, fmt, text[start:end]) + text[end:]
        for start, end in _places(text, fmt, pointer, old)
    )
    return _first(tries, fmt, wanted, pointer)


def drop(text: str, fmt: str, pointer: list[Any], item: str) -> str:
    """``text`` without the entry ``item`` of the list under ``pointer``."""
    items = value_at(text, fmt, pointer)
    if not isinstance(items, list) or item not in items:
        raise EditError(f"{item!r} is no longer in {show(pointer)}; run the check again")
    rest = list(items)
    rest.remove(item)
    tries = (_cut(text, *place) for place in _places(text, fmt, [*pointer, 0], item))
    return _first(tries, fmt, _with(text, fmt, pointer, rest), pointer)


def insert(text: str, fmt: str, pointer: list[Any], item: str) -> str:
    """``text`` with ``item`` as the first entry of the list under ``pointer``."""
    items = value_at(text, fmt, pointer)
    if not isinstance(items, list):
        raise EditError(f"{show(pointer)} is no list any more")
    comma = "," if items else ""

    def tries() -> Iterator[str]:
        for found in re.finditer(r"\[([ \t]*(?:\r?\n[ \t]*)?)", text):
            if _named(text, found.start(), pointer[-1]):
                space = found.group(1)
                between = space if "\n" in space else " " if comma else ""
                start = found.end() if "\n" in space else found.start() + 1
                yield text[:start] + json.dumps(item) + comma + between + text[start:]

    return _first(tries(), fmt, _with(text, fmt, pointer, [item, *items]), pointer)


# ---------------------------------------------------------------- finding the place


def _parse(text: str, fmt: str) -> Any:  # noqa: ANN401 - settings
    try:
        return read.parse(text.lstrip("\ufeff"), fmt)
    except read.Unreadable as why:
        raise EditError(f"the file is {why}") from None


def _with(text: str, fmt: str, pointer: list[Any], value: Any) -> Any:  # noqa: ANN401
    doc = copy.deepcopy(_parse(text, fmt))
    node = doc
    for key in pointer[:-1]:
        node = node[key]
    node[pointer[-1]] = value
    return doc


def _first(tries: Iterator[str], fmt: str, wanted: Any, pointer: list[Any]) -> str:  # noqa: ANN401
    for _, changed in zip(range(MAX_TRIES), tries, strict=False):
        try:
            if _same(_parse(changed, fmt), wanted):
                return changed
        except EditError:
            continue
    raise EditError(
        f"{show(pointer)} is written in a way Prohori does not change; change it by hand"
    )


def _same(one: Any, two: Any) -> bool:  # noqa: ANN401 - settings
    """Equal, and ``1`` is not ``true``."""
    return bool(one == two) and repr(one) == repr(two)


def _literals(value: Any, fmt: str) -> list[str]:  # noqa: ANN401 - settings
    """The ways to write ``value``."""
    if isinstance(value, bool):
        plain = "true" if value else "false"
        if fmt != "yaml":
            return [plain]
        words = (plain, "yes" if value else "no", "on" if value else "off")
        return [w for word in words for w in (word, word.capitalize(), word.upper())]
    ways = [json.dumps(value), json.dumps(value, ensure_ascii=False)]
    if fmt != "jsonc" and isinstance(value, str):
        ways.append(f"'{value}'")
        if fmt == "yaml":
            ways.append(value)
    return list(dict.fromkeys(ways))


def _places(text: str, fmt: str, pointer: list[Any], value: Any) -> Iterator[tuple[int, int]]:  # noqa: ANN401
    for literal in _literals(value, fmt):
        start = text.find(literal)
        while start >= 0:
            if isinstance(pointer[-1], int) or _named(text, start, pointer[-1]):
                yield start, start + len(literal)
            start = text.find(literal, start + 1)


def _named(text: str, at: int, name: object) -> bool:
    """Whether ``name`` stands right before the value that begins at ``at``."""
    before = text[max(0, at - 400) : at]
    before = re.sub(r"/\*[^*]*\*/\s*$", "", before).rstrip()
    if not before.endswith((":", "=")):
        return False
    before = before[:-1].rstrip()
    ways = (json.dumps(name), json.dumps(name, ensure_ascii=False), f"'{name}'", str(name))
    return before.endswith(ways)


def _written(value: Any, fmt: str, old: str) -> str:  # noqa: ANN401 - settings
    """``value`` as text, quoted like the value it replaces."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if fmt != "jsonc" and isinstance(value, str) and "'" not in value:
        if old.startswith("'"):
            return f"'{value}'"
        if fmt == "yaml" and not old.startswith('"'):
            return value
    return json.dumps(value, ensure_ascii=False)


def _cut(text: str, start: int, end: int) -> str:
    """``text`` without the list entry from ``start`` to ``end`` and the comma that parted it."""
    after = re.compile(r"\s*,").match(text, end)
    if after:
        end = after.end()
        line = text.rfind("\n", 0, start) + 1
        rest = re.compile(r"[ \t]*\r?\n").match(text, end)
        if rest and not text[line:start].strip(_BLANK):  # alone on its line
            return text[:line] + text[rest.end() :]
        while end < len(text) and text[end] in _BLANK:
            end += 1
        return text[:start] + text[end:]
    before = re.search(r",\s*$", text[:start])
    return text[: before.start() if before else start] + text[end:]


# ---------------------------------------------------------------- name=value files


def set_line(text: str, name: str, value: str, section: str = "") -> tuple[str, str, str]:
    """``text`` of an ``.npmrc`` or ``pip.ini`` with ``name`` set: the new text, the lines taken
    out and the lines put in. A line that sets it already is replaced."""
    end = "\r\n" if "\r\n" in text else "\n"
    new = f"{name}={value}" if not section else f"{name} = {value}"
    here = ""
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        bare = line.strip()
        header = re.fullmatch(r"\[([^\]]+)\]", bare)
        if header:
            here = header.group(1).strip()
        elif here == section and re.split(r"[=:]", bare, maxsplit=1)[0].strip().lower() == name:
            put = new + line[len(line.rstrip("\r\n")) :]
            return "".join([*lines[:index], put, *lines[index + 1 :]]), line, put
    if section and re.search(rf"^\s*\[{re.escape(section)}\]\s*$", text, re.MULTILINE):
        found = re.search(rf"^\s*\[{re.escape(section)}\][ \t]*(?:\r?\n|$)", text, re.MULTILINE)
        at = found.end() if found else len(text)
        put = ("" if not at or text[at - 1] == "\n" else end) + new + end
        return text[:at] + put + text[at:], "", put
    put = "" if not text or text.endswith("\n") else end
    put += f"[{section}]{end}" if section else ""
    put += new + end
    return text + put, "", put


def back(text: str, taken: str, put: str) -> str:
    """Takes a :func:`set_line` back; :class:`EditError` when the line was changed since."""
    if text.count(put) != 1:
        raise EditError(f"{put.strip()!r} was changed after the fix; it is left as it is")
    return text.replace(put, taken, 1)
