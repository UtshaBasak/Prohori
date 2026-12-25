# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Records that fit: the audit log limits one to ``MAX_RECORD_BYTES``.

How long a list gets is often up to the programs of a user (names of files, entries that start by
themselves), so a list is written in parts that are measured as they are stored. What cannot be
split is shortened and says so. Neither may ever keep an alert from being raised.
"""

import json
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, TypeVar

from prohori.endpoint.audit.log import MAX_RECORD_BYTES

T = TypeVar("T")

#: Of one part of a list: the rest of the record needs room as well.
PART = 30_000
#: Of a whole ``data``; the other fields of a record are short.
MOST = MAX_RECORD_BYTES - 1024
#: Longest text and most entries, tried one after the other.
_CUTS = ((2000, 1000), (400, 200), (200, 50), (100, 20), (40, 5))


def length(value: object) -> int:
    """How long it is as stored: ASCII only, so one letter may take six or twelve bytes."""
    return len(json.dumps(value))


def parts(items: Sequence[T], most: int = PART) -> Iterator[list[T]]:
    """``items`` in lists that each fit into one record; at least one list, if only an empty one."""
    part: list[T] = []
    size = 0
    for item in items:
        needed = length(item) + 2
        if part and size + needed > most:
            yield part
            part, size = [], 0
        part.append(item)
        size += needed
    yield part


def shortened(data: Mapping[str, Any]) -> dict[str, Any]:
    """``data`` itself if it fits; else with long texts and lists cut, and ``shortened`` set."""
    found = dict(data)
    for text, many in _CUTS:
        if length(found) <= MOST:
            break
        found = {key: _cut(value, text, many) for key, value in found.items()}
        found["shortened"] = True
    return found


def _cut(value: Any, text: int, many: int) -> Any:  # noqa: ANN401 - any JSON value
    if isinstance(value, str):
        return value[:text]
    if isinstance(value, Mapping):
        return {str(k)[:text]: _cut(v, text, many) for k, v in list(value.items())[:many]}
    if isinstance(value, list | tuple):
        return [_cut(v, text, many) for v in value[:many]]
    return value
