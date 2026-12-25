# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""How many tokens an agent session used, from the record Claude Code keeps of it (step 81b).

Claude Code names that record to each hook (``transcript_path``) and writes every answer of the
model into it with its token counts. Only the counts are taken out, only from where the last look
ended, and only so much at a time that the agent does not wait for it. What was read from the
model's cache is not counted: it costs a small part of the rest.
"""

import json
import stat
from dataclasses import dataclass
from pathlib import Path

#: Bytes read in one call of the hook. A longer rest is read by the next ones.
MAX_READ = 8 * 1024 * 1024
MAX_COUNT = 10**12
_COUNTED = ("input_tokens", "cache_creation_input_tokens", "output_tokens")


@dataclass(frozen=True)
class Reading:
    tokens: int
    #: Where the next look begins.
    offset: int
    #: The last answer counted: Claude Code writes one line for each part of an answer, all with
    #: the counts of the whole.
    last: str


def _usage(line: bytes) -> tuple[str, int] | None:
    if b'"usage"' not in line:
        return None
    try:
        message = json.loads(line)["message"]
        usage, name = message["usage"], str(message["id"])
        counts = [usage.get(key, 0) for key in _COUNTED]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None
    if not all(isinstance(n, int) and 0 <= n < MAX_COUNT for n in counts):
        return None
    return name, sum(counts)


def read(path: Path, offset: int, last: str) -> Reading:
    """The tokens written to ``path`` since ``offset``. A file that cannot be read has none."""
    try:
        with path.open("rb") as file:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                return Reading(0, offset, last)
            if info.st_size < offset:  # another file under the same name
                offset, last = 0, ""
            file.seek(offset)
            data = file.read(MAX_READ)
    except OSError:
        return Reading(0, offset, last)
    end = data.rfind(b"\n") + 1
    if end == 0:  # half a line; one longer than a whole look is skipped
        return Reading(0, offset + (len(data) if len(data) == MAX_READ else 0), last)
    total = 0
    pending = 0
    for line in data[:end].splitlines():
        found = _usage(line)
        if found is None:
            continue
        name, tokens = found
        if name != last:
            total, pending, last = total + pending, 0, name
            pending = tokens
        elif pending:
            pending = max(pending, tokens)
    return Reading(total + pending, offset + end, last)
