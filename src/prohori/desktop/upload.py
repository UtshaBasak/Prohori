# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reading one file out of a form of ours, piece by piece, without a package for it.

Only what our own form sends is understood (``multipart/form-data``, the proof first, then the
file); anything else is refused. The file goes to the disk as it comes, never whole into memory.
"""

import re
from collections.abc import AsyncIterator
from typing import Protocol

MAX_HEAD = 8 * 1024
MAX_FIELD = 1024
_BOUNDARY = re.compile(r'multipart/form-data;\s*boundary="?([\w\'()+,./:=? -]{1,70})"?\s*', re.I)
_NAME = re.compile(r'(?:^|;)\s*name="([^"]*)"', re.I)
_FILENAME = re.compile(r'(?:^|;)\s*filename="([^"]*)"', re.I)


class Out(Protocol):
    def write(self, data: bytes, /) -> object:
        """Keep ``data``."""


class UploadError(ValueError):
    """What came is not the form of ours, or too much."""


class _Reader:
    def __init__(self, stream: AsyncIterator[bytes], limit: int) -> None:
        self.stream = stream
        self.left = limit
        self.held = b""
        self.ended = False

    async def more(self) -> None:
        """Hold more, or note the end."""
        async for part in self.stream:
            self.left -= len(part)
            if self.left < 0:
                raise UploadError("the file is too large")
            self.held += part
            if part:
                return
        self.ended = True

    async def until(self, mark: bytes, limit: int) -> bytes:
        """What stands before ``mark``, which is taken away too."""
        while mark not in self.held:
            if self.ended or len(self.held) > limit + len(mark):
                raise UploadError("the form is not complete")
            await self.more()
        found, _, self.held = self.held.partition(mark)
        if len(found) > limit:
            raise UploadError("a field is too long")
        return found


async def receive(
    stream: AsyncIterator[bytes], content_type: str, out: Out, *, limit: int
) -> tuple[dict[str, str], str]:
    """Write the form's file to ``out``; return its other fields and the file's own name.

    Raises:
        UploadError: if it is not such a form, or larger than ``limit``.
    """
    found = _BOUNDARY.fullmatch(content_type.strip())
    if found is None:
        raise UploadError("not a form with a file")
    mark = b"--" + found[1].encode("ascii")
    reader = _Reader(stream, limit)
    if await reader.until(mark, 0):
        raise UploadError("the form begins wrongly")
    fields: dict[str, str] = {}
    while True:
        while len(reader.held) < 2 and not reader.ended:
            await reader.more()
        if reader.held[:2] != b"\r\n":
            raise UploadError("the form has no file")
        reader.held = reader.held[2:]
        head = (await reader.until(b"\r\n\r\n", MAX_HEAD)).decode("utf-8", "replace")
        line = next((h for h in head.split("\r\n") if h.lower().startswith("content-disp")), "")
        name, file = _NAME.search(line), _FILENAME.search(line)
        if name is None:
            raise UploadError("a field without a name")
        if file is not None:
            await _to_file(reader, b"\r\n" + mark, out)
            return fields, file[1]
        value = await reader.until(b"\r\n" + mark, MAX_FIELD)
        fields[name[1]] = value.decode("utf-8", "replace")


async def _to_file(reader: _Reader, mark: bytes, out: Out) -> None:
    while True:
        at = reader.held.find(mark)
        if at >= 0:
            out.write(reader.held[:at])
            return
        if reader.ended:
            raise UploadError("the file is not complete")
        # The mark may be cut in two: its length stays behind.
        keep = len(mark) - 1
        out.write(reader.held[:-keep])
        reader.held = reader.held[-keep:]
        await reader.more()
