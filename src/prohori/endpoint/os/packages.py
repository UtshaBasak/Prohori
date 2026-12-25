# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which files of a Linux PC came with a package (step 91a)."""

# ruff: noqa: PTH208

import contextlib
import os
from collections.abc import Callable, Iterator
from pathlib import Path


class Packages:
    """Which files came with a package: from dpkg's lists, or by asking rpm once for all."""

    def __init__(self, root: Path = Path("/"), rpm: Callable[[], str] = str) -> None:
        self.root = root
        self.rpm = rpm
        self._files: set[str] | None = None

    def __call__(self, path: str) -> bool:
        if self._files is None:
            self._files = set(self._read())
        return path in self._files

    def forget(self) -> None:
        """Before each look: an update may have brought new files."""
        self._files = None

    def _read(self) -> Iterator[str]:
        folder = self.root / "var/lib/dpkg/info"
        try:
            lists = [n for n in os.listdir(folder) if n.endswith(".list")]
        except OSError:
            lists = []
        for name in lists:
            with contextlib.suppress(OSError):
                text = (folder / name).read_text(encoding="utf-8", errors="replace")
                yield from _compared(text)
        if not lists:
            yield from _compared(self.rpm())


def _compared(text: str) -> Iterator[str]:
    """Only what is compared is kept: a PC has some 300,000 files of packages. ``/lib`` is another
    name for ``/usr/lib`` since distributions merged them, and lists have both."""
    for line in text.splitlines():
        path = f"/usr{line}" if line.startswith("/lib/") else line
        if path.startswith(("/etc/", "/usr/local/", "/usr/lib/systemd/")):
            yield path
