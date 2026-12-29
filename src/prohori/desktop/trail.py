# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The way back. The app's window has no bar with a button for it, and the pages run no script that
could ask the window, so the app remembers which pages it showed."""

import threading
from dataclasses import dataclass, field

MAX_PAGES = 50


@dataclass
class Trail:
    _pages: list[str] = field(default_factory=list)
    #: Whether what is shown now is the last of them. An error or a question is not.
    _on_it: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def note(self, page: str, *, keep: bool) -> bool:
        """``page`` is about to be shown; whether there is a way back from it. Without ``keep`` it
        is nothing to come back to."""
        with self._lock:
            self._on_it = keep
            if keep:
                if not self._pages or self._pages[-1] != page:
                    self._pages.append(page)
                    del self._pages[:-MAX_PAGES]
                return len(self._pages) > 1
            if self._pages and self._pages[-1] == page:  # it could be shown before, but not now
                self._pages.pop()
            return bool(self._pages)

    def back(self) -> str:
        """The page before the one that is shown."""
        with self._lock:
            if self._on_it and len(self._pages) > 1:
                self._pages.pop()
            return self._pages[-1] if self._pages else "/"
