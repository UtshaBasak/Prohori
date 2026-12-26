# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A bank or crypto address that another program exchanges after it was copied (step 100d).

Some malware waits for such an address in the clipboard and puts the thief's there; who pastes it
pays the thief. So the app, if the user switched it on, looks whether a copied address becomes
another one of its kind within a moment, by another program's hand. Only the last address is held,
in memory, for that moment. Nothing of the clipboard is written down or sent.
"""

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

#: A person needs longer than this to copy one address after another.
MOMENT = 2.0
EVERY = 0.1
MAX_LENGTH = 120
_KINDS = {
    "Bitcoin": re.compile(r"(?:bc1[02-9ac-hj-np-z]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})"),
    "Ethereum": re.compile(r"0x[0-9a-fA-F]{40}"),
    "Tron": re.compile(r"T[1-9A-HJ-NP-Za-km-z]{33}"),
    "Litecoin": re.compile(r"(?:ltc1[02-9ac-hj-np-z]{11,71}|[LM][1-9A-HJ-NP-Za-km-z]{26,33})"),
    "Monero": re.compile(r"[48][1-9A-HJ-NP-Za-km-z]{94}"),
}
_IBAN = re.compile(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}")


def kind_of(text: str) -> str:
    """What sort of address the whole text is; empty for anything else."""
    given = text.strip()
    if not given or len(given) > MAX_LENGTH:
        return ""
    for kind, pattern in _KINDS.items():
        if pattern.fullmatch(given):
            return kind
    account = given.replace(" ", "").upper()
    return "bank account (IBAN)" if _IBAN.fullmatch(account) and _good_iban(account) else ""


def _good_iban(account: str) -> bool:
    digits = "".join(str(int(c, 36)) for c in account[4:] + account[:4])
    return int(digits) % 97 == 1


def shortened(address: str) -> str:
    """Enough of it to compare with, and no more."""
    text = address.strip()
    return f"{text[:6]}…{text[-6:]}"


@dataclass(frozen=True)
class Copied:
    """What lies in the clipboard, and whose window put it there."""

    text: str
    owner: str = ""


@dataclass(frozen=True)
class Swap:
    kind: str
    before: str
    after: str
    program: str


class Clipboard(Protocol):
    def number(self) -> int:
        """Grows with every change."""

    def read(self) -> Copied | None:
        """The text, unless there is none or its program asks not to be watched."""


@dataclass
class Watcher:
    clipboard: Clipboard
    tell: Callable[[Swap], None]
    clock: Callable[[], float] = time.monotonic
    last: Swap | None = None
    _seen: int = -1
    _held: tuple[str, Copied, float] | None = None
    _stop: threading.Event = field(default_factory=threading.Event)

    def look(self) -> None:
        """One look; cheap when nothing has changed."""
        now = self.clock()
        if self._held is not None and now - self._held[2] > MOMENT:
            self._held = None  # not kept longer than it is needed
        number = self.clipboard.number()
        if number == self._seen:
            return
        self._seen = number
        found = self.clipboard.read()
        kind = kind_of(found.text) if found is not None else ""
        if found is None or not kind:
            self._held = None
            return
        before, self._held = self._held, (kind, found, now)
        if before is None or before[0] != kind:
            return
        first = before[1]
        same_text = first.text.split() == found.text.split()
        same_hand = bool(found.owner) and first.owner == found.owner
        if same_text or same_hand:
            return
        self.last = Swap(kind, shortened(first.text), shortened(found.text), found.owner)
        self.tell(self.last)

    def run(self) -> None:
        while not self._stop.wait(EVERY):
            try:
                self.look()
            except OSError:  # another program holds the clipboard now
                continue

    def start(self) -> None:
        self._stop.clear()
        threading.Thread(target=self.run, name="prohori-copied", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._held = None
