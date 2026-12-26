# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the app is about to do, in words for a person to read before it happens."""

import hashlib
from dataclasses import dataclass


class ActError(Exception):
    """It was not done; the message says why."""


@dataclass(frozen=True)
class Planned:
    """One thing somebody is about to do."""

    act: str
    about: str
    title: str
    what: str
    risk: str
    button: str
    #: The page to go back to.
    back: str
    lines: tuple[str, ...] = ()
    #: Whether the system asks for an administrator.
    admin: bool = True

    @property
    def seen(self) -> str:
        """A mark of what was read. What is done has to be what was read, not what it became."""
        words = "\0".join((self.act, self.about, self.what, self.risk, *self.lines))
        return hashlib.sha256(words.encode("utf-8")).hexdigest()[:32]
