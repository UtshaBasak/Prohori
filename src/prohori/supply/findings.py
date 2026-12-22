# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a supply-chain check says: how serious, what kind, and why in plain words."""

from dataclasses import dataclass
from enum import StrEnum


class Level(StrEnum):
    """``high``: do not use it without a good reason; ``medium``: look closer; ``info``: good to
    know."""

    HIGH = "high"
    MEDIUM = "medium"
    INFO = "info"


#: The kinds of finding about a package on the list of malicious ones.
MALICIOUS, WAS_MALICIOUS = "malicious", "was-malicious"


@dataclass(frozen=True)
class Finding:
    level: Level
    kind: str
    reason: str
    #: The package or file it is about.
    subject: str = ""

    @property
    def serious(self) -> bool:
        return self.level is not Level.INFO
