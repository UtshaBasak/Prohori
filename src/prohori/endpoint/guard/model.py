# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the guard answers: a verdict, and the findings behind it."""

from dataclasses import dataclass
from enum import StrEnum


class Verdict(StrEnum):
    """``allow``: the guard has no objection (the agent's own permission rules still apply);
    ``ask``: the user decides; ``deny``: refused."""

    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"

    @property
    def rank(self) -> int:
        return (Verdict.ALLOW, Verdict.ASK, Verdict.DENY).index(self)


class Check(StrEnum):
    """Why the guard objects; each has a row in ``docs/ENDPOINT.md``."""

    DELETE_PROTECTED = "delete-protected"
    DELETE_HOME = "delete-home"
    DELETE_WIDE = "delete-wide"
    DELETE_UNKNOWN = "delete-unknown"
    BULK_DELETE = "bulk-delete"
    PAUSED = "paused"
    WRITE_PROTECTED = "write-protected"
    WRITE_SENSITIVE = "write-sensitive"
    READ_KEYS = "read-keys"
    GUARD_WIRING = "guard-wiring"
    HISTORY = "history-rewrite"
    SHORTCUT = "unsafe-shortcut"
    OUTBOUND = "outbound"
    PROTECTION_OFF = "protection-off"
    ELEVATION = "elevation"
    LOG_TAMPERING = "log-tampering"
    HIDDEN = "hidden-command"
    NO_SNAPSHOT = "no-snapshot"
    AGENT_FILES = "agent-files"
    SECRET = "secret"  # noqa: S105 - the check's name, not a password
    DESTINATION = "new-destination"
    OUTSIDE_PROJECT = "outside-project"
    PERSISTENCE = "persistence"
    PACKAGE = "package-name"
    LINK = "imitated-site"


@dataclass(frozen=True)
class Finding:
    check: Check
    verdict: Verdict
    reason: str


class PathKind(StrEnum):
    DELETE = "delete"
    WRITE = "write"
    READ = "read"


@dataclass(frozen=True)
class PathOp:
    """A file or folder a command deletes, writes or reads, as written in the command."""

    kind: PathKind
    target: str
    #: Deletes a folder with everything in it (``rm -r``, ``Remove-Item -Recurse``, ``rd /s``).
    recursive: bool = False
    #: The command, for the reason (``rm``, ``Remove-Item``).
    by: str = ""
    #: ``target`` with what was quoted escaped (:class:`~prohori.endpoint.guard.shell.Word`);
    #: empty when the target is its own pattern.
    pattern: str = ""
    #: The folder it runs in, where the line changed it (``cd``); empty: the agent's own.
    folder: str = ""
    #: False after a ``cd`` to a folder only known when the command runs.
    folder_known: bool = True
    #: The folder again where a wildcard led there (``cd Doc*``); empty: its name is no pattern.
    folder_pattern: str = ""


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    findings: tuple[Finding, ...] = ()
    #: The action changes something: it writes or deletes a file, or the guard found anything
    #: to say about it. Changing actions count towards the velocity breaker.
    changes: bool = False

    @property
    def reason(self) -> str:
        """The findings that set the verdict, in plain words."""
        reasons = [f.reason for f in self.findings if f.verdict is self.verdict]
        return "; ".join(dict.fromkeys(reasons))


def combine(findings: list[Finding], changes: bool = False) -> Decision:
    """The strictest verdict among the findings (``allow`` when there are none)."""
    unique = tuple(dict.fromkeys(findings))
    verdict = max((f.verdict for f in unique), key=lambda v: v.rank, default=Verdict.ALLOW)
    ordered = tuple(sorted(unique, key=lambda f: -f.verdict.rank))
    return Decision(verdict, ordered, changes or bool(unique))
