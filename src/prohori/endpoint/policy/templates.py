# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Three policies nobody has to write, and a policy told in plain words (step 81a, ADR-0157).

- ``watch``: Prohori tells you and does nothing. The same as no policy, written down.
- ``ask``: Prohori wants to act and waits for your answer.
- ``protect``: Prohori acts at once where its rules are fairly sure and the action can be undone,
  and asks where honest programs do the same.

The three differ in their modes only, so that somebody who begins with ``watch`` sees what
``protect`` would have done. :data:`BOOKS` is the one place that says which alerts are answered how;
a test holds it against the threat table of ``docs/ENDPOINT.md``.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from fnmatch import fnmatchcase

from prohori.endpoint.policy.model import Action, Mode, Playbook, Policy, format_duration
from prohori.schema import Severity


class Level(StrEnum):
    WATCH = "watch"
    ASK = "ask"
    PROTECT = "protect"


#: The global mode of each level.
MODES = {Level.WATCH: Mode.OBSERVE, Level.ASK: Mode.ASK, Level.PROTECT: Mode.ENFORCE}

WHAT = {
    Level.WATCH: "Prohori tells you what it sees and changes nothing.",
    Level.ASK: (
        "Prohori asks you before it does anything. The program in question runs on until you "
        "answer."
    ),
    Level.PROTECT: (
        "Prohori acts at once and tells you. Everything it does can be undone; where honest "
        "programs do the same, it asks."
    ),
}


@dataclass(frozen=True)
class Book:
    """A playbook of the templates."""

    id: str
    #: Written above it in the file.
    why: str
    rules: tuple[str, ...]
    do: tuple[Action, ...]
    severity: str | None = None
    #: Its mode under ``protect``.
    mode: Mode = Mode.ENFORCE
    ttl: str = "15m"


_FREEZE = Action.SUSPEND_PROCESS
_FREEZE_ALL = Action.SUSPEND_PROCESS_TREE
_OFFLINE = Action.BLOCK_PROCESS_NETWORK

BOOKS: tuple[Book, ...] = (
    Book(
        "several-signs",
        "several different signs of one attack",
        ("PRH-STORY-001",),
        (_FREEZE_ALL, _OFFLINE),
        ttl="1h",
    ),
    Book(
        "ransomware",
        "a program that destroys files or backups",
        ("PRH-RANSOM-001", "PRH-RANSOM-002", "PRH-RANSOM-005"),
        (_FREEZE_ALL, _OFFLINE),
        ttl="1h",
    ),
    # Every build and clean-up script does that too. What scrambles files is held above.
    Book(
        "many-deleted",
        "one program that deletes a hundred documents within a minute",
        ("PRH-RANSOM-003",),
        (_FREEZE,),
        mode=Mode.ASK,
    ),
    # So does an unsigned tool that shows what runs.
    Book(
        "reads-the-browser",
        "programs that may read the memory of your browser",
        ("PRH-SPY-006",),
        (_FREEZE, _OFFLINE),
        mode=Mode.ASK,
        ttl="1h",
    ),
    # The name of a pool in a mail's picture is enough for this one, so it only costs time.
    Book(
        "miners",
        "programs that dig for digital money",
        ("PRH-C2-002",),
        (Action.LOWER_PRIORITY,),
        ttl="1h",
    ),
    # Programs of the user can write into the downloaded lists.
    Book(
        "listed",
        "programs that reach an address on a list",
        ("PRH-C2-005",),
        (_FREEZE, _OFFLINE),
        mode=Mode.ASK,
        ttl="1h",
    ),
    # Backups, chat and monitoring do that too, and not all of them are signed.
    Book(
        "reports-regularly",
        "programs nobody vouches for that report at regular times",
        ("PRH-C2-001",),
        (_FREEZE, _OFFLINE),
        mode=Mode.ASK,
        ttl="1h",
    ),
    # Frozen, it would make every key wait: Windows asks it first.
    Book(
        "follows-the-keyboard",
        "programs that follow what you type",
        ("PRH-SPY-007",),
        (_OFFLINE,),
        ttl="1h",
    ),
    Book(
        "takes-orders",
        "programs that report to a stranger",
        ("PRH-C2-*",),
        (_FREEZE, _OFFLINE),
        severity=">=high",
        ttl="1h",
    ),
    Book(
        "spreads",
        "a program that tries other computers",
        ("PRH-SPREAD-001", "PRH-SPREAD-007"),
        (_FREEZE, _OFFLINE),
        ttl="1h",
    ),
    # FTP clients and tools for administration do that too: off the network, but not frozen.
    Book(
        "tries-many-doors",
        "a program that tries one door of a computer after the other",
        ("PRH-SPREAD-002",),
        (_OFFLINE,),
    ),
    Book(
        "spies",
        "programs that read saved or false passwords, or listen",
        ("PRH-SPY-001", "PRH-SPY-003", "PRH-SPY-005"),
        (_FREEZE, _OFFLINE),
        ttl="1h",
    ),
    Book(
        "pretends",
        "a program that pretends to be a part of Windows",
        ("PRH-WIN-020",),
        (_FREEZE, _OFFLINE),
        ttl="1h",
    ),
    Book(
        "downloads",
        "the first start of a downloaded program without a signature",
        ("PRH-WIN-018",),
        (_FREEZE,),
    ),
    Book(
        "behaviour",
        "scripts and programs that act like malware",
        ("PRH-EXEC-*", "PRH-INJ-*", "PRH-PRIV-*", "PRH-LNX-001", "PRH-LNX-003", "PRH-LNX-004"),
        (_FREEZE,),
        severity=">=high",
    ),
    Book(
        "starts-by-itself",
        "something odd was set to start with the PC",
        ("PRH-WIN-021",),
        (Action.DISABLE_PERSISTENCE,),
    ),
    Book(
        "agents",
        "an AI agent's programs that delete files or change keys",
        ("PRH-WIN-013", "PRH-WIN-014"),
        (Action.SUSPEND_AGENT_TREE, Action.RESTORE_AGENT_FILES),
    ),
    Book(
        "guesses-passwords",
        "somebody who tries passwords or doors of this PC from outside",
        ("PRH-WIN-001", "PRH-WIN-002", "PRH-WIN-003", "PRH-SSH-001", "PRH-SPREAD-004"),
        (Action.BLOCK_ADDRESS,),
        ttl="1h",
    ),
    Book(
        "new-keyboard",
        "a device that may type for somebody else",
        ("PRH-DEV-001", "PRH-DEV-002"),
        (Action.LOCK_SCREEN,),
    ),
    Book(
        "network-hijack",
        "the network around you is not what it was",
        ("PRH-LAN-001", "PRH-LAN-002"),
        (Action.ISOLATE_HOST,),
        mode=Mode.ASK,
    ),
    Book(
        "unsure",
        "what honest programs do as well",
        (
            "PRH-EXEC-*",
            "PRH-SPREAD-003",
            "PRH-C2-*",
            "PRH-SPY-002",
            "PRH-LNX-*",
        ),
        (_FREEZE,),
        severity=">=medium",
        mode=Mode.ASK,
    ),
)


def document(level: Level) -> str:
    """The policy file of one level."""
    lines = [
        "# Prohori's policy (docs/ENDPOINT.md#the-policy-file).",
        f"# Written by `prohori policy init --level {level.value}`.",
        f"# {WHAT[level]}",
        "version: 1",
        f"mode: {MODES[level].value}   # no playbook goes above it: observe | ask | enforce",
        "playbooks:   # the first one that matches an alert is used",
    ]
    for book in BOOKS:
        rules = ", ".join(f"'{rule}'" for rule in book.rules)
        severity = f", severity: '{book.severity}'" if book.severity else ""
        lines += [
            f"  # {book.why}",
            f"  - id: {book.id}",
            f"    when: {{rule: [{rules}]{severity}}}",
            f"    do: [{', '.join(action.value for action in book.do)}]",
            f"    mode: {book.mode.value}",
            f"    ttl: {book.ttl}",
        ]
    lines += [
        "quotas:   # a program that takes the whole PC for ten minutes goes to the back",
        "  - {id: busy, process: '*', cpu_percent: 90, for: 10m, do: [lower_priority]}",
        "vault:    # protected copies of your folders; name them to have copies made",
        "  folders: []   # for example ['C:\\Users\\me\\Documents']",
        "watch: []   # files and folders to tell of when anything in them changes",
        "messages: # windows on your screen",
        "  alerts: critical",
    ]
    return "\n".join(lines) + "\n"


def _shape(policy: Policy) -> tuple[object, ...]:
    return tuple((b.rules, b.severity, b.actions, b.mode) for b in policy.playbooks)


def honest_too(rule: str) -> bool:
    """Whether the templates only ask about a serious alert of ``rule``, since honest programs raise
    it as well. The first playbook that names the rule decides."""
    book = next((b for b in BOOKS if any(fnmatchcase(rule, r) for r in b.rules)), None)
    return book is None or book.mode is Mode.ASK


def level_of(policy: Policy) -> Level | None:
    """The template ``policy`` still acts like: its playbooks and mode are untouched. Folders,
    exceptions, limits and messages may differ."""
    if _shape(policy) != tuple((book.rules, book.severity, book.do, book.mode) for book in BOOKS):
        return None
    return next((level for level, mode in MODES.items() if mode is policy.mode), None)


# ---------------------------------------------------------------------- in plain words

ACTION_WORDS = {
    Action.ALERT: "tell you",
    Action.SUSPEND_PROCESS: "freeze the program",
    Action.SUSPEND_PROCESS_TREE: "freeze the program and what belongs to it",
    Action.KILL_PROCESS: "end the program (this cannot be undone)",
    Action.LOWER_PRIORITY: "let the program wait for all others",
    Action.BLOCK_PROCESS_NETWORK: "cut the program off the network",
    Action.SNAPSHOT_TARGETS: "copy the files it is about",
    Action.BLOCK_ADDRESS: "block the address",
    Action.QUARANTINE_FILE: "put the file aside",
    Action.DISABLE_PERSISTENCE: "switch off what would start by itself",
    Action.ISOLATE_HOST: "cut this PC off the network",
    Action.LOCK_SCREEN: "lock the screen",
    Action.SUSPEND_AGENT_TREE: "freeze the AI agent and its programs",
    Action.RESTORE_AGENT_FILES: "put back the files it deleted",
}
_HOW = {
    Mode.OBSERVE: "Prohori would",
    Mode.ASK: "Prohori asks whether to",
    Mode.ENFORCE: "Prohori will",
}
TITLES_SHOWN = 3
#: Ends by itself after the playbook's time; the others stay until they are undone.
_ENDS = frozenset(
    {
        Action.LOWER_PRIORITY,
        Action.BLOCK_PROCESS_NETWORK,
        Action.BLOCK_ADDRESS,
        Action.ISOLATE_HOST,
    }
)


#: What :func:`describe` has to know of a rule.
Known = Mapping[str, tuple[str, Severity]]


def _when(book: Playbook, open_rules: dict[str, tuple[str, Severity]]) -> str:
    """The alerts ``book`` answers: a rule belongs to the first playbook that matches it."""
    named = [rule for rule in sorted(open_rules) if book.covers_rule(rule)]
    found = [open_rules.pop(r)[0] for r in named if book.covers_severity(open_rules[r][1])]
    if not found:
        return f"nothing: no other rule matches {', '.join(book.rules)}"
    text = "; ".join(found[:TITLES_SHOWN])
    more = len(found) - TITLES_SHOWN
    return f"{text}; and {more} more" if more > 0 else text


def _joined(words: Iterable[str]) -> str:
    parts = list(words)
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def describe(policy: Policy, rules: Known) -> list[str]:
    """``policy`` in sentences. ``rules``: the loaded rules' titles and severities by id."""
    left = dict(rules)
    level = level_of(policy)
    lines = []
    if level is not None:
        lines.append(f"Level {level.value}. {WHAT[level]}")
    else:
        about = {
            Mode.OBSERVE: "Prohori only tells you; it changes nothing.",
            Mode.ASK: "Prohori asks before it does anything.",
            Mode.ENFORCE: "Prohori may act by itself where a line below says so.",
        }
        lines.append(f"A policy of your own. {about[policy.mode]}")
    if not policy.playbooks:
        lines.append("No alert is answered with an action.")
    for book in policy.playbooks:
        how = book.mode.cap(policy.mode)
        ends = f", for {format_duration(book.ttl)}" if set(book.actions) <= _ENDS else ""
        lines.append(f"{book.id}: {_when(book, left)}")
        lines.append(f"    {_HOW[how]} {_joined(ACTION_WORDS[a] for a in book.actions)}{ends}.")
    for quota in policy.quotas:
        what = [f"{quota.cpu_percent} % of the processor"] if quota.cpu_percent else []
        what += [f"{quota.memory_mb} MB of memory"] if quota.memory_mb else []
        does = _joined(ACTION_WORDS[a] for a in quota.actions)
        lines.append(
            f"{quota.id}: {quota.process} takes {' and '.join(what)} "
            f"for {format_duration(quota.window)}"
        )
        lines.append(f"    {_HOW[policy.mode]} {does}.")
    if policy.allow:
        lines.append(f"{len(policy.allow)} exception(s): {', '.join(e.id for e in policy.allow)}")
    copies = ", ".join(policy.vault.folders)
    lines.append(f"Protected copies: {copies or 'none; name folders under vault'}")
    if policy.watch:
        lines.append(f"Watched for any change: {', '.join(policy.watch)}")
    screen = policy.messages
    lines.append(f"Messages on the screen: {'on' if screen.screen else 'off'}")
    return lines
