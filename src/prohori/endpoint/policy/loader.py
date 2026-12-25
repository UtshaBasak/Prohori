# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Read a policy file safely and report every problem with its line and field path.

The file is read with the rule-file limits (size, safe YAML only, no aliases, bounded nesting;
:func:`prohori.rules.loader.read_yaml_file`). A file with any problem is refused whole: half a
policy could act where the whole one would not.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from pydantic import ValidationError

from prohori.endpoint.guard.settings import McpRule, NetworkRule
from prohori.endpoint.policy.decide import NEEDS_PID
from prohori.endpoint.policy.model import (
    Action,
    AllowDocument,
    AllowEntry,
    MessageSettings,
    Mode,
    Playbook,
    PlaybookDocument,
    Policy,
    Quota,
    QuotaDocument,
    TopDocument,
    parse_duration,
)
from prohori.endpoint.vault import Settings as VaultSettings
from prohori.rules.loader import LocatedError, RuleLoadError, locate, read_yaml_file
from prohori.rules.matching import RuleError
from prohori.schema import Severity
from prohori.suppress import ANY_RULE
from prohori.suppress.entries import compile_entry
from prohori.suppress.loader import utc_today

SUPPORTED_VERSIONS = (1,)


class PolicyFileError(ValueError):
    """The file cannot be used; ``errors`` says where and why."""

    def __init__(self, file: Path, errors: list[LocatedError]) -> None:
        super().__init__(f"{file}: {len(errors)} problem(s)")
        self.file = file
        self.errors = errors


def _pydantic(exc: ValidationError, prefix: tuple[str | int, ...]) -> list[RuleError]:
    return [
        RuleError((*prefix, *error["loc"]), error["msg"].removeprefix("Value error, "))
        for error in exc.errors()
    ]


def _top(document: object) -> tuple[TopDocument | None, list[RuleError]]:
    if not isinstance(document, Mapping):
        return None, [RuleError((), "a policy file must be a YAML mapping")]
    errors: list[RuleError] = []
    if "never_touch" in document:
        errors.append(
            RuleError(
                ("never_touch",),
                "the never-touch list is built into Prohori and cannot be changed by a policy",
            )
        )
    version = document.get("version")
    if version is None:
        errors.append(RuleError(("version",), "missing; write 'version: 1' at the top"))
    elif version not in SUPPORTED_VERSIONS or isinstance(version, bool):
        errors.append(
            RuleError(
                ("version",),
                f"version {version!r} is not supported; this Prohori reads version 1",
            )
        )
    if errors:
        return None, errors
    try:
        return TopDocument.model_validate(document), []
    except ValidationError as exc:
        return None, _pydantic(exc, ())


def parse_policy(document: object) -> tuple[Policy | None, list[RuleError]]:
    """Validate and compile a parsed policy document."""
    top, errors = _top(document)
    if top is None:
        return None, errors
    allow: list[AllowEntry] = []
    for index, raw in enumerate(top.allow):
        path: tuple[str | int, ...] = ("allow", index)
        try:
            doc = AllowDocument.model_validate(raw)
        except ValidationError as exc:
            errors.extend(_pydantic(exc, path))
            continue
        entry = compile_entry(doc, path, errors)
        if entry is not None:
            allow.append(AllowEntry(entry, doc.signer))
    playbooks: list[Playbook] = []
    for index, raw in enumerate(top.playbooks):
        try:
            book = PlaybookDocument.model_validate(raw)
        except ValidationError as exc:
            errors.extend(_pydantic(exc, ("playbooks", index)))
            continue
        playbooks.append(
            Playbook(
                id=book.id,
                rules=book.when.rules,
                severity=book.when.severity,
                actions=tuple(book.do),
                mode=book.mode,
                ttl=parse_duration(book.ttl),
            )
        )
    quotas: list[Quota] = []
    for index, raw in enumerate(top.quotas):
        try:
            quota = QuotaDocument.model_validate(raw)
        except ValidationError as exc:
            errors.extend(_pydantic(exc, ("quotas", index)))
            continue
        quotas.append(
            Quota(
                id=quota.id,
                process=quota.process,
                cpu_percent=quota.cpu_percent,
                memory_mb=quota.memory_mb,
                window=parse_duration(quota.window),
                actions=tuple(quota.do),
            )
        )
    seen: set[str] = set()
    for item_id in [a.id for a in allow] + [p.id for p in playbooks] + [q.id for q in quotas]:
        if item_id in seen:
            errors.append(RuleError((), f"duplicate id {item_id!r}; ids must be unique"))
        seen.add(item_id)
    if errors:
        return None, errors
    policy = Policy(
        version=top.version,
        mode=top.mode,
        extra_protected_paths=tuple(top.protected_paths),
        allow=tuple(allow),
        playbooks=tuple(playbooks),
        quotas=tuple(quotas),
        guard_bulk_delete_files=top.guard.bulk_delete_files,
        guard_velocity_actions=top.guard.velocity.actions,
        guard_velocity_window=parse_duration(top.guard.velocity.window),
        guard_snapshot_file_mb=top.guard.snapshots.max_file_mb,
        guard_snapshot_action_mb=top.guard.snapshots.max_action_mb,
        guard_snapshot_total_mb=top.guard.snapshots.max_total_mb,
        guard_snapshot_keep_days=top.guard.snapshots.keep_days,
        guard_secret_allow_paths=top.guard.secrets.allow_paths,
        guard_mcp_rules=tuple(
            McpRule(r.server, r.tool, r.paths, r.hosts, r.deny) for r in top.guard.mcp
        ),
        guard_network_mode=top.guard.network.mode,
        guard_network_builtin=top.guard.network.builtin_hosts,
        guard_network_allow=top.guard.network.allow,
        guard_network_agents=tuple(
            NetworkRule(a.agent, a.mode, a.allow) for a in top.guard.network.agents
        ),
        guard_boundary_mode=top.guard.boundary.mode,
        guard_boundary_allow=top.guard.boundary.allow_paths,
        guard_packages_mode=top.guard.packages.mode,
        guard_packages_allow=top.guard.packages.allow,
        guard_packages_internal=top.guard.packages.internal,
        guard_packages_online=top.guard.packages.online,
        guard_links_mode=top.guard.links.mode,
        guard_links_allow=top.guard.links.allow,
        guard_budget_changes=top.guard.budget.changes,
        guard_budget_tokens=top.guard.budget.tokens,
        audit_copy=top.audit.copy_to,
        watch=top.watch,
        vault=VaultSettings(
            folders=top.vault.folders,
            every=parse_duration(top.vault.every),
            keep_days=top.vault.keep_days,
            max_bytes=top.vault.max_total_gb * 1024**3,
            max_file_bytes=top.vault.max_file_mb * 1024**2,
        ),
        messages=MessageSettings(
            screen=top.messages.screen,
            alerts=None if top.messages.alerts == "none" else Severity(top.messages.alerts),
            per_hour=top.messages.per_hour,
            send=top.messages.send,
            weekly=top.messages.weekly,
        ),
    )
    return policy, []


def load_policy(file: Path) -> Policy:
    """Read, validate and compile a policy file.

    Raises:
        PolicyFileError: if the file cannot be read or has any problem.
    """
    try:
        document, lines = read_yaml_file(file)
    except RuleLoadError as exc:
        raise PolicyFileError(file, [LocatedError(exc.line, "", str(exc))]) from None
    policy, errors = parse_policy(document)
    if policy is None:
        raise PolicyFileError(file, [locate(e, lines) for e in errors])
    return policy


@dataclass(frozen=True)
class PolicyWarning:
    """Something legal but probably not meant; ``validate`` prints these and still exits 0."""

    item: str
    message: str


def policy_warnings(
    policy: Policy,
    rule_ids: Iterable[str],
    today: date | None = None,
    *,
    naming: Iterable[str] | None = None,
) -> list[PolicyWarning]:
    """Expired allow entries, modes capped by the global mode, kills, and rule names that match
    no loaded rule (a typo would leave a playbook or an allow entry doing nothing). ``naming``: the
    rules whose alerts name a process, without which none can be frozen, ended or slowed down."""
    day = today or utc_today()
    known = sorted(set(rule_ids))
    notes: list[PolicyWarning] = []
    for item in policy.allow:
        if item.entry.expired(day):
            notes.append(
                PolicyWarning(
                    item.id,
                    f"expired on {item.expires.isoformat()} (owner: {item.entry.owner}); it no "
                    "longer applies: review it, then renew or delete it",
                )
            )
        notes.extend(
            PolicyWarning(item.id, f"names rule {rule!r}, which is not loaded")
            for rule in item.entry.rules
            if rule != ANY_RULE and rule not in known
        )
    for book in policy.playbooks:
        if book.mode.rank > policy.mode.rank:
            notes.append(
                PolicyWarning(
                    book.id,
                    f"mode {book.mode.value} is capped by the global mode {policy.mode.value}",
                )
            )
        if Action.KILL_PROCESS in book.actions:
            notes.append(
                PolicyWarning(
                    book.id,
                    "kill_process cannot be undone; suspend_process stops a process just as "
                    "fast and can be released",
                )
            )
        if not any(book.covers_rule(rule) for rule in known):
            notes.append(PolicyWarning(book.id, f"{book.condition} matches no loaded rule yet"))
        elif naming is not None and not any(book.covers_rule(rule) for rule in naming):
            vain = [a.value for a in book.actions if a in NEEDS_PID]
            if vain:
                notes.append(
                    PolicyWarning(
                        book.id,
                        f"{', '.join(vain)} cannot be done: no alert of {book.condition} names its "
                        "process (docs/ENDPOINT.md, playbooks, lists the rules that do)",
                    )
                )
    if policy.mode is Mode.ENFORCE:
        notes.append(
            PolicyWarning(
                "mode",
                "enforce lets playbooks act without asking; turn it on only after a period in "
                "observe and ask (docs/ENDPOINT.md)",
            )
        )
    return notes
