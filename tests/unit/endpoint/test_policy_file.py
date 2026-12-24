# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The policy file: validation with field paths, defaults, the fixed never-touch list."""

from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from prohori.endpoint.policy import (
    BUILTIN_PROTECTED_PATHS,
    DEFAULT_POLICY,
    Action,
    Mode,
    PolicyFileError,
    format_duration,
    load_policy,
    parse_duration,
    parse_policy,
    policy_warnings,
)

ROOT = Path(__file__).resolve().parents[3]
SAMPLE = ROOT / "samples" / "policy.yml"
NAMING = ["PRH-EXEC-001", "PRH-RANSOM-002"]
RULES = [*NAMING, "PRH-PROC-001", "PRH-PROC-002", "PRH-PROC-003", "PRH-PROC-004", "PRH-AUTH-001"]

PLAYBOOK = {"id": "p", "when": {"rule": "PRH-PROC-*"}, "do": ["suspend_process"]}


def _errors(document: object) -> list[tuple[str, str]]:
    policy, errors = parse_policy(document)
    assert policy is None
    return [(".".join(str(p) for p in e.path), e.message) for e in errors]


def test_sample_policy_loads() -> None:
    policy = load_policy(SAMPLE)
    assert policy.mode is Mode.ASK
    assert [p.id for p in policy.playbooks] == ["ransomware", "suspicious-processes"]
    assert policy.playbooks[0].ttl == timedelta(minutes=30)
    assert policy.allow[0].signer == "Microsoft Corporation"
    assert policy.quotas[0].window == timedelta(minutes=10)
    assert policy.protected_paths[: len(BUILTIN_PROTECTED_PATHS)] == BUILTIN_PROTECTED_PATHS
    assert policy.protected_paths[-1] == "%USERPROFILE%\\Documents"
    assert policy_warnings(policy, RULES, date(2026, 12, 1), naming=NAMING) == []


def test_a_playbook_that_can_freeze_nothing_is_told() -> None:
    policy, errors = parse_policy(
        {"version": 1, "playbooks": [PLAYBOOK, {**PLAYBOOK, "id": "q", "do": ["isolate_host"]}]}
    )
    assert policy is not None, errors
    (note,) = policy_warnings(policy, RULES, naming=NAMING)
    assert (note.item, "suspend_process cannot be done" in note.message) == ("p", True)


def test_minimal_policy_only_observes() -> None:
    policy, errors = parse_policy({"version": 1, "playbooks": [PLAYBOOK]})
    assert errors == []
    assert policy is not None
    assert policy.mode is Mode.OBSERVE
    assert policy.playbooks[0].mode is Mode.OBSERVE
    assert policy.playbooks[0].ttl == timedelta(minutes=15)
    assert DEFAULT_POLICY.mode is Mode.OBSERVE
    assert DEFAULT_POLICY.playbooks == ()


@pytest.mark.parametrize(
    ("document", "path", "words"),
    [
        ([], "", "YAML mapping"),
        ({"mode": "observe"}, "version", "missing"),
        ({"version": 2}, "version", "not supported"),
        ({"version": True}, "version", "not supported"),
        ({"version": 1, "mode": "panic"}, "mode", "observe"),
        ({"version": 1, "extra": 1}, "extra", "not permitted"),
        ({"version": 1, "protected_paths": ["Documents"]}, "protected_paths.0", "absolute"),
        ({"version": 1, "protected_paths": ["C:\\a\nb"]}, "protected_paths.0", "control"),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "do": ["format_disk"]}]},
            "playbooks.0.do.0",
            "suspend_process",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "do": []}]},
            "playbooks.0.do",
            "at least 1",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "do": ["alert", "alert"]}]},
            "playbooks.0.do",
            "twice",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "when": {"rule": "prh-*"}}]},
            "playbooks.0.when.rule.0",
            "invalid rule pattern",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "when": {"rule": "PRH-[AB]"}}]},
            "playbooks.0.when.rule.0",
            "invalid rule pattern",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "when": {"rule": "X", "severity": ">hi"}}]},
            "playbooks.0.when.severity",
            "invalid severity",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "ttl": "30"}]},
            "playbooks.0.ttl",
            "invalid duration",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "ttl": "8d"}]},
            "playbooks.0.ttl",
            "outside 1m to 7d",
        ),
        (
            {"version": 1, "playbooks": [{**PLAYBOOK, "mode": "always"}]},
            "playbooks.0.mode",
            "observe",
        ),
        (
            {"version": 1, "quotas": [{"id": "q", "process": "*", "for": "1m", "do": ["alert"]}]},
            "quotas.0",
            "cpu_percent",
        ),
        (
            {
                "version": 1,
                "quotas": [
                    {"id": "q", "process": "*", "cpu_percent": 90, "for": "1s", "do": ["alert"]}
                ],
            },
            "quotas.0.for",
            "outside 10s to 1d",
        ),
        (
            {
                "version": 1,
                "quotas": [
                    {
                        "id": "q",
                        "process": "*",
                        "cpu_percent": 90,
                        "for": "1m",
                        "do": ["isolate_host"],
                    }
                ],
            },
            "quotas.0",
            "cannot isolate_host",
        ),
        (
            {
                "version": 1,
                "allow": [
                    {
                        "id": "a",
                        "rule": "PRH-PROC-001",
                        "match": {"process.nope": "x"},
                        "reason": "test",
                        "owner": "me",
                        "expires": "2027-01-01",
                    }
                ],
            },
            "allow.0.match",
            "",
        ),
        (
            {"version": 1, "allow": [{"id": "a", "rule": "PRH-PROC-001"}]},
            "allow.0.reason",
            "required",
        ),
    ],
)
def test_invalid_policies_name_the_field(document: object, path: str, words: str) -> None:
    errors = _errors(document)
    assert any(p.startswith(path) and words in m for p, m in errors), errors


def test_ids_are_unique_across_sections() -> None:
    document = {
        "version": 1,
        "playbooks": [PLAYBOOK],
        "quotas": [{"id": "p", "process": "*", "cpu_percent": 50, "for": "1m", "do": ["alert"]}],
    }
    assert ("", "duplicate id 'p'; ids must be unique") in _errors(document)


@pytest.mark.parametrize("key", ["never_touch"])
def test_never_touch_list_cannot_be_changed(key: str) -> None:
    for value in ([], ["lsass.exe"], {"remove": ["lsass.exe"]}):
        errors = _errors({"version": 1, key: value})
        assert errors == [
            (
                "never_touch",
                "the never-touch list is built into Prohori and cannot be changed by a policy",
            )
        ]


def test_line_numbers_point_at_the_problem(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text(
        "version: 1\nplaybooks:\n  - id: p\n    when: {rule: PRH-X}\n    do: [explode]\n",
        encoding="utf-8",
    )
    with pytest.raises(PolicyFileError) as caught:
        load_policy(file)
    (error,) = caught.value.errors
    assert error.line == 5
    assert error.path == "playbooks[0].do[0]"


def test_unsafe_yaml_is_refused(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text("version: !!python/object:os.system 1\n", encoding="utf-8")
    with pytest.raises(PolicyFileError):
        load_policy(file)


def test_warnings() -> None:
    document = yaml.safe_load(
        """
version: 1
mode: observe
allow:
  - {id: old, rule: PRH-NOPE-001, match: {host: a}, reason: lab, owner: me, expires: 2026-01-01}
playbooks:
  - {id: killer, when: {rule: PRH-PROC-001}, do: [kill_process], mode: enforce}
  - {id: typo, when: {rule: PRH-PORC-*}, do: [alert]}
"""
    )
    policy, errors = parse_policy(document)
    assert errors == []
    assert policy is not None
    notes = {
        (w.item, w.message.split(";")[0]) for w in policy_warnings(policy, RULES, date(2026, 12, 1))
    }
    assert ("old", "expired on 2026-01-01 (owner: me)") in notes
    assert ("old", "names rule 'PRH-NOPE-001', which is not loaded") in notes
    assert ("killer", "mode enforce is capped by the global mode observe") in notes
    assert ("killer", "kill_process cannot be undone") in notes
    assert ("typo", "rule PRH-PORC-* matches no loaded rule yet") in notes


def test_enforce_mode_warns() -> None:
    policy, _ = parse_policy({"version": 1, "mode": "enforce"})
    assert policy is not None
    assert [w.item for w in policy_warnings(policy, RULES, date(2026, 12, 1))] == ["mode"]


@pytest.mark.parametrize(
    ("text", "seconds"), [("30s", 30), ("15m", 900), ("2h", 7200), ("1d", 86400)]
)
def test_durations(text: str, seconds: int) -> None:
    span = parse_duration(text)
    assert span.total_seconds() == seconds
    assert format_duration(span) == text


@pytest.mark.parametrize("text", ["", "0m", "1w", "1.5h", "m", "-1m", "1 m"])
def test_bad_durations(text: str) -> None:
    with pytest.raises(ValueError, match="invalid duration"):
        parse_duration(text)


def test_actions_name_their_targets() -> None:
    assert {a.target.value for a in Action} == {"none", "process", "file", "address", "agent"}


def test_guard_section() -> None:
    policy, errors = parse_policy(
        {
            "version": 1,
            "guard": {"bulk_delete_files": 25, "velocity": {"actions": 12, "per": "30s"}},
        }
    )
    assert errors == []
    assert policy is not None
    assert policy.guard_bulk_delete_files == 25
    assert policy.guard_velocity_actions == 12
    assert policy.guard_velocity_window == timedelta(seconds=30)
    assert DEFAULT_POLICY.guard_velocity_actions == 40
    assert (DEFAULT_POLICY.guard_snapshot_file_mb, DEFAULT_POLICY.guard_snapshot_total_mb) == (
        32,
        1024,
    )
    snapshots = {"max_file_mb": 8, "max_action_mb": 16, "max_total_mb": 256, "keep_days": 3}
    chosen, problems = parse_policy({"version": 1, "guard": {"snapshots": snapshots}})
    assert problems == []
    assert chosen is not None
    assert (
        chosen.guard_snapshot_file_mb,
        chosen.guard_snapshot_action_mb,
        chosen.guard_snapshot_total_mb,
        chosen.guard_snapshot_keep_days,
    ) == (8, 16, 256, 3)
    _, wrong = parse_policy({"version": 1, "guard": {"snapshots": {"keep_days": 0}}})
    assert {e.path for e in wrong} == {("guard", "snapshots", "keep_days")}
    _, bad = parse_policy({"version": 1, "guard": {"velocity": {"per": "2h"}, "other": 1}})
    assert {e.path for e in bad} == {("guard", "velocity", "per"), ("guard", "other")}
