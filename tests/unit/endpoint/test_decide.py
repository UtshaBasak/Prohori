# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The decision function: allow entries, first-match playbooks, mode ceiling, never-touch."""

from datetime import UTC, date, datetime
from typing import Any

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from prohori.endpoint.policy import (
    NEVER_TOUCH_NAMES,
    Action,
    Mode,
    Outcome,
    Policy,
    decide,
    never_touch,
    never_touch_reason,
    parse_policy,
    process_key,
)
from prohori.schema import Alert, Severity, SuppressionMark

WHEN = datetime(2026, 10, 24, 9, 0, tzinfo=UTC)
RUNDLL = {"process.pid": "6120", "process.executable": "C:\\Windows\\System32\\rundll32.exe"}


def _alert(
    rule: str = "PRH-PROC-004",
    severity: Severity = Severity.CRITICAL,
    entities: dict[str, str] | None = None,
    **extra: Any,
) -> Alert:
    return Alert(
        detector_id=rule,
        title="test",
        severity=severity,
        event_ids=("evt-1",),
        entities=RUNDLL if entities is None else entities,
        first_seen=WHEN,
        last_seen=WHEN,
        **extra,
    )


def _policy(**document: object) -> Policy:
    policy, errors = parse_policy({"version": 1, **document})
    assert errors == [], errors
    assert policy is not None
    return policy


def _book(book_id: str, rule: str, *, mode: str = "enforce", **more: object) -> dict[str, object]:
    return {"id": book_id, "when": {"rule": rule}, "do": ["suspend_process"], "mode": mode, **more}


ENFORCING = _policy(mode="enforce", playbooks=[_book("all", "*", do=["suspend_process"])])


def test_no_playbook_means_nothing() -> None:
    decision = decide(_alert(), _policy(mode="enforce"))
    assert decision.outcome is Outcome.NOTHING
    assert decision.actions == ()
    assert not decision.acts


@pytest.mark.parametrize(
    ("ceiling", "book", "expected"),
    [
        ("observe", "enforce", Mode.OBSERVE),
        ("ask", "enforce", Mode.ASK),
        ("enforce", "ask", Mode.ASK),
        ("enforce", "enforce", Mode.ENFORCE),
        ("enforce", "observe", Mode.OBSERVE),
    ],
)
def test_global_mode_caps_every_playbook(ceiling: str, book: str, expected: Mode) -> None:
    policy = _policy(mode=ceiling, playbooks=[_book("p", "PRH-PROC-*", mode=book)])
    decision = decide(_alert(), policy)
    assert decision.mode is expected
    assert decision.outcome.value == expected.value
    assert decision.actions == (Action.SUSPEND_PROCESS,)
    assert decision.acts is (expected is not Mode.OBSERVE)


def test_playbook_mode_defaults_to_observe() -> None:
    policy = _policy(
        mode="enforce", playbooks=[{"id": "p", "when": {"rule": "*"}, "do": ["alert"]}]
    )
    assert decide(_alert(), policy).outcome is Outcome.OBSERVE


def test_first_matching_playbook_wins_and_the_rest_are_listed() -> None:
    policy = _policy(
        mode="enforce",
        playbooks=[
            _book("auth", "PRH-AUTH-*"),
            _book("exact", "PRH-PROC-004", do=["block_process_network"]),
            _book("wide", "PRH-PROC-*"),
            _book("star", "*"),
        ],
    )
    decision = decide(_alert(), policy)
    assert decision.playbook is not None
    assert decision.playbook.id == "exact"
    assert decision.actions == (Action.BLOCK_PROCESS_NETWORK,)
    assert decision.also_matched == ("wide", "star")


@pytest.mark.parametrize(
    ("condition", "severity", "matches"),
    [
        (">=high", Severity.CRITICAL, True),
        (">=high", Severity.HIGH, True),
        (">=high", Severity.MEDIUM, False),
        ("high", Severity.CRITICAL, False),
        ("high", Severity.HIGH, True),
        (">= low", Severity.LOW, True),
    ],
)
def test_severity_condition(condition: str, severity: Severity, matches: bool) -> None:
    policy = _policy(
        mode="enforce",
        playbooks=[{**_book("p", "*"), "when": {"rule": "*", "severity": condition}}],
    )
    assert (decide(_alert(severity=severity), policy).playbook is not None) is matches


@pytest.mark.parametrize(
    ("pattern", "rule", "matches"),
    [
        ("PRH-PROC-*", "PRH-PROC-004", True),
        ("PRH-PROC-*", "PRH-PROCX-004", False),
        ("PRH-PROC-*", "prh-proc-004", False),
        ("*-004", "PRH-PROC-004", True),
        ("PRH-PROC", "PRH-PROC-004", False),
    ],
)
def test_rule_patterns_are_case_sensitive_globs(pattern: str, rule: str, matches: bool) -> None:
    policy = _policy(mode="enforce", playbooks=[_book("p", pattern)])
    assert (decide(_alert(rule=rule), policy).playbook is not None) is matches


ALLOW = {
    "id": "onedrive",
    "rule": "PRH-PROC-004",
    "match": {"process.executable|endswith": "\\OneDrive.exe"},
    "reason": "sync",
    "owner": "me",
    "expires": "2026-12-31",
}
ONEDRIVE = {
    "process.pid": "6121",
    "process.executable": "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe",
    "process.signer": "microsoft corporation",
}


def test_allow_entry_stops_the_playbook() -> None:
    policy = _policy(mode="enforce", allow=[ALLOW], playbooks=[_book("p", "*")])
    decision = decide(_alert(entities=ONEDRIVE), policy)
    assert decision.outcome is Outcome.NOTHING
    assert decision.allow is not None
    assert decision.allow.id == "onedrive"
    assert decide(_alert(), policy).outcome is Outcome.ENFORCE  # rundll32 is not allowed


def test_allow_entry_with_signer_needs_that_signer() -> None:
    policy = _policy(
        mode="enforce",
        allow=[{**ALLOW, "signer": "Microsoft Corporation"}],
        playbooks=[_book("p", "*")],
    )
    assert decide(_alert(entities=ONEDRIVE), policy).allow is not None
    unsigned = {k: v for k, v in ONEDRIVE.items() if k != "process.signer"}
    assert decide(_alert(entities=unsigned), policy).outcome is Outcome.ENFORCE
    other = {**ONEDRIVE, "process.signer": "Example Ltd"}
    assert decide(_alert(entities=other), policy).outcome is Outcome.ENFORCE


def test_expired_allow_entry_no_longer_applies() -> None:
    policy = _policy(
        mode="enforce", allow=[{**ALLOW, "expires": "2026-10-23"}], playbooks=[_book("p", "*")]
    )
    assert decide(_alert(entities=ONEDRIVE), policy).outcome is Outcome.ENFORCE


def test_suppressed_alert_gets_no_actions() -> None:
    mark = SuppressionMark(id="lab", reason="lab", owner="me", expires=date(2027, 1, 1))
    decision = decide(_alert(suppression=mark), ENFORCING)
    assert decision.outcome is Outcome.NOTHING
    assert "suppressed by 'lab'" in decision.reasons[0]


def test_freezing_needs_the_process_id() -> None:
    """The program's file alone does not tell which running process is meant."""
    named = {"process.executable": "C:\\Tools\\x.exe"}
    book = _book("p", "*", do=["suspend_process", "lower_priority", "block_process_network"])
    decision = decide(_alert(entities=named), _policy(mode="enforce", playbooks=[book]))
    assert [a.value for a in decision.actions] == ["block_process_network"]
    assert [a.value for a, _ in decision.dropped] == ["suspend_process", "lower_priority"]


def test_actions_without_a_target_are_dropped() -> None:
    policy = _policy(
        mode="enforce",
        playbooks=[
            _book("p", "*", do=["suspend_process", "quarantine_file", "block_address", "alert"])
        ],
    )
    decision = decide(_alert(), policy)
    assert decision.actions == (Action.SUSPEND_PROCESS, Action.ALERT)
    assert [a for a, _ in decision.dropped] == [Action.QUARANTINE_FILE, Action.BLOCK_ADDRESS]
    only_host = decide(
        _alert(entities={"host": "ws01"}),
        _policy(mode="enforce", playbooks=[_book("p", "*", do=["suspend_process"])]),
    )
    assert only_host.outcome is Outcome.NOTHING
    assert only_host.actions == ()


def test_never_touch_process_gets_no_actions() -> None:
    lsass = {"process.executable": "C:\\Windows\\System32\\lsass.exe", "process.pid": "1396"}
    decision = decide(_alert(entities=lsass), ENFORCING)
    assert decision.outcome is Outcome.NOTHING
    assert decision.actions == ()
    assert "never-touch" in decision.reasons[0]


def test_a_never_touch_parent_does_not_protect_its_child() -> None:
    child = {**RUNDLL, "process.parent.executable": "C:\\Windows\\explorer.exe"}
    assert decide(_alert(entities=child), ENFORCING).actions == (Action.SUSPEND_PROCESS,)


def test_name_and_executable_disagreeing_is_still_protected() -> None:
    entities = {"process.name": "foo.exe", "process.executable": "C:\\x\\svchost.exe"}
    assert decide(_alert(entities=entities), ENFORCING).actions == ()


@pytest.mark.parametrize(
    "value",
    [
        "lsass",
        "LSASS.EXE",
        "C:\\Windows\\System32\\lsass.exe",
        "c:/windows/system32/LsAsS.ExE",
        "\\\\?\\C:\\Windows\\System32\\lsass.exe",
        "\\??\\C:\\Windows\\System32\\lsass.exe",
        "C:\\Windows\\System32\\lsass.exe. ",
        "  lsass.exe  ",
    ],
)
def test_process_key_normalises_names(value: str) -> None:
    assert process_key(value) == "lsass"


@pytest.mark.parametrize(
    "entities",
    [
        {"process.pid": "0"},
        {"process.pid": "4"},
        {"process.executable": "C:\\Program Files\\Prohori\\prohori-service.exe"},
        {"process.executable": "c:/program files/prohori/python/python.exe"},
        {"process.name": "MsMpEng.exe"},
    ],
)
def test_system_pids_defender_and_prohori_are_protected(entities: dict[str, str]) -> None:
    assert never_touch_reason(entities) is not None


@pytest.mark.parametrize(
    "entities",
    [
        {"process.pid": "6120"},
        {"process.executable": "C:\\Users\\me\\.venv\\Scripts\\python.exe"},
        {"process.name": "lsass-helper.exe"},
        {"process.parent.name": "lsass.exe"},
        {},
    ],
)
def test_ordinary_processes_are_not_protected(entities: dict[str, str]) -> None:
    assert never_touch_reason(entities) is None


# ---------------------------------------------------------------- property test

_PROTECTED = sorted(NEVER_TOUCH_NAMES)


@st.composite
def _protected_entities(draw: st.DrawFn) -> dict[str, str]:
    """An alert that names a never-touch process in one of the ways a log might."""
    name = draw(st.sampled_from(_PROTECTED))
    cased = "".join(
        c.upper() if flip else c
        for c, flip in zip(
            name, draw(st.lists(st.booleans(), min_size=len(name), max_size=len(name))), strict=True
        )
    )
    exe = cased + draw(st.sampled_from(["", ".exe", ".EXE", ".exe.", ".exe ", "."]))
    folder = draw(
        st.sampled_from(
            [
                "",
                "C:\\Windows\\System32\\",
                "c:/windows/system32/",
                "\\\\?\\C:\\Windows\\",
                "D:\\x\\",
            ]
        )
    )
    which = draw(st.sampled_from(["name", "executable", "both", "pid", "install"]))
    entities: dict[str, str] = {}
    if which in {"name", "both"}:
        entities["process.name"] = exe
    if which in {"executable", "both"}:
        entities["process.executable"] = folder + exe
    if which == "name":
        entities["process.executable"] = draw(st.sampled_from(["", "C:\\Tools\\other.exe"]))
    if which == "pid":
        entities["process.pid"] = draw(st.sampled_from(["0", "4", " 4 "]))
    if which == "install":
        entities["process.executable"] = (
            draw(st.sampled_from(["C:\\Program Files\\Prohori\\", "c:/PROGRAM FILES/prohori/"]))
            + exe
        )
    extra = draw(
        st.dictionaries(
            st.sampled_from(["host", "user.name", "source.ip", "file.path"]),
            st.text(max_size=20),
            max_size=3,
        )
    )
    return {**extra, **entities}


_ANY_POLICY = _policy(
    mode="enforce",
    playbooks=[
        {
            "id": "everything",
            "when": {"rule": "*"},
            "do": [a.value for a in Action],
            "mode": "enforce",
        }
    ],
)


@settings(derandomize=True, max_examples=300, deadline=None)
@given(
    entities=_protected_entities(),
    severity=st.sampled_from(list(Severity)),
    rule=st.sampled_from(["PRH-PROC-004", "PRH-RANSOM-001", "PRH-AUTH-001"]),
)
def test_never_touch_processes_never_get_an_action(
    entities: dict[str, str], severity: Severity, rule: str
) -> None:
    # A name counts only where Windows keeps such a program (ADR-0190).
    assume(not never_touch._elsewhere(entities.get("process.executable", "")))
    decision = decide(_alert(rule=rule, severity=severity, entities=entities), _ANY_POLICY)
    assert decision.actions == ()
    assert decision.outcome is Outcome.NOTHING
    assert not decision.acts


@pytest.mark.parametrize(
    "path",
    [
        "C:\\Users\\me\\AppData\\Local\\Temp\\svchost.exe",
        "c:/users/me/lsass.exe",
        "C:\\ProgramData\\csrss.exe",
        "C:\\Windows\\Temp\\explorer.exe",
        "C:\\Windows\\System32\\spool\\printers\\winlogon.exe",
        "Q:\\Tools\\MsMpEng.exe",
    ],
)
def test_a_borrowed_name_protects_nobody(path: str) -> None:
    assert never_touch_reason({"process.name": path[-9:], "process.executable": path}) is None


@pytest.mark.parametrize(
    "path",
    [
        "C:\\Windows\\System32\\svchost.exe",
        "C:\\Windows\\explorer.exe",
        "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1\\MsMpEng.exe",
        "C:\\Program Files\\Windows Defender\\NisSrv.exe",
        "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe",
        "lsass.exe",
        "",
    ],
)
def test_the_real_ones_and_those_without_a_place_stay_protected(path: str) -> None:
    name = path.rsplit("\\", 1)[-1] or "lsass.exe"
    assert never_touch_reason({"process.name": name, "process.executable": path}) is not None


@pytest.mark.parametrize(
    "path",
    [
        "C:\\Windows\\System32\\sysmon.exe",
        "c:/windows/Sysmon64.exe",
        "\\\\?\\C:\\Windows\\System32\\WUDFHost.exe",
        "C:\\Windows\\servicing\\TrustedInstaller.exe",
    ],
)
def test_what_the_whole_pc_waits_for_is_never_touched(path: str) -> None:
    """A frozen Sysmon held up every program that started, and with them the PC."""
    assert never_touch_reason({"process.executable": path, "process.pid": "77"}) is not None
    copied = "C:\\Users\\me\\AppData\\Local\\Temp\\" + path.replace("/", "\\").rsplit("\\", 1)[-1]
    assert never_touch_reason({"process.executable": copied, "process.pid": "77"}) is None
