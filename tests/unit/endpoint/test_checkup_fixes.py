# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Security fixes (step 47b) on a fake hardener: every fix applies and undoes to exactly what
was there; refusals, Windows ignoring a change, failures half-way and the journal. No real PC
setting is read or changed (R8)."""

from typing import Any

import pytest

from prohori.endpoint.checkup import Status, WindowsVersion, filtered_dns
from prohori.endpoint.checkup import checks as c
from prohori.endpoint.checkup.fixes import (
    FIX_IDS,
    FIXES,
    RECORD_KIND,
    ActionState,
    Fixer,
    Journal,
    Kind,
    Outcome,
    Setting,
)

PRO = WindowsVersion("Professional", 26300, 7300)
HOME = WindowsVersion("Core", 26300, 7300)
OLD_SERVER = WindowsVersion("ServerDatacenter", 20348, 100, server=True)


class FakeHardener:
    """Settings in a dict. ``ignore`` holds targets Windows silently does not change (Tamper
    Protection, a policy); ``fail_on`` a target whose write raises."""

    def __init__(self, windows: WindowsVersion = PRO, values: dict[str, Any] | None = None) -> None:
        self.version = windows
        self.values: dict[str, Any] = dict(values or {})
        self.ignore: set[str] = set()
        self.fail_on: str | None = None
        self.writes: list[tuple[str, Any]] = []

    def windows(self) -> WindowsVersion:
        return self.version

    def read(self, setting: Setting) -> Any:
        return self.values.get(setting.target)

    def write(self, setting: Setting, value: Any) -> None:
        if setting.target == self.fail_on:
            msg = "access is denied"
            raise OSError(msg)
        self.writes.append((setting.target, value))
        if setting.target in self.ignore:
            return
        if value == filtered_dns.QUAD9:
            value = filtered_dns.wished(self.values[setting.target])
        if value is None:
            self.values.pop(setting.target, None)
        else:
            self.values[setting.target] = value


def weak_pc() -> dict[str, Any]:
    """A PC where every fix has something to change."""
    values: dict[str, Any] = {
        "DisableRealtimeMonitoring": True,
        "MAPSReporting": 0,
        "PUAProtection": 0,
        "EnableControlledFolderAccess": 2,
        "EnableNetworkProtection": 0,
        c.REG_SMARTSCREEN: {"type": "string", "data": "Off"},
        c.REG_LSA_PPL: {"type": "dword", "data": 0},
        c.REG_UAC_LUA: {"type": "dword", "data": 0},
        c.REG_UAC_ADMIN_PROMPT: {"type": "dword", "data": 0},
        c.REG_RDP_DENY: {"type": "dword", "data": 0},
        c.REG_REMOTE_REGISTRY: {"type": "dword", "data": 2},
        "SMB1Protocol": "Enabled",
        "MicrosoftWindowsPowerShellV2Root": "Enabled",
        "{0CCE922B-69AE-11D9-BED3-505054503030}": {"success": False, "failure": True},
        "Security": 20 * 1024 * 1024,
        "every network adapter": {
            "{CARD}": {"v4": {"servers": ["192.0.2.53"], "doh": {}}, "v6": None}
        },
        sorted(c.STANDARD_ASR_RULES)[0]: 2,  # audit mode before
    }
    for profile in ("Domain", "Private", "Public"):
        values[f"{profile}:Enabled"] = "False" if profile == "Public" else "True"
        values[f"{profile}:LogBlocked"] = "NotConfigured"
    return values


class Rig:
    def __init__(self, windows: WindowsVersion = PRO, values: dict[str, Any] | None = None) -> None:
        self.hardener = FakeHardener(windows, weak_pc() if values is None else values)
        self.records: list[dict[str, Any]] = []
        self.status: Status | None = Status.OK
        self.journal = Journal()
        self.locked = 0
        self.fixer = Fixer(
            self.hardener, self.record, lambda _id: self.status, self.journal, lock=self.lock()
        )

    def record(self, data: dict[str, Any]) -> str:
        self.records.append(data)
        return f"2026-12-06T09:00:{len(self.records):02d}Z"

    def lock(self) -> Any:
        rig = self

        class _Lock:
            def __enter__(self) -> None:
                rig.locked += 1

            def __exit__(self, *_exc: object) -> None:
                return None

        return _Lock()

    def phases(self) -> list[str]:
        return [r["phase"] for r in self.records]


@pytest.mark.parametrize("fix_id", FIX_IDS)
def test_every_fix_applies_and_undoes_to_exactly_what_was_there(fix_id: str) -> None:
    rig = Rig()
    before = dict(rig.hardener.values)
    done = rig.fixer.apply(FIXES[fix_id])
    assert done.outcome is Outcome.DONE, done
    assert done.action is not None
    assert done.action.startswith("hf-")
    assert done.restart is FIXES[fix_id].restart
    for setting in FIXES[fix_id].settings:
        assert setting.matches(rig.hardener.values.get(setting.target)), setting
    assert rig.fixer.apply(FIXES[fix_id]).outcome is Outcome.ALREADY
    undone = rig.fixer.undo(FIXES[fix_id])
    assert undone.outcome is Outcome.UNDONE, undone
    assert rig.hardener.values == before
    assert rig.phases() == ["intent", "done", "undo_intent", "undone"]
    assert rig.fixer.undo(FIXES[fix_id]).outcome is Outcome.NOTHING_TO_UNDO


def test_fixes_cover_only_undoable_hklm_changes() -> None:
    assert set(FIX_IDS) <= set(c.CHECK_IDS)
    for name in (
        "defender-tamper",
        "smart-app-control",
        "secure-boot",
        "tpm",
        "kernel-dma",
        "device-encryption",
        "sign-in-after-sleep",
        "local-admin",
        "windows-update",
    ):
        assert name not in FIXES
    for fix in FIXES.values():
        assert fix.summary.endswith(".")
        for setting in fix.settings:
            if setting.kind is Kind.REGISTRY:
                assert setting.target.startswith("HKLM\\"), setting
    assert FIXES["lsa-protection"].settings[0].desired == {"type": "dword", "data": 2}
    assert {s.desired for s in FIXES["smb1"].settings} == {"Disabled"}


def test_a_value_that_did_not_exist_is_deleted_again_not_set_to_zero() -> None:
    rig = Rig(values={})
    rig.fixer.apply(FIXES["script-block-logging"])
    assert rig.hardener.values == {c.REG_SCRIPT_BLOCK: {"type": "dword", "data": 1}}
    rig.fixer.undo(FIXES["script-block-logging"])
    assert rig.hardener.values == {}
    assert rig.hardener.writes[-1] == (c.REG_SCRIPT_BLOCK, None)


def test_only_settings_not_yet_right_are_changed_and_recorded() -> None:
    values = weak_pc()
    values["Domain:LogBlocked"] = "True"
    rig = Rig(values=values)
    done = rig.fixer.apply(FIXES["firewall-logging"])
    assert [ch.setting.target for ch in done.changes] == ["Private:LogBlocked", "Public:LogBlocked"]
    assert [ch["previous"] for ch in rig.records[0]["changes"]] == ["NotConfigured"] * 2


def test_asr_rules_are_added_one_by_one_and_others_kept() -> None:
    rig = Rig()
    rig.hardener.values["11111111-2222-3333-4444-555555555555"] = 1
    rig.fixer.apply(FIXES["asr-rules"])
    rig.fixer.undo(FIXES["asr-rules"])
    first, *others = sorted(c.STANDARD_ASR_RULES)
    assert rig.hardener.values[first] == 2  # its audit mode came back
    assert all(rule not in rig.hardener.values for rule in others)  # added, then removed
    assert rig.hardener.values["11111111-2222-3333-4444-555555555555"] == 1


def test_audit_keeps_the_failure_flag_and_log_size_only_grows() -> None:
    rig = Rig()
    rig.fixer.apply(FIXES["command-line-auditing"])
    guid = "{0CCE922B-69AE-11D9-BED3-505054503030}"
    assert rig.hardener.values[guid] == {"success": True, "failure": True}
    big = Rig(values={"Security": 512 * 1024 * 1024})
    assert big.fixer.apply(FIXES["security-log-size"]).outcome is Outcome.ALREADY


def test_features_removed_or_disabled_need_nothing() -> None:
    for state in ("Disabled", "DisabledWithPayloadRemoved", "", None):
        rig = Rig(values={"SMB1Protocol": state})
        assert rig.fixer.apply(FIXES["smb1"]).outcome is Outcome.ALREADY, state


@pytest.mark.parametrize(
    ("fix_id", "windows", "reason"),
    [
        ("asr-rules", HOME, "Windows Home"),
        ("remote-desktop", HOME, "Windows Home"),
        ("lsa-protection", WindowsVersion("Core", 19045, 1), "22H2"),
        ("lsa-protection", OLD_SERVER, "22H2"),
    ],
)
def test_fixes_not_offered_on_this_windows_are_refused(
    fix_id: str, windows: WindowsVersion, reason: str
) -> None:
    rig = Rig(windows=windows)
    found = rig.fixer.apply(FIXES[fix_id])
    assert found.outcome is Outcome.REFUSED
    assert reason in found.detail
    assert rig.records == []
    assert rig.hardener.writes == []


def test_a_policy_that_controls_the_setting_refuses_the_fix() -> None:
    values = weak_pc()
    values[c.REG_SMARTSCREEN_POLICY] = {"type": "dword", "data": 0}
    rig = Rig(values=values)
    found = rig.fixer.apply(FIXES["smartscreen"])
    assert found.outcome is Outcome.REFUSED
    assert "Group Policy" in found.detail


def test_a_change_windows_ignores_is_put_back_and_reported() -> None:
    rig = Rig()
    rig.hardener.ignore.add("Public:Enabled")
    before = dict(rig.hardener.values)
    found = rig.fixer.apply(FIXES["firewall"])
    assert found.outcome is Outcome.NOT_ACCEPTED
    assert "Firewall, Public profile" in found.detail
    assert rig.hardener.values == before
    assert rig.phases() == ["intent", "not_accepted"]
    assert rig.journal.in_effect() == []


def test_a_check_still_failing_afterwards_puts_everything_back() -> None:
    rig = Rig()
    rig.status = Status.WEAK  # Tamper Protection undid it behind the setting's back
    before = dict(rig.hardener.values)
    found = rig.fixer.apply(FIXES["defender-cloud"])
    assert found.outcome is Outcome.NOT_ACCEPTED
    assert "the check still says weak" in found.detail
    assert rig.hardener.values == before


def test_restart_fixes_are_not_checked_again_at_once() -> None:
    rig = Rig()
    rig.status = Status.WEAK
    found = rig.fixer.apply(FIXES["memory-integrity"])
    assert found.outcome is Outcome.DONE
    assert "after a restart" in found.detail


def test_a_failure_half_way_puts_back_what_was_written() -> None:
    rig = Rig()
    rig.hardener.fail_on = c.REG_UAC_ADMIN_PROMPT
    before = dict(rig.hardener.values)
    found = rig.fixer.apply(FIXES["uac"])
    assert found.outcome is Outcome.FAILED
    assert "access is denied" in found.detail
    assert rig.hardener.values == before
    assert rig.phases() == ["intent", "failed"]


def test_an_undo_that_cannot_put_back_says_what() -> None:
    rig = Rig()
    rig.fixer.apply(FIXES["remote-registry"])
    rig.hardener.ignore.add(c.REG_REMOTE_REGISTRY)
    found = rig.fixer.undo(FIXES["remote-registry"])
    assert found.outcome is Outcome.FAILED
    assert "Remote Registry service start" in found.detail
    assert rig.journal.latest("remote-registry") is not None  # still in effect


def test_an_undo_leaves_what_somebody_set_since() -> None:
    rig = Rig()
    rig.fixer.apply(FIXES["autorun"])
    target = c.REG_AUTORUN_TYPES[0]
    rig.hardener.values[target] = {"type": "dword", "data": 0x95}
    found = rig.fixer.undo(FIXES["autorun"])
    assert found.outcome is Outcome.UNDONE
    assert "changed by somebody since" in found.detail
    assert rig.hardener.values[target] == {"type": "dword", "data": 0x95}


def test_every_record_is_written_under_the_lock() -> None:
    rig = Rig()
    rig.fixer.apply(FIXES["autorun"])
    rig.fixer.undo(FIXES["autorun"])
    assert rig.locked == len(rig.records) == 4


def test_the_journal_replays_from_audit_records() -> None:
    rig = Rig()
    rig.fixer.apply(FIXES["autorun"])
    rig.hardener.values[c.REG_AUTORUN_TYPES[0]] = {"type": "dword", "data": 0x91}  # user undid it
    rig.fixer.apply(FIXES["autorun"])  # a second fix replaces the first
    rig.fixer.apply(FIXES["defender-pua"])
    rig.fixer.undo(FIXES["defender-pua"])
    records = [{"kind": RECORD_KIND, "time": f"t{i}", "data": d} for i, d in enumerate(rig.records)]
    records.insert(0, {"kind": "action", "data": {"id": "x"}})  # other kinds are ignored
    journal = Journal.replay(records)
    states = sorted((a.fix, a.state) for a in journal.actions.values())
    assert states == [
        ("autorun", ActionState.ACTIVE),
        ("autorun", ActionState.REPLACED),
        ("defender-pua", ActionState.UNDONE),
    ]
    assert [a.fix for a in journal.in_effect()] == ["autorun"]
    assert journal.in_effect()[0].time == "t2"


def test_an_intent_without_outcome_is_pending_and_can_be_undone() -> None:
    journal = Journal.replay(
        [
            {
                "kind": RECORD_KIND,
                "time": "t",
                "data": {
                    "phase": "intent",
                    "action": "hf-1",
                    "fix": "autorun",
                    "changes": [
                        {
                            "kind": "registry",
                            "target": c.REG_AUTORUN_TYPES[0],
                            "label": "AutoRun",
                            "previous": None,
                            "desired": {"type": "dword", "data": 255},
                        }
                    ],
                },
            }
        ]
    )
    assert journal.actions["hf-1"].state is ActionState.PENDING
    rig = Rig(values={c.REG_AUTORUN_TYPES[0]: {"type": "dword", "data": 255}})
    rig.journal.actions.update(journal.actions)
    assert rig.fixer.undo(FIXES["autorun"]).outcome is Outcome.UNDONE
    assert rig.hardener.values == {}


def test_results_serialize() -> None:
    rig = Rig()
    found = rig.fixer.apply(FIXES["defender-pua"]).as_dict()
    assert found["ok"] is True
    assert found["outcome"] == "done"
    assert found["changes"][0]["previous"] == 0
    assert FIXES["smb1"].as_dict()["restart"] is True
