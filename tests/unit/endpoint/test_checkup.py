# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The security checkup (step 47a) against scripted machine states. No real PC is read (R8):
every state below is a set of facts built by hand."""

from datetime import UTC, datetime
from typing import Any

import pytest

from prohori.endpoint.checkup import (
    CHECK_IDS,
    CHECKS,
    Facts,
    Reason,
    Status,
    Unreadable,
    WindowsVersion,
    attention_order,
    registry_values,
    run_checks,
)
from prohori.endpoint.checkup import checks as c
from prohori.endpoint.checkup.collect import (
    FEATURES,
    REG_BUILD,
    REG_EDITION,
    REG_INSTALLATION,
    REG_UBR,
    SECTIONS,
    encoded_command,
    facts_from_probe,
    parse_probe_output,
    probe_script,
    split_registry_path,
    windows_version,
)

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
PRO_26H2 = WindowsVersion("Professional", 26300, 7300, False, "Windows 10 Pro", "26H2")
HOME_24H2_OLD = WindowsVersion("Core", 26100, 4000, False, "Windows 10 Home", "24H2")
SERVER = WindowsVersion("ServerDatacenter", 26100, 8000, True, "Windows Server 2025 Datacenter")
DENIED = Unreadable(Reason.NEEDS_ADMIN, "access denied")
FAILED = Unreadable(Reason.FAILED, "boom")


def hardened() -> dict[str, Any]:
    """The facts of a well-protected Windows 11 Pro PC: every check is OK."""
    reg = {
        c.REG_SMARTSCREEN: "Warn",
        c.REG_SAC: 1,
        c.REG_LSA_PPL: 2,
        c.REG_DRIVER_BLOCKLIST: 1,
        c.REG_SECURE_BOOT: 1,
        c.REG_UAC_LUA: 1,
        c.REG_UAC_ADMIN_PROMPT: 5,
        c.REG_UAC_SECURE_DESKTOP: 1,
        c.REG_WU_SERVICE: 3,
        c.REG_RDP_DENY: 1,
        c.REG_REMOTE_REGISTRY: 4,
        c.REG_SCRIPT_BLOCK: 1,
        c.REG_CMDLINE: 1,
        c.REG_AUTORUN_TYPES[0]: 0xFF,
        c.REG_DOH_POLICY: 3,
        c.REG_WSL: "{1}",
        c.REG_SECURITY_LOG_SIZE: 256 * 1024 * 1024,
    }
    values: dict[str, Any] = {f"reg:{k}": v for k, v in reg.items()}
    values.update(
        {
            "defender.status": {
                "AMServiceEnabled": True,
                "AntivirusEnabled": True,
                "RealTimeProtectionEnabled": True,
                "IsTamperProtected": True,
                "AntivirusSignatureAge": 0,
                "AMRunningMode": "Normal",
            },
            "defender.prefs": {
                "MAPSReporting": 2,
                "PUAProtection": 1,
                "EnableControlledFolderAccess": 1,
                "EnableNetworkProtection": 1,
                "AttackSurfaceReductionRules_Ids": [r.upper() for r in c.STANDARD_ASR_RULES],
                "AttackSurfaceReductionRules_Actions": [1, 1, 6],
            },
            "av.products": ["Windows Defender"],
            "firewall": [
                {"Name": n, "Enabled": "True", "LogBlocked": "True"}
                for n in ("Domain", "Private", "Public")
            ],
            "deviceguard": {"SecurityServicesConfigured": [2], "SecurityServicesRunning": [2]},
            "tpm": {"present": True, "ready": True, "version": "2.0"},
            "bitlocker": {"protection": "on"},
            "update": {"days": 9},
            "feature.SMB1Protocol": "Disabled",
            "feature.MicrosoftWindowsPowerShellV2Root": "DisabledWithPayloadRemoved",
            "dma": True,
            "sleep.sign_in": {"plugged_in": True, "battery": True},
            "wsl.limits": {"memory": "4GB", "processors": "2"},
            "backup": {"file_history_days": 2, "onedrive": False},
            "user.is_admin": False,
            "doh.interfaces": 0,
            "audit.process_creation": True,
        }
    )
    return values


def facts(
    changes: dict[str, Any] | None = None,
    *,
    windows: WindowsVersion = PRO_26H2,
    drop: tuple[str, ...] = (),
) -> Facts:
    values = hardened()
    values.update(changes or {})
    for name in drop:
        values.pop(name, None)
    return Facts(values, windows, elevated=True)


def result(check_id: str, state: Facts) -> Any:
    (found,) = run_checks(state, [check_id])
    return found


def reg(path: str) -> str:
    return f"reg:{path}"


def test_a_hardened_pc_passes_every_check() -> None:
    results = run_checks(facts())
    assert [r.id for r in results] == list(CHECK_IDS)
    assert {r.id: r.status for r in results if r.status is not Status.OK} == {}
    assert attention_order(results) == []


def test_check_ids_are_unique_and_registry_paths_are_valid() -> None:
    assert len(set(CHECK_IDS)) == len(CHECKS) >= 30
    for path in registry_values():
        split_registry_path(path)
    for check in CHECKS:
        assert check.why.endswith(".")
        assert check.fix


@pytest.mark.parametrize(
    ("check_id", "changes", "status", "state"),
    [
        (
            "defender-realtime",
            {"defender.status": {"RealTimeProtectionEnabled": False}},
            Status.AT_RISK,
            "off",
        ),
        ("defender-cloud", {"defender.prefs": {"MAPSReporting": 0}}, Status.AT_RISK, "off"),
        (
            "defender-tamper",
            {"defender.status": {"IsTamperProtected": False}},
            Status.AT_RISK,
            "off",
        ),
        ("defender-pua", {"defender.prefs": {"PUAProtection": 2}}, Status.WEAK, "audit only"),
        ("defender-pua", {"defender.prefs": {"PUAProtection": 0}}, Status.WEAK, "off"),
        (
            "defender-signatures",
            {"defender.status": {"AntivirusSignatureAge": 5}},
            Status.WEAK,
            "5 day",
        ),
        (
            "defender-signatures",
            {"defender.status": {"AntivirusSignatureAge": 30}},
            Status.AT_RISK,
            "30 day",
        ),
        (
            "defender-signatures",
            {"defender.status": {"AntivirusSignatureAge": 65535}},
            Status.AT_RISK,
            "never",
        ),
        (
            "controlled-folder-access",
            {"defender.prefs": {"EnableControlledFolderAccess": 0}},
            Status.WEAK,
            "off",
        ),
        (
            "controlled-folder-access",
            {"defender.prefs": {"EnableControlledFolderAccess": 2}},
            Status.WEAK,
            "audit",
        ),
        (
            "network-protection",
            {"defender.prefs": {"EnableNetworkProtection": 0}},
            Status.WEAK,
            "off",
        ),
        (
            "network-protection",
            {"defender.prefs": {"EnableNetworkProtection": 2}},
            Status.WEAK,
            "audit",
        ),
        ("smartscreen", {reg(c.REG_SMARTSCREEN): "Off"}, Status.AT_RISK, "off"),
        ("smartscreen", {reg(c.REG_SMARTSCREEN_POLICY): 0}, Status.AT_RISK, "policy"),
        ("smart-app-control", {reg(c.REG_SAC): 2}, Status.OK, "evaluation"),
        ("smart-app-control", {reg(c.REG_SAC): 0}, Status.WEAK, "off"),
        (
            "firewall-logging",
            {"firewall": [{"Name": "Public", "Enabled": "True", "LogBlocked": "False"}]},
            Status.WEAK,
            "not logged",
        ),
        ("encrypted-dns", {reg(c.REG_DOH_POLICY): None}, Status.WEAK, "unencrypted"),
        ("encrypted-dns", {reg(c.REG_DOH_POLICY): None, "doh.interfaces": 2}, Status.OK, "2 DNS"),
        ("encrypted-dns", {reg(c.REG_DOH_POLICY): 1}, Status.WEAK, "policy"),
        (
            "memory-integrity",
            {"deviceguard": {"SecurityServicesConfigured": [2], "SecurityServicesRunning": []}},
            Status.WEAK,
            "restart",
        ),
        (
            "memory-integrity",
            {"deviceguard": {"SecurityServicesConfigured": [], "SecurityServicesRunning": [1]}},
            Status.WEAK,
            "off",
        ),
        ("memory-integrity", {"deviceguard": DENIED, reg(c.REG_HVCI_STATE): 1}, Status.OK, "on"),
        ("lsa-protection", {reg(c.REG_LSA_PPL): 0}, Status.WEAK, "off"),
        ("driver-blocklist", {reg(c.REG_DRIVER_BLOCKLIST): 0}, Status.AT_RISK, "off"),
        ("driver-blocklist", {reg(c.REG_DRIVER_BLOCKLIST): None}, Status.OK, "default"),
        ("secure-boot", {reg(c.REG_SECURE_BOOT): 0}, Status.AT_RISK, "off"),
        ("secure-boot", {reg(c.REG_SECURE_BOOT): None}, Status.WEAK, "legacy BIOS"),
        ("tpm", {"tpm": {"present": False}}, Status.WEAK, "no TPM"),
        (
            "tpm",
            {"tpm": {"present": True, "ready": False, "version": "2.0"}},
            Status.WEAK,
            "not ready",
        ),
        ("tpm", {"tpm": {"present": True, "ready": None, "version": None}}, Status.OK, "present"),
        ("kernel-dma", {"dma": False}, Status.WEAK, "off"),
        (
            "sign-in-after-sleep",
            {"sleep.sign_in": {"plugged_in": False, "battery": True}},
            Status.WEAK,
            "(plugged in)",
        ),
        (
            "sign-in-after-sleep",
            {"sleep.sign_in": {"plugged_in": False, "battery": False}},
            Status.WEAK,
            "plugged in and on battery",
        ),
        ("sign-in-after-sleep", {reg(c.REG_DELAY_LOCK): 0xFFFFFFFF}, Status.WEAK, "not asked"),
        ("sign-in-after-sleep", {reg(c.REG_DELAY_LOCK): 0}, Status.OK, "asked for"),
        ("sign-in-after-sleep", {"sleep.sign_in": FAILED}, Status.UNKNOWN, ""),
        ("sign-in-after-sleep", {"sleep.sign_in": None}, Status.UNKNOWN, "not reported"),
        ("container-limits", {reg(c.REG_WSL): None}, Status.NOT_APPLICABLE, "no containers"),
        ("container-limits", {reg(c.REG_WSL): "{1}"}, Status.OK, "4GB of memory and 2"),
        (
            "container-limits",
            {reg(c.REG_WSL): "{1}", "wsl.limits": {"processors": ""}},
            Status.WEAK,
            "for processors",
        ),
        ("container-limits", {"wsl.limits": {"memory": "", "processors": ""}}, Status.WEAK, "and"),
        ("container-limits", {"wsl.limits": FAILED}, Status.UNKNOWN, ""),
        ("device-encryption", {"bitlocker": {"protection": "off"}}, Status.WEAK, "off"),
        ("device-encryption", {"bitlocker": {"protection": "suspended"}}, Status.WEAK, "suspended"),
        ("device-encryption", {"bitlocker": {"protection": "encrypting"}}, Status.OK, "encrypting"),
        ("windows-update", {"update": {"days": 50}}, Status.WEAK, "50 day"),
        ("windows-update", {"update": {"days": 90}}, Status.AT_RISK, "90 day"),
        ("windows-update", {reg(c.REG_WU_SERVICE): 4}, Status.AT_RISK, "disabled"),
        ("windows-update", {reg(c.REG_WU_NO_AUTO): 1}, Status.WEAK, "policy"),
        ("windows-update", {"update": {"days": None}}, Status.UNKNOWN, "no update history"),
        ("uac", {reg(c.REG_UAC_LUA): 0}, Status.AT_RISK, "off"),
        ("uac", {reg(c.REG_UAC_ADMIN_PROMPT): 0}, Status.AT_RISK, "never asked"),
        ("uac", {reg(c.REG_UAC_SECURE_DESKTOP): 0}, Status.WEAK, "secure desktop"),
        ("uac", {reg(c.REG_UAC_ADMIN_PROMPT): 2}, Status.OK, "always notify"),
        ("local-admin", {"user.is_admin": True}, Status.WEAK, "administrator"),
        ("smb1", {"feature.SMB1Protocol": "Enabled"}, Status.AT_RISK, "installed"),
        ("remote-desktop", {reg(c.REG_RDP_DENY): 0}, Status.WEAK, "sign in"),
        (
            "remote-desktop",
            {reg(c.REG_RDP_DENY): 0, reg(c.REG_RDP_NLA): 0},
            Status.AT_RISK,
            "Network Level",
        ),
        ("remote-registry", {reg(c.REG_REMOTE_REGISTRY): 2}, Status.WEAK, "automatically"),
        ("remote-registry", {reg(c.REG_REMOTE_REGISTRY): None}, Status.OK, "not installed"),
        (
            "powershell-2",
            {"feature.MicrosoftWindowsPowerShellV2Root": "Enabled"},
            Status.AT_RISK,
            "installed",
        ),
        ("script-block-logging", {reg(c.REG_SCRIPT_BLOCK): None}, Status.WEAK, "suspicious"),
        ("command-line-auditing", {reg(c.REG_CMDLINE): 0}, Status.WEAK, "without"),
        ("command-line-auditing", {"audit.process_creation": False}, Status.WEAK, "not logged"),
        (
            "command-line-auditing",
            {"audit.process_creation": DENIED},
            Status.NEEDS_ADMIN,
            "administrator",
        ),
        (
            "command-line-auditing",
            {"audit.process_creation": DENIED, reg(c.REG_CMDLINE): None},
            Status.WEAK,
            "not recorded",
        ),
        ("autorun", {reg(c.REG_AUTORUN_TYPES[0]): 0x91}, Status.WEAK, "some kinds"),
        (
            "autorun",
            {reg(c.REG_AUTORUN_TYPES[0]): None, reg(c.REG_AUTORUN_OFF[1]): 1},
            Status.OK,
            "every",
        ),
        ("security-log-size", {reg(c.REG_SECURITY_LOG_SIZE): None}, Status.WEAK, "20 MB"),
    ],
)
def test_each_check_flags_what_is_wrong(
    check_id: str, changes: dict[str, Any], status: Status, state: str
) -> None:
    values = hardened()
    for name, value in changes.items():
        if isinstance(value, dict) and isinstance(values.get(name), dict):
            value = {**values[name], **value}
        values[name] = value
    found = result(check_id, Facts(values, PRO_26H2, elevated=True))
    assert found.status is status, found
    assert state in found.state
    if status in {Status.WEAK, Status.AT_RISK}:
        assert found.advice


def test_the_firewall_says_which_profile_is_off() -> None:
    profiles = [
        {"Name": "Domain", "Enabled": "True", "LogBlocked": "True"},
        {"Name": "Public", "Enabled": "False", "LogBlocked": "True"},
    ]
    found = result("firewall", facts({"firewall": profiles}))
    assert found.status is Status.AT_RISK
    assert found.state == "off for Public"
    assert result("firewall-logging", facts({"firewall": profiles})).status is Status.OK


def test_asr_counts_the_standard_rules() -> None:
    prefs = hardened()["defender.prefs"] | {
        "AttackSurfaceReductionRules_Ids": [sorted(c.STANDARD_ASR_RULES)[0], "abc"],
        "AttackSurfaceReductionRules_Actions": [1, 1],
    }
    found = result("asr-rules", facts({"defender.prefs": prefs}))
    assert found.status is Status.WEAK
    assert found.state == "1 of 3 standard rules on, 2 in all"
    audit = prefs | {"AttackSurfaceReductionRules_Actions": [2, 2]}
    assert "0 of 3" in result("asr-rules", facts({"defender.prefs": audit})).state


def test_another_antivirus_in_charge() -> None:
    passive = hardened()["defender.status"] | {"AMRunningMode": "Passive Mode"}
    state = facts({"defender.status": passive, "av.products": ["Windows Defender", "Example AV"]})
    assert (
        result("defender-realtime", state).state == "protected by Example AV (Defender is passive)"
    )
    for check_id in ("defender-cloud", "defender-pua", "controlled-folder-access", "asr-rules"):
        assert result(check_id, state).status is Status.NOT_APPLICABLE
    alone = facts({"defender.status": passive, "av.products": None})
    assert result("defender-realtime", alone).status is Status.WEAK
    gone = facts({"defender.status": FAILED, "av.products": ["Example AV"]})
    assert result("defender-realtime", gone).status is Status.OK
    nothing = facts({"defender.status": None, "av.products": None})
    assert result("defender-realtime", nothing).status is Status.AT_RISK


def test_home_edition_has_no_asr_or_remote_desktop() -> None:
    state = facts({reg(c.REG_RDP_DENY): 0}, windows=HOME_24H2_OLD)
    assert result("asr-rules", state).status is Status.NOT_APPLICABLE
    assert result("remote-desktop", state).status is Status.NOT_APPLICABLE


@pytest.mark.parametrize(
    ("windows", "suggested"),
    [
        (PRO_26H2, True),
        (WindowsVersion("Core", 26200, 8246), True),
        (WindowsVersion("Core", 26100, 9000), True),
        (WindowsVersion("Core", 26100, 8245), False),
        (WindowsVersion("Core", 26200, 7000), False),
        (WindowsVersion("Core", 22631, 9999), False),
    ],
)
def test_smart_app_control_is_never_suggested_where_it_needs_a_reset(
    windows: WindowsVersion, suggested: bool
) -> None:
    found = result("smart-app-control", facts({reg(c.REG_SAC): 0}, windows=windows))
    if suggested:
        assert found.status is Status.WEAK
        assert "Smart App Control settings" in found.advice
    else:
        assert found.status is Status.NOT_APPLICABLE
        assert "reset" in found.state
        assert found.advice == ""


def test_smart_app_control_is_windows_11_client_only() -> None:
    assert result("smart-app-control", facts(windows=SERVER)).status is Status.NOT_APPLICABLE


def test_facts_that_need_an_administrator_say_so() -> None:
    state = facts({"tpm": DENIED, "deviceguard": DENIED, reg(c.REG_HVCI_STATE): DENIED})
    assert result("tpm", state).status is Status.NEEDS_ADMIN
    assert result("memory-integrity", state).status is Status.NEEDS_ADMIN
    assert "administrator" in result("tpm", state).state


def test_unreadable_facts_are_unknown_never_guessed() -> None:
    state = facts(
        {
            "firewall": FAILED,
            "bitlocker": Unreadable(Reason.MISSING, "BitLocker is not on this edition"),
            "dma": Unreadable(Reason.MISSING),
            reg(c.REG_UAC_LUA): FAILED,
        }
    )
    assert result("firewall", state).status is Status.UNKNOWN
    assert result("device-encryption", state).state == "BitLocker is not on this edition"
    assert result("kernel-dma", state).status is Status.UNKNOWN
    assert result("uac", state).status is Status.UNKNOWN
    assert result("firewall", facts({"firewall": []})).status is Status.UNKNOWN


def test_missing_facts_are_unknown() -> None:
    state = facts(drop=("defender.status", "defender.prefs", "tpm", "bitlocker", "update", "dma"))
    for check_id in ("defender-cloud", "defender-tamper", "tpm", "device-encryption", "kernel-dma"):
        assert result(check_id, state).status is Status.UNKNOWN, check_id


def test_odd_values_are_unknown_not_a_crash() -> None:
    state = facts({"defender.prefs": "not a dict", "deviceguard": {"SecurityServicesRunning": 5}})
    assert result("defender-cloud", state).status is Status.UNKNOWN
    assert result("memory-integrity", state).status is Status.UNKNOWN


def test_smb1_and_powershell2_fall_back_to_the_registry() -> None:
    base = ("feature.SMB1Protocol", "feature.MicrosoftWindowsPowerShellV2Root")
    clean = facts(drop=base)
    assert result("smb1", clean).status is Status.OK
    assert result("powershell-2", clean).status is Status.OK
    smb1 = facts({reg(c.REG_SMB1_CLIENT): 2}, drop=base)
    assert result("smb1", smb1).state == "the SMBv1 client is installed"
    assert result("smb1", facts({reg(c.REG_SMB1_CLIENT): 4}, drop=base)).status is Status.OK
    assert result("smb1", facts({reg(c.REG_SMB1_SERVER): 1}, drop=base)).status is Status.AT_RISK
    ps2 = facts({reg(c.REG_PS2_ENGINE): "2.0"}, drop=base)
    assert result("powershell-2", ps2).status is Status.AT_RISK
    denied = facts({reg(c.REG_SMB1_CLIENT): DENIED}, drop=base)
    assert result("smb1", denied).status is Status.NEEDS_ADMIN


def test_attention_order_puts_at_risk_and_high_risk_first() -> None:
    state = facts(
        {
            "user.is_admin": True,  # weak, low
            reg(c.REG_LSA_PPL): 0,  # weak, medium
            reg(c.REG_SECURE_BOOT): 0,  # at risk, medium
            reg(c.REG_UAC_LUA): 0,  # at risk, high
        }
    )
    order = [r.id for r in attention_order(run_checks(state))]
    assert order == ["uac", "secure-boot", "lsa-protection", "local-admin"]


def test_results_serialize() -> None:
    found = result("uac", facts({reg(c.REG_UAC_LUA): 0})).as_dict()
    assert found["status"] == "at_risk"
    assert found["risk"] == "high"
    assert found["area"] == "Updates and accounts"
    assert found["advice"]


# ---------------------------------------------------------------- reading Windows' answers


def test_windows_version_from_the_registry() -> None:
    version = windows_version(
        {
            REG_EDITION: "CoreSingleLanguage",
            REG_BUILD: "26300",
            REG_UBR: 7300,
            REG_INSTALLATION: "Client",
        }
    )
    assert version.home
    assert version.windows_11
    assert not version.server
    assert version.build == 26300
    assert version.ubr == 7300
    assert "build 26300.7300" in version.describe()
    assert PRO_26H2.describe() == "Windows 11 Pro 26H2, build 26300.7300"
    assert windows_version({REG_INSTALLATION: "Server", REG_BUILD: "x"}).server
    assert not SERVER.windows_11


def test_registry_paths_split() -> None:
    assert split_registry_path("HKLM\\SOFTWARE\\Key\\Name") == ("HKLM", "SOFTWARE\\Key", "Name")
    for bad in ("HKU\\x\\y", "HKLM\\Name", "nothing"):
        with pytest.raises(ValueError, match="registry value path"):
            split_registry_path(bad)


def test_the_probe_answer_becomes_facts() -> None:
    data = {
        "elevated": False,
        "defender.status": {"RealTimeProtectionEnabled": True},
        "defender.prefs": {"__error": "needs_admin", "detail": "Access denied"},
        "av.products": {"__error": "missing", "detail": "Invalid namespace"},
        "firewall": {"profiles": [{"Name": "Public", "Enabled": "True"}]},
        "deviceguard": {"__error": "weird"},
        "tpm": {"present": True},
        "bitlocker": {"protection": "off"},
        "update": {"last": "2026-11-20T03:00:00Z"},
        "features": {"SMB1Protocol": "Disabled", "MicrosoftWindowsPowerShellV2Root": None},
    }
    found = facts_from_probe(data, NOW)
    assert found["defender.status"] == {"RealTimeProtectionEnabled": True}
    assert found["defender.prefs"] == Unreadable(Reason.NEEDS_ADMIN, "Access denied")
    assert found["av.products"].reason is Reason.MISSING
    assert found["firewall"] == [{"Name": "Public", "Enabled": "True"}]
    assert found["deviceguard"].reason is Reason.FAILED
    assert found["update"]["days"] == 16
    assert found["feature.SMB1Protocol"] == "Disabled"
    assert "feature.MicrosoftWindowsPowerShellV2Root" not in found


def test_update_history_without_a_date() -> None:
    assert facts_from_probe({"update": {"last": None}}, NOW)["update"] == {"days": None}
    assert facts_from_probe({"update": {"last": "soon"}}, NOW)["update"] == {"days": None}
    assert facts_from_probe({"update": "x"}, NOW)["update"] is None


def test_no_probe_answer_makes_every_section_unreadable() -> None:
    found = facts_from_probe(None, NOW, "PowerShell exited with code 1")
    assert set(found) == set(SECTIONS)
    assert all(
        v == Unreadable(Reason.FAILED, "PowerShell exited with code 1") for v in found.values()
    )


def test_probe_output_is_parsed_defensively() -> None:
    assert parse_probe_output('noise {"a": 1}') == {"a": 1}
    assert parse_probe_output("no json") is None
    assert parse_probe_output("{broken") is None
    assert parse_probe_output("[1]") is None


def test_the_probe_script_only_reads() -> None:
    script = probe_script()
    assert "ConvertTo-Json" in script
    for name in SECTIONS:
        assert f"'{name}'" in script
    for feature in FEATURES:
        assert feature in script
    # Every command the script runs reads; none of these may ever appear.
    for verb in ("Set-", "Add-", "Remove-", "Enable-", "Disable-", "New-Item", "Start-", "Stop-"):
        assert verb not in script, verb
    encoded = encoded_command("exit 0")
    assert encoded == "ZQB4AGkAdAAgADAA"


def test_results_and_versions_read_back_from_the_service() -> None:
    from prohori.endpoint.checkup import Result

    shown = facts()
    for found in run_checks(shown):
        assert Result.from_dict(found.as_dict()) == found
    assert WindowsVersion.from_dict(shown.windows.as_dict()) == shown.windows
    with pytest.raises(ValueError, match="not a checkup result"):
        Result.from_dict({"id": "x"})
    with pytest.raises(ValueError, match="not a Windows version"):
        WindowsVersion.from_dict({"build": 1})
    with pytest.raises(ValueError, match="bogus"):
        Result.from_dict({**run_checks(shown)[0].as_dict(), "status": "bogus"})
