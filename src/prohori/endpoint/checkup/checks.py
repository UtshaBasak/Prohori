# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The checks of ``prohori checkup``: pure functions from :class:`~.model.Facts` to results.

Each check reads only facts, never the PC, so it is tested with scripted machine states on every
OS. A check whose facts could not be read says so (needs an administrator, or unknown) instead
of guessing; one that does not exist on this edition says "N/A". Where each fact comes from, and
which editions have it, is in ADR-0071.

**At risk** is kept for protections that are on by default and were turned off, or settings
that are dangerous in themselves (no firewall, no antivirus, UAC off, SMBv1, out-of-date
updates). A protection that is off by default and could get in the way (Controlled Folder
Access, network protection) is **weak** when off, and its advice says what it may break.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from prohori.endpoint.checkup.check import Check, Outcome
from prohori.endpoint.checkup.checks_linux import LINUX_CHECKS
from prohori.endpoint.checkup.checks_macos import MACOS_CHECKS
from prohori.endpoint.checkup.model import (
    Area,
    Facts,
    Reason,
    Result,
    Risk,
    Status,
    System,
    Unreadable,
    WindowsVersion,
)
from prohori.endpoint.lookback.places import OPEN_PLACE

HKLM = "HKLM\\"
HKCU = "HKCU\\"
_POLICIES_SYSTEM = HKLM + "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
_SERVICES = HKLM + "SYSTEM\\CurrentControlSet\\Services"
_CONTROL = HKLM + "SYSTEM\\CurrentControlSet\\Control"
_EXPLORER_POLICY = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"

REG_SMARTSCREEN_POLICY = HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows\\System\\EnableSmartScreen"
REG_SMARTSCREEN = (
    HKLM + "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SmartScreenEnabled"
)
REG_SAC = _CONTROL + "\\CI\\Policy\\VerifiedAndReputablePolicyState"
REG_HVCI_STATE = _CONTROL + "\\CI\\State\\HVCIEnabled"
REG_HVCI_SET = _CONTROL + "\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity\\Enabled"
REG_LSA_PPL = _CONTROL + "\\Lsa\\RunAsPPL"
REG_DRIVER_BLOCKLIST = _CONTROL + "\\CI\\Config\\VulnerableDriverBlocklistEnable"
REG_SECURE_BOOT = _CONTROL + "\\SecureBoot\\State\\UEFISecureBootEnabled"
REG_UAC_LUA = _POLICIES_SYSTEM + "\\EnableLUA"
REG_UAC_ADMIN_PROMPT = _POLICIES_SYSTEM + "\\ConsentPromptBehaviorAdmin"
REG_UAC_SECURE_DESKTOP = _POLICIES_SYSTEM + "\\PromptOnSecureDesktop"
REG_WU_SERVICE = _SERVICES + "\\wuauserv\\Start"
REG_WU_NO_AUTO = HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\\NoAutoUpdate"
REG_SMB1_CLIENT = _SERVICES + "\\mrxsmb10\\Start"
REG_SMB1_SERVER = _SERVICES + "\\LanmanServer\\Parameters\\SMB1"
REG_RDP_DENY = _CONTROL + "\\Terminal Server\\fDenyTSConnections"
REG_RDP_NLA = _CONTROL + "\\Terminal Server\\WinStations\\RDP-Tcp\\UserAuthentication"
REG_REMOTE_REGISTRY = _SERVICES + "\\RemoteRegistry\\Start"
REG_PS2_ENGINE = HKLM + "SOFTWARE\\Microsoft\\PowerShell\\1\\PowerShellEngine\\PowerShellVersion"
REG_SCRIPT_BLOCK = (
    HKLM + "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging"
    "\\EnableScriptBlockLogging"
)
REG_CMDLINE = _POLICIES_SYSTEM + "\\Audit\\ProcessCreationIncludeCmdLine_Enabled"
REG_AUTORUN_TYPES = (
    HKLM + _EXPLORER_POLICY + "\\NoDriveTypeAutoRun",
    HKCU + _EXPLORER_POLICY + "\\NoDriveTypeAutoRun",
)
REG_AUTORUN_OFF = (HKLM + _EXPLORER_POLICY + "\\NoAutorun", HKCU + _EXPLORER_POLICY + "\\NoAutorun")
REG_DOH_POLICY = _SERVICES + "\\Dnscache\\Parameters\\DoHPolicy"
#: How long after sleep Windows asks for the sign-in, on PCs with Modern Standby.
REG_DELAY_LOCK = HKCU + "Control Panel\\Desktop\\DelayLockInterval"
#: Set while this user has a Linux of WSL, which Docker Desktop runs in too.
REG_WSL = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\DefaultDistribution"
#: A copy older than this does not help much.
BACKUP_DAYS = 14
REG_SECURITY_LOG_SIZE = _SERVICES + "\\EventLog\\Security\\MaxSize"

#: The attack surface reduction rules Microsoft calls "standard protection": they rarely get in
#: the way of anything (block abuse of vulnerable signed drivers, credential stealing from
#: LSASS, persistence through WMI event subscriptions).
STANDARD_ASR_RULES = frozenset(
    {
        "56a863a9-875e-4185-98a7-b882c64b5ce5",
        "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
        "e6db77e5-3df2-4cf1-b95a-636979351e5b",
    }
)
_ASR_ON = {1, 6}  # block, warn
#: Builds where Smart App Control can be turned back on without resetting Windows: 24H2 and
#: 25H2 from the April 2026 update (KB5083769, 26100.8246 and 26200.8246), and 26H2 (26300).
SAC_TOGGLE_FROM = {26100: 8246, 26200: 8246}
SAC_TOGGLE_ALL_FROM_BUILD = 26300
SIGNATURES_OK_DAYS = 3
SIGNATURES_STALE_DAYS = 7
UPDATES_OK_DAYS = 35
UPDATES_STALE_DAYS = 60
SECURITY_LOG_MIN_BYTES = 128 * 1024 * 1024
_SERVICE_DISABLED = 4
_SERVICE_AUTOMATIC = 2


# ---------------------------------------------------------------- helpers


def _int(value: object) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _flag(value: object) -> bool | None:
    """``True``/``False`` from a bool, a number, or "True"/"False" (PowerShell enums)."""
    if isinstance(value, bool):
        return value
    number = _int(value)
    if number is not None:
        return number != 0
    if isinstance(value, str) and value.casefold() in {"true", "false"}:
        return value.casefold() == "true"
    return None


def unreadable(*values: object) -> Outcome | None:
    """The outcome for facts that could not be read, or ``None`` when all were read."""
    found = [v for v in values if isinstance(v, Unreadable)]
    if not found:
        return None
    if any(v.reason is Reason.NEEDS_ADMIN for v in found):
        return Status.NEEDS_ADMIN, "run from an administrator prompt to check", ""
    if all(v.reason is Reason.MISSING for v in found):
        return Status.UNKNOWN, found[0].detail or "this part of Windows did not answer", ""
    return Status.UNKNOWN, "could not be read", ""


def _section(facts: Facts, name: str) -> dict[str, Any] | Unreadable | None:
    value = facts.get(name)
    if isinstance(value, Unreadable | dict) or value is None:
        return value
    return Unreadable(Reason.FAILED, f"{name} was not understood")


def defender_active(facts: Facts) -> bool | None:
    """Whether Microsoft Defender Antivirus is the antivirus in charge (not passive)."""
    status = _section(facts, "defender.status")
    if not isinstance(status, dict):
        return None
    mode = str(status.get("AMRunningMode") or "")
    if "passive" in mode.casefold():
        return False
    return _flag(status.get("AntivirusEnabled")) is not False


def _other_antivirus(facts: Facts) -> list[str]:
    products = facts.get("av.products")
    if not isinstance(products, list):
        return []
    return [str(p) for p in products if "defender" not in str(p).casefold()]


def _passive(facts: Facts) -> Outcome | None:
    """N/A for a Defender setting while another antivirus is in charge."""
    if defender_active(facts) is False:
        others = _other_antivirus(facts)
        who = others[0] if others else "another antivirus"
        return Status.NOT_APPLICABLE, f"{who} is in charge, not Microsoft Defender", ""
    return None


def _defender_value(facts: Facts, section: str, name: str) -> tuple[Any, Outcome | None]:
    data = _section(facts, section)
    blocked = unreadable(data) or _passive(facts)
    if blocked is not None:
        return None, blocked
    if data is None:
        return None, (Status.UNKNOWN, "Microsoft Defender did not answer", "")
    assert isinstance(data, dict)  # noqa: S101 - narrowed by _section and unreadable
    return data.get(name), None


def sac_can_be_turned_on(windows: WindowsVersion) -> bool:
    """Whether Smart App Control can be turned on again without resetting Windows."""
    if windows.build >= SAC_TOGGLE_ALL_FROM_BUILD:
        return True
    needed = SAC_TOGGLE_FROM.get(windows.build)
    return needed is not None and windows.ubr >= needed


def _profiles(facts: Facts) -> list[dict[str, Any]] | Outcome:
    value = facts.get("firewall")
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if not isinstance(value, list) or not value:
        return Status.UNKNOWN, "the firewall did not answer", ""
    return [p for p in value if isinstance(p, dict)]


def _names(items: Iterable[str]) -> str:
    return ", ".join(items)


# ---------------------------------------------------------------- antivirus


def _realtime(facts: Facts) -> Outcome:
    status = _section(facts, "defender.status")
    others = _other_antivirus(facts)
    if not isinstance(status, dict):
        if others:
            return Status.OK, f"protected by {others[0]}", ""
        blocked = unreadable(status)
        if blocked is not None:
            return blocked
        return Status.AT_RISK, "Microsoft Defender did not answer and no other antivirus found", ""
    if defender_active(facts) is False:
        if others:
            return Status.OK, f"protected by {others[0]} (Defender is passive)", ""
        return Status.WEAK, "Defender is passive and no other antivirus was found", ""
    if _flag(status.get("RealTimeProtectionEnabled")) and _flag(status.get("AMServiceEnabled")):
        return Status.OK, "on", ""
    return Status.AT_RISK, "off", ""


def _cloud(facts: Facts) -> Outcome:
    value, blocked = _defender_value(facts, "defender.prefs", "MAPSReporting")
    if blocked is not None:
        return blocked
    level = _int(value)
    if level is None:
        return Status.UNKNOWN, "not reported", ""
    if level == 0:
        return Status.AT_RISK, "off", ""
    return Status.OK, "on" if level == 1 else "on (advanced)", ""


def _tamper(facts: Facts) -> Outcome:
    value, blocked = _defender_value(facts, "defender.status", "IsTamperProtected")
    if blocked is not None:
        return blocked
    on = _flag(value)
    if on is None:
        return Status.UNKNOWN, "not reported", ""
    return (Status.OK, "on", "") if on else (Status.AT_RISK, "off", "")


def _pua(facts: Facts) -> Outcome:
    value, blocked = _defender_value(facts, "defender.prefs", "PUAProtection")
    if blocked is not None:
        return blocked
    level = _int(value)
    if level == 1:
        return Status.OK, "on", ""
    if level == 2:
        return Status.WEAK, "audit only (nothing is blocked)", ""
    if level == 0:
        return Status.WEAK, "off", ""
    return Status.UNKNOWN, "not reported", ""


def _signatures(facts: Facts) -> Outcome:
    value, blocked = _defender_value(facts, "defender.status", "AntivirusSignatureAge")
    if blocked is not None:
        return blocked
    days = _int(value)
    if days is None:
        return Status.UNKNOWN, "not reported", ""
    if days >= 65535:
        return Status.AT_RISK, "never updated", ""
    state = "updated today" if days == 0 else f"updated {days} day(s) ago"
    if days <= SIGNATURES_OK_DAYS:
        return Status.OK, state, ""
    if days <= SIGNATURES_STALE_DAYS:
        return Status.WEAK, state, ""
    return Status.AT_RISK, state, ""


def _cfa(facts: Facts) -> Outcome:
    value, blocked = _defender_value(facts, "defender.prefs", "EnableControlledFolderAccess")
    if blocked is not None:
        return blocked
    states = {
        1: (Status.OK, "on"),
        0: (Status.WEAK, "off"),
        2: (Status.WEAK, "audit only (nothing is blocked)"),
        3: (Status.WEAK, "blocks disk changes only"),
        4: (Status.WEAK, "audits disk changes only"),
    }
    level = _int(value)
    found = states.get(level) if level is not None else None
    if found is None:
        return Status.UNKNOWN, "not reported", ""
    status, words = found
    folders = facts.get("defender.folders")
    if status is not Status.OK or not isinstance(folders, Mapping):
        return status, words, ""
    # Whoever may write to a program's folder may replace it, and is then allowed as well.
    foreign = [str(app) for app in folders.get("allowed") or [] if OPEN_PLACE.match(str(app))]
    if foreign:
        shown = ", ".join(foreign[:3]) + (f" and {len(foreign) - 3} more" if foreign[3:] else "")
        return (
            Status.WEAK,
            f"on, but programs in folders anybody may write to are let through: {shown}",
            "Take what you do not know off the list: Windows Security > Virus & threat protection "
            "> Ransomware protection > Allow an app through Controlled folder access.",
        )
    more = len(folders.get("folders") or [])
    return status, f"on, with {more} folder(s) of your own" if more else words, ""


def _backup(facts: Facts) -> Outcome:
    """Whether Windows knows of a copy that ransomware on this PC cannot reach at once."""
    found = facts.get("backup")
    blocked = unreadable(found)
    if blocked is not None:
        return blocked
    if not isinstance(found, Mapping):
        return Status.UNKNOWN, "not reported", ""
    days = found.get("file_history_days")
    if isinstance(days, int) and days <= BACKUP_DAYS:
        return Status.OK, f"File History copied your files {days} day(s) ago", ""
    if found.get("onedrive"):
        return (
            Status.OK,
            "OneDrive keeps your Desktop, Documents or Pictures, with older versions",
            "",
        )
    if isinstance(days, int):
        return Status.WEAK, f"File History last copied your files {days} days ago", ""
    return Status.WEAK, "none that Windows knows of (another program's backup is not seen)", ""


def _network_protection(facts: Facts) -> Outcome:
    value, blocked = _defender_value(facts, "defender.prefs", "EnableNetworkProtection")
    if blocked is not None:
        return blocked
    level = _int(value)
    if level == 1:
        return Status.OK, "on", ""
    if level == 2:
        return Status.WEAK, "audit only (nothing is blocked)", ""
    if level == 0:
        return Status.WEAK, "off", ""
    return Status.UNKNOWN, "not reported", ""


def _asr(facts: Facts) -> Outcome:
    if facts.windows.home:
        return Status.NOT_APPLICABLE, "not available on Windows Home", ""
    ids, blocked = _defender_value(facts, "defender.prefs", "AttackSurfaceReductionRules_Ids")
    if blocked is not None:
        return blocked
    actions, _ = _defender_value(facts, "defender.prefs", "AttackSurfaceReductionRules_Actions")
    ids = ids if isinstance(ids, list) else ([ids] if ids else [])
    actions = actions if isinstance(actions, list) else ([actions] if actions is not None else [])
    on = {
        str(rule).casefold()
        for rule, action in zip(ids, actions, strict=False)
        if _int(action) in _ASR_ON
    }
    standard = len(on & STANDARD_ASR_RULES)
    state = f"{standard} of {len(STANDARD_ASR_RULES)} standard rules on, {len(on)} in all"
    if standard == len(STANDARD_ASR_RULES):
        return Status.OK, state, ""
    return Status.WEAK, state, ""


# ---------------------------------------------------------------- apps and browsing


def _smartscreen(facts: Facts) -> Outcome:
    policy = facts.reg(REG_SMARTSCREEN_POLICY)
    setting = facts.reg(REG_SMARTSCREEN)
    blocked = unreadable(policy, setting)
    if blocked is not None:
        return blocked
    if _int(policy) == 0:
        return Status.AT_RISK, "off (set by policy)", ""
    if _int(policy) == 1:
        return Status.OK, "on (set by policy)", ""
    if isinstance(setting, str) and setting.casefold() == "off":
        return Status.AT_RISK, "off", ""
    return Status.OK, "on", ""


def _sac(facts: Facts) -> Outcome:
    if not facts.windows.windows_11:
        return Status.NOT_APPLICABLE, "Windows 11 only", ""
    value = facts.reg(REG_SAC)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    level = _int(value)
    if level == 1:
        return Status.OK, "on", ""
    if level == 2:
        return Status.OK, "evaluation (Windows decides whether to turn it on)", ""
    if level == 0 or level is None:
        if sac_can_be_turned_on(facts.windows):
            return Status.WEAK, "off", ""
        return (
            Status.NOT_APPLICABLE,
            "off; turning it on needs a reset of Windows on this build, so it is not suggested",
            "",
        )
    return Status.UNKNOWN, "not understood", ""


# ---------------------------------------------------------------- firewall and network


def _firewall(facts: Facts) -> Outcome:
    profiles = _profiles(facts)
    if isinstance(profiles, tuple):
        return profiles
    off = [str(p.get("Name")) for p in profiles if _flag(p.get("Enabled")) is False]
    if off:
        return Status.AT_RISK, f"off for {_names(off)}", ""
    return Status.OK, f"on for {_names(str(p.get('Name')) for p in profiles)}", ""


def _firewall_logging(facts: Facts) -> Outcome:
    profiles = _profiles(facts)
    if isinstance(profiles, tuple):
        return profiles
    logged = [str(p.get("Name")) for p in profiles if _flag(p.get("LogBlocked")) is True]
    if len(logged) == len(profiles):
        return Status.OK, "blocked connections are logged", ""
    if logged:
        return Status.WEAK, f"logged for {_names(logged)} only", ""
    return Status.WEAK, "blocked connections are not logged", ""


def _encrypted_dns(facts: Facts) -> Outcome:
    policy = facts.reg(REG_DOH_POLICY)
    adapters = facts.get("doh.interfaces")
    blocked = unreadable(policy, adapters)
    if blocked is not None:
        return blocked
    if _int(policy) == 3:
        return Status.OK, "required by policy", ""
    if _int(policy) == 1:
        return Status.WEAK, "turned off by policy", ""
    count = _int(adapters) or 0
    if count > 0:
        return Status.OK, f"on for {count} DNS server(s)", ""
    return Status.WEAK, "off: DNS lookups leave the PC unencrypted", ""


# ---------------------------------------------------------------- device security


def _memory_integrity(facts: Facts) -> Outcome:
    guard = _section(facts, "deviceguard")
    if isinstance(guard, dict):
        running = [_int(v) for v in guard.get("SecurityServicesRunning") or []]
        configured = [_int(v) for v in guard.get("SecurityServicesConfigured") or []]
        if 2 in running:
            return Status.OK, "on", ""
        if 2 in configured:
            return Status.WEAK, "turned on, but not running yet (restart the PC)", ""
        return Status.WEAK, "off", ""
    state = facts.reg(REG_HVCI_STATE)
    if _int(state) == 1:
        return Status.OK, "on", ""
    if _int(state) == 0:
        return Status.WEAK, "off", ""
    return unreadable(guard, state) or (Status.UNKNOWN, "not reported", "")


def _lsa(facts: Facts) -> Outcome:
    value = facts.reg(REG_LSA_PPL)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if _int(value) in {1, 2}:
        return Status.OK, "on", ""
    return Status.WEAK, "off", ""


def _driver_blocklist(facts: Facts) -> Outcome:
    value = facts.reg(REG_DRIVER_BLOCKLIST)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if _int(value) == 0:
        return Status.AT_RISK, "off", ""
    if _int(value) == 1:
        return Status.OK, "on", ""
    if facts.windows.windows_11 and facts.windows.build >= 22621:
        return Status.OK, "on (Windows default)", ""
    return Status.WEAK, "not turned on", ""


def _secure_boot(facts: Facts) -> Outcome:
    value = facts.reg(REG_SECURE_BOOT)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if _int(value) == 1:
        return Status.OK, "on", ""
    if _int(value) == 0:
        return Status.AT_RISK, "off", ""
    return Status.WEAK, "not available (the PC starts in legacy BIOS mode)", ""


def _tpm(facts: Facts) -> Outcome:
    tpm = _section(facts, "tpm")
    blocked = unreadable(tpm)
    if blocked is not None:
        return blocked
    if not isinstance(tpm, dict):
        return Status.UNKNOWN, "not reported", ""
    version = f"TPM {tpm['version']}" if tpm.get("version") else "a TPM"
    if _flag(tpm.get("present")) is False:
        return Status.WEAK, "no TPM found", ""
    ready = _flag(tpm.get("ready"))
    if ready is False:
        return Status.WEAK, f"{version} is present but not ready", ""
    return Status.OK, f"{version} is ready" if ready else f"{version} is present", ""


def _kernel_dma(facts: Facts) -> Outcome:
    value = facts.get("dma")
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if value is True:
        return Status.OK, "on", ""
    if value is False:
        return Status.WEAK, "off (needs hardware and firmware support)", ""
    return Status.UNKNOWN, "not reported", ""


#: ``DelayLockInterval`` for "never".
_NEVER = 0xFFFFFFFF


def _sign_in(facts: Facts) -> Outcome:
    value = facts.get("sleep.sign_in")
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if not isinstance(value, dict):
        return Status.UNKNOWN, "not reported", ""
    if _int(facts.reg(REG_DELAY_LOCK)) in {_NEVER, -1}:
        return Status.WEAK, "not asked for after sleep", ""
    off = [name for key, name in _POWER.items() if value.get(key) is False]
    if off:
        return Status.WEAK, f"not asked for after sleep ({' and '.join(off)})", ""
    return Status.OK, "asked for after sleep", ""


_POWER = {"plugged_in": "plugged in", "battery": "on battery"}

_ENCRYPTION = {
    "on": (Status.OK, "on"),
    "encrypting": (Status.OK, "encrypting now"),
    "off": (Status.WEAK, "off"),
    "decrypting": (Status.WEAK, "being decrypted"),
    "suspended": (Status.WEAK, "suspended (the key is stored in the clear)"),
}


def _encryption(facts: Facts) -> Outcome:
    data = _section(facts, "bitlocker")
    blocked = unreadable(data)
    if blocked is not None:
        return blocked
    state = data.get("protection") if isinstance(data, dict) else None
    found = _ENCRYPTION.get(str(state))
    if found is None:
        return Status.UNKNOWN, "not reported", ""
    return found[0], f"system drive: {found[1]}", ""


# ---------------------------------------------------------------- updates and accounts


def _windows_update(facts: Facts) -> Outcome:
    service = facts.reg(REG_WU_SERVICE)
    no_auto = facts.reg(REG_WU_NO_AUTO)
    if _int(service) == _SERVICE_DISABLED:
        return Status.AT_RISK, "the Windows Update service is disabled", ""
    data = _section(facts, "update")
    blocked = unreadable(data)
    if blocked is not None:
        return blocked
    days = _int(data.get("days")) if isinstance(data, dict) else None
    policy = "; automatic updates are off by policy" if _int(no_auto) == 1 else ""
    if days is None:
        return Status.UNKNOWN, f"no update history{policy}", ""
    state = f"last update installed {days} day(s) ago{policy}"
    if days > UPDATES_STALE_DAYS:
        return Status.AT_RISK, state, ""
    if days > UPDATES_OK_DAYS or policy:
        return Status.WEAK, state, ""
    return Status.OK, state, ""


def _uac(facts: Facts) -> Outcome:
    lua = facts.reg(REG_UAC_LUA)
    admin = facts.reg(REG_UAC_ADMIN_PROMPT)
    secure = facts.reg(REG_UAC_SECURE_DESKTOP)
    blocked = unreadable(lua, admin, secure)
    if blocked is not None:
        return blocked
    if _int(lua) == 0:
        return Status.AT_RISK, "off", ""
    if _int(admin) == 0:
        return Status.AT_RISK, "administrators are never asked", ""
    if _int(secure) == 0:
        return Status.WEAK, "the prompt is not on the secure desktop", ""
    if _int(admin) == 2:
        return Status.OK, "on (always notify)", ""
    return Status.OK, "on", ""


def _local_admin(facts: Facts) -> Outcome:
    value = facts.get("user.is_admin")
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if value is True:
        return Status.WEAK, "your everyday account is an administrator", ""
    if value is False:
        return Status.OK, "standard account", ""
    return Status.UNKNOWN, "not reported", ""


# ---------------------------------------------------------------- remote access


def _smb1(facts: Facts) -> Outcome:
    feature = facts.get("feature.SMB1Protocol")
    if isinstance(feature, str):
        if feature.casefold() == "enabled":
            return Status.AT_RISK, "installed", ""
        return Status.OK, "not installed", ""
    client = facts.reg(REG_SMB1_CLIENT)
    server = facts.reg(REG_SMB1_SERVER)
    blocked = unreadable(client, server)
    if blocked is not None:
        return blocked
    if _int(client) is not None and _int(client) != _SERVICE_DISABLED:
        return Status.AT_RISK, "the SMBv1 client is installed", ""
    if _int(server) == 1:
        return Status.AT_RISK, "the SMBv1 server is turned on", ""
    return Status.OK, "not installed", ""


def _rdp(facts: Facts) -> Outcome:
    if facts.windows.home:
        return Status.NOT_APPLICABLE, "Windows Home cannot be reached by Remote Desktop", ""
    deny = facts.reg(REG_RDP_DENY)
    nla = facts.reg(REG_RDP_NLA)
    blocked = unreadable(deny, nla)
    if blocked is not None:
        return blocked
    if _int(deny) != 0:
        return Status.OK, "off", ""
    if _int(nla) == 0:
        return Status.AT_RISK, "on, without Network Level Authentication", ""
    return Status.WEAK, "on: other computers can try to sign in", ""


def _remote_registry(facts: Facts) -> Outcome:
    value = facts.reg(REG_REMOTE_REGISTRY)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if value is None:
        return Status.OK, "not installed", ""
    if _int(value) == _SERVICE_AUTOMATIC:
        return Status.WEAK, "starts automatically", ""
    return Status.OK, "disabled" if _int(value) == _SERVICE_DISABLED else "manual start", ""


# ---------------------------------------------------------------- logging


def _powershell2(facts: Facts) -> Outcome:
    feature = facts.get("feature.MicrosoftWindowsPowerShellV2Root")
    if isinstance(feature, str):
        if feature.casefold() == "enabled":
            return Status.AT_RISK, "installed", ""
        return Status.OK, "not installed", ""
    engine = facts.reg(REG_PS2_ENGINE)
    blocked = unreadable(engine)
    if blocked is not None:
        return blocked
    if isinstance(engine, str) and engine.startswith("2."):
        return Status.AT_RISK, "installed", ""
    return Status.OK, "not installed", ""


def _script_blocks(facts: Facts) -> Outcome:
    value = facts.reg(REG_SCRIPT_BLOCK)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    if _int(value) == 1:
        return Status.OK, "on", ""
    return Status.WEAK, "off: only scripts Windows finds suspicious are logged", ""


def _command_lines(facts: Facts) -> Outcome:
    audit = facts.get("audit.process_creation")
    cmdline = facts.reg(REG_CMDLINE)
    blocked = unreadable(cmdline)
    if blocked is not None:
        return blocked
    lines = _int(cmdline) == 1
    if isinstance(audit, Unreadable) or audit is None:
        if not lines:
            return Status.WEAK, "command lines are not recorded", ""
        return unreadable(audit) or (Status.UNKNOWN, "the audit policy was not reported", "")
    if not audit:
        return Status.WEAK, "process starts are not logged", ""
    if not lines:
        return Status.WEAK, "process starts are logged without their command lines", ""
    return Status.OK, "on, with command lines", ""


def _autorun(facts: Facts) -> Outcome:
    types = [facts.reg(p) for p in REG_AUTORUN_TYPES]
    off = [facts.reg(p) for p in REG_AUTORUN_OFF]
    if any(_int(v) == 1 for v in off) or any(_int(v) == 0xFF for v in types):
        return Status.OK, "off for every kind of drive", ""
    blocked = unreadable(*types, *off)
    if blocked is not None:
        return blocked
    return Status.WEAK, "on for some kinds of drive (the Windows default)", ""


def _container_limits(facts: Facts) -> Outcome:
    """What containers and Linux on this PC may take: WSL's own settings, which hold for Docker
    Desktop as well."""
    used, limits = facts.reg(REG_WSL), facts.get("wsl.limits")
    blocked = unreadable(used, limits)
    if blocked is not None:
        return blocked
    if not used:
        return Status.NOT_APPLICABLE, "no Linux (WSL) and no containers for this user", ""
    named = limits if isinstance(limits, Mapping) else {}
    if named.get("memory") and named.get("processors"):
        state = f"at most {named['memory']} of memory and {named['processors']} processors"
        return Status.OK, state, ""
    missing = [name for name in ("memory", "processors") if not named.get(name)]
    return Status.WEAK, f"no limit of your own for {' and '.join(missing)}", ""


def _security_log(facts: Facts) -> Outcome:
    value = facts.reg(REG_SECURITY_LOG_SIZE)
    blocked = unreadable(value)
    if blocked is not None:
        return blocked
    size = _int(value) or 20 * 1024 * 1024  # Windows' default when unset
    state = f"{size // (1024 * 1024)} MB"
    if size >= SECURITY_LOG_MIN_BYTES:
        return Status.OK, state, ""
    return Status.WEAK, f"{state}: old events are overwritten quickly", ""


_SECURITY_APP = "Windows Security"

CHECKS: tuple[Check, ...] = (
    Check(
        "defender-realtime",
        Area.ANTIVIRUS,
        "Antivirus real-time protection",
        Risk.HIGH,
        "Scans files as they are opened or downloaded, before they can run.",
        f"Turn on Real-time protection: {_SECURITY_APP} > Virus & threat protection > Manage "
        "settings. If it turns itself off again, something is switching it off: run a full scan.",
        _realtime,
    ),
    Check(
        "defender-cloud",
        Area.ANTIVIRUS,
        "Cloud-delivered protection",
        Risk.MEDIUM,
        "Lets Defender ask Microsoft about new files, so threats seen minutes ago elsewhere are "
        "blocked.",
        f"Turn on Cloud-delivered protection: {_SECURITY_APP} > Virus & threat protection > "
        "Manage settings.",
        _cloud,
    ),
    Check(
        "defender-tamper",
        Area.ANTIVIRUS,
        "Tamper protection",
        Risk.HIGH,
        "Stops malware and scripts from switching Defender's protections off.",
        f"Turn on Tamper Protection: {_SECURITY_APP} > Virus & threat protection > Manage "
        "settings. Only you can turn it on there; no program can, by design.",
        _tamper,
    ),
    Check(
        "defender-pua",
        Area.ANTIVIRUS,
        "Potentially unwanted app blocking",
        Risk.MEDIUM,
        "Blocks adware, bundled toolbars, coin miners and similar programs that are not quite "
        "malware.",
        f"Turn on Potentially unwanted app blocking: {_SECURITY_APP} > App & browser control > "
        "Reputation-based protection settings.",
        _pua,
    ),
    Check(
        "defender-signatures",
        Area.ANTIVIRUS,
        "Antivirus definitions",
        Risk.HIGH,
        "Old definitions miss new malware.",
        f"Update them: {_SECURITY_APP} > Virus & threat protection > Protection updates > Check "
        "for updates. If they stay old, check that Windows Update works.",
        _signatures,
    ),
    Check(
        "controlled-folder-access",
        Area.ANTIVIRUS,
        "Controlled folder access (ransomware protection)",
        Risk.MEDIUM,
        "Only trusted programs may change files in Documents, Pictures and other protected "
        "folders, so ransomware cannot encrypt them.",
        f"Turn it on: {_SECURITY_APP} > Virus & threat protection > Ransomware protection. It "
        "can block a program you trust from saving files; allow that program on the same page.",
        _cfa,
    ),
    Check(
        "network-protection",
        Area.ANTIVIRUS,
        "Network protection",
        Risk.MEDIUM,
        "Blocks connections from any program to known phishing, scam and malware sites, not only "
        "in the browser.",
        "It has no switch in Windows Security; it is set by a command or policy. It can block a "
        "site or tool you use, so try it in audit mode first.",
        _network_protection,
    ),
    Check(
        "asr-rules",
        Area.ANTIVIRUS,
        "Attack surface reduction rules",
        Risk.LOW,
        "Block common attack tricks, such as abusing vulnerable drivers or stealing passwords "
        "from LSASS.",
        "Turn on Microsoft's three standard protection rules (they rarely get in the way): "
        "block abuse of exploited vulnerable signed drivers, credential stealing from LSASS, and "
        "persistence through WMI event subscriptions.",
        _asr,
    ),
    Check(
        "smartscreen",
        Area.APPS,
        "SmartScreen for apps and files",
        Risk.MEDIUM,
        "Warns before you run a downloaded program that is unknown or known to be bad.",
        f"Turn on Check apps and files: {_SECURITY_APP} > App & browser control > "
        "Reputation-based protection settings.",
        _smartscreen,
        (REG_SMARTSCREEN_POLICY, REG_SMARTSCREEN),
    ),
    Check(
        "smart-app-control",
        Area.APPS,
        "Smart App Control",
        Risk.LOW,
        "Blocks programs that are neither signed nor known to be safe, before they run.",
        f"You can turn it on in {_SECURITY_APP} > App & browser control > Smart App Control "
        "settings, if On can be selected there. It also blocks unsigned tools and scripts you "
        "may need, such as some developer tools; it can be turned off again on this build.",
        _sac,
        (REG_SAC,),
    ),
    Check(
        "firewall",
        Area.FIREWALL,
        "Windows Firewall",
        Risk.HIGH,
        "Blocks unrequested connections from the network to your PC.",
        f"Turn the firewall on for every profile: {_SECURITY_APP} > Firewall & network protection.",
        _firewall,
    ),
    Check(
        "firewall-logging",
        Area.FIREWALL,
        "Firewall logging",
        Risk.LOW,
        "A record of blocked connections shows scans and break-in attempts afterwards.",
        "Turn on logging of dropped packets for each profile (Windows Defender Firewall with "
        "Advanced Security > Properties > Logging).",
        _firewall_logging,
    ),
    Check(
        "encrypted-dns",
        Area.FIREWALL,
        "Encrypted DNS",
        Risk.LOW,
        "Without it, anyone on the network (a café Wi-Fi, for example) can see and change which "
        "sites you look up.",
        "Settings > Network & internet > your connection > DNS server assignment > Edit: choose "
        "a DNS server that supports encryption and set DNS over HTTPS to On. Or let Prohori do it, "
        "with servers that also refuse names of malware: `prohori checkup fix encrypted-dns`.",
        _encrypted_dns,
        (REG_DOH_POLICY,),
    ),
    Check(
        "memory-integrity",
        Area.DEVICE,
        "Memory integrity (core isolation)",
        Risk.MEDIUM,
        "Stops malicious or vulnerable drivers from running code inside Windows itself.",
        f"Turn it on: {_SECURITY_APP} > Device security > Core isolation details, then restart. "
        "An old driver can stop it turning on; Windows names it there.",
        _memory_integrity,
        (REG_HVCI_STATE, REG_HVCI_SET),
    ),
    Check(
        "lsa-protection",
        Area.DEVICE,
        "Local Security Authority protection",
        Risk.MEDIUM,
        "Stops programs from reading saved passwords and sign-in secrets out of memory.",
        f"Turn it on: {_SECURITY_APP} > Device security > Core isolation details > Local "
        "Security Authority protection, then restart.",
        _lsa,
        (REG_LSA_PPL,),
    ),
    Check(
        "driver-blocklist",
        Area.DEVICE,
        "Vulnerable driver blocklist",
        Risk.MEDIUM,
        "Stops known-vulnerable drivers that attackers load to switch security software off.",
        f"Turn it on: {_SECURITY_APP} > Device security > Core isolation details > Microsoft "
        "Vulnerable Driver Blocklist.",
        _driver_blocklist,
        (REG_DRIVER_BLOCKLIST,),
    ),
    Check(
        "secure-boot",
        Area.DEVICE,
        "Secure Boot",
        Risk.MEDIUM,
        "Lets only signed start-up code run, so boot-level malware (bootkits) cannot load before "
        "Windows.",
        "Turn it on in the PC's firmware (UEFI) settings. If Windows was installed in legacy "
        "BIOS mode, turning it on stops Windows starting until the disk is converted: check "
        "first.",
        _secure_boot,
        (REG_SECURE_BOOT,),
    ),
    Check(
        "tpm",
        Area.DEVICE,
        "TPM security chip",
        Risk.LOW,
        "Keeps encryption keys and Windows Hello secrets in hardware.",
        "Turn on the TPM (also called PTT or fTPM) in the PC's firmware settings.",
        _tpm,
    ),
    Check(
        "kernel-dma",
        Area.DEVICE,
        "Kernel DMA protection",
        Risk.LOW,
        "Stops a device plugged into a Thunderbolt or USB4 port from reading memory directly.",
        "It depends on the hardware: turn on virtualization for I/O (VT-d or AMD-Vi/IOMMU) in "
        "the firmware settings if the PC has it.",
        _kernel_dma,
    ),
    Check(
        "device-encryption",
        Area.DEVICE,
        "Drive encryption",
        Risk.MEDIUM,
        "If the PC or its disk is lost or stolen, nobody can read your files without signing in.",
        "Turn on Device encryption (Settings > Privacy & security > Device encryption) or "
        "BitLocker. Save the recovery key first: without it, a hardware change can lock you out.",
        _encryption,
    ),
    Check(
        "sign-in-after-sleep",
        Area.DEVICE,
        "Sign-in after sleep",
        Risk.MEDIUM,
        "Without it, whoever opens your sleeping PC is signed in as you.",
        "Settings > Accounts > Sign-in options > If you've been away, when should Windows require "
        "you to sign in again: choose When PC wakes up from sleep. When you travel, hibernate or "
        "shut down instead of sleeping: a sleeping PC keeps what you had open in its memory.",
        _sign_in,
        (REG_DELAY_LOCK,),
    ),
    Check(
        "windows-update",
        Area.UPDATES,
        "Windows Update",
        Risk.HIGH,
        "Most attacks use security holes that an update has already fixed.",
        "Settings > Windows Update > Check for updates, install them and restart. Do not leave "
        "updates paused.",
        _windows_update,
        (REG_WU_SERVICE, REG_WU_NO_AUTO),
    ),
    Check(
        "uac",
        Area.UPDATES,
        "User Account Control",
        Risk.HIGH,
        "Asks before a program gets administrator rights, so nothing changes the system silently.",
        "Settings > search for User Account Control > set the slider to at least the default "
        "(the second step from the top).",
        _uac,
        (REG_UAC_LUA, REG_UAC_ADMIN_PROMPT, REG_UAC_SECURE_DESKTOP),
    ),
    Check(
        "local-admin",
        Area.UPDATES,
        "Everyday account",
        Risk.LOW,
        "With an administrator account, one click on Yes gives a program full control of the PC.",
        "Consider a standard account for everyday use, and type the administrator password only "
        "when Windows asks.",
        _local_admin,
    ),
    Check(
        "smb1",
        Area.REMOTE,
        "SMBv1 file sharing",
        Risk.HIGH,
        "The 1980s file-sharing protocol WannaCry spread through; nothing current needs it.",
        "Remove it: Turn Windows features on or off > clear SMB 1.0/CIFS File Sharing Support, "
        "then restart.",
        _smb1,
        (REG_SMB1_CLIENT, REG_SMB1_SERVER),
    ),
    Check(
        "remote-desktop",
        Area.REMOTE,
        "Remote Desktop",
        Risk.MEDIUM,
        "When it is on, anyone who can reach the PC can try passwords against it.",
        "If you do not use it, turn it off: Settings > System > Remote Desktop. If you do, keep "
        "Network Level Authentication on and never expose it to the internet.",
        _rdp,
        (REG_RDP_DENY, REG_RDP_NLA),
    ),
    Check(
        "remote-registry",
        Area.REMOTE,
        "Remote Registry service",
        Risk.LOW,
        "Lets other computers read and change this PC's settings over the network.",
        "Set the Remote Registry service to Disabled (services.msc) unless your IT team needs it.",
        _remote_registry,
        (REG_REMOTE_REGISTRY,),
    ),
    Check(
        "powershell-2",
        Area.LOGGING,
        "PowerShell 2.0",
        Risk.MEDIUM,
        "The old engine skips modern script logging and protections; attackers use it to hide.",
        "Remove it: Turn Windows features on or off > clear Windows PowerShell 2.0.",
        _powershell2,
        (REG_PS2_ENGINE,),
    ),
    Check(
        "script-block-logging",
        Area.LOGGING,
        "PowerShell script block logging",
        Risk.LOW,
        "Records the PowerShell code that runs, even when it was hidden or encoded.",
        "Turn on Turn on PowerShell Script Block Logging in Group Policy (Windows Components > "
        "Windows PowerShell), or set its registry value.",
        _script_blocks,
        (REG_SCRIPT_BLOCK,),
    ),
    Check(
        "command-line-auditing",
        Area.LOGGING,
        "Process start logging with command lines",
        Risk.LOW,
        "Records each program that starts and what it was told to do, which Prohori's rules "
        "read (Sysmon covers this too: see `prohori service sysmon`).",
        "Turn on Audit Process Creation and Include command line in process creation events in "
        "the local security policy.",
        _command_lines,
        (REG_CMDLINE,),
    ),
    Check(
        "autorun",
        Area.LOGGING,
        "AutoRun",
        Risk.LOW,
        "Stops programs on inserted discs and drives from starting by themselves.",
        "Set Turn off Autoplay to All drives in Group Policy, or its registry value.",
        _autorun,
        (*REG_AUTORUN_TYPES, *REG_AUTORUN_OFF),
    ),
    Check(
        "backup",
        Area.DEVICE,
        "A copy of your files elsewhere",
        Risk.MEDIUM,
        "Only a copy that is not on this PC brings everything back after ransomware, a broken "
        "drive or a stolen PC. Prohori's vault is on the same drive and does not replace one.",
        "Turn on File History with a USB drive (Control Panel > File History), or OneDrive's "
        "folder backup, or copy your files to a drive that you unplug afterwards.",
        _backup,
    ),
    Check(
        "container-limits",
        Area.DEVICE,
        "Limits for containers",
        Risk.LOW,
        "A container or Linux program that runs wild, or mines for a stranger, can otherwise take "
        "half of the memory and every processor. Docker and WSL have limits of their own; those of "
        "Prohori see only the one program they all run in.",
        "Write the file .wslconfig in your profile folder with [wsl2], memory=4GB and "
        "processors=2 (as much as you want to give), then run wsl --shutdown. A single container: "
        "docker run --memory 1g --cpus 1.",
        _container_limits,
        (REG_WSL,),
    ),
    Check(
        "security-log-size",
        Area.LOGGING,
        "Security log size",
        Risk.LOW,
        "A small Security log overwrites old events quickly, and an attacker can flood it to "
        "erase what they did.",
        "Raise the Security log's maximum size to at least 128 MB (Event Viewer > Windows Logs > "
        "Security > Properties).",
        _security_log,
        (REG_SECURITY_LOG_SIZE,),
    ),
)

CHECK_IDS = tuple(c.id for c in CHECKS)


def registry_values() -> tuple[str, ...]:
    """Every registry value the checks read, once each, in check order."""
    return tuple(dict.fromkeys(p for c in CHECKS for p in c.registry))


def checks_for(system: System) -> tuple[Check, ...]:
    """The checks of one system."""
    return {System.LINUX: LINUX_CHECKS, System.MACOS: MACOS_CHECKS}.get(system, CHECKS)


def run_checks(facts: Facts, only: Iterable[str] | None = None) -> list[Result]:
    """Run every check of the system read (or those named in ``only``) in a fixed order."""
    wanted = set(only) if only is not None else None
    return [c.run(facts) for c in checks_for(facts.system) if wanted is None or c.id in wanted]
