# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Three security fixes made and undone by the installed service on a disposable GitHub Windows
runner (R8), never on anyone's PC (R12). Run by the ``Service live`` job; skipped without
``PROHORI_SERVICE_BUILD``.

- **Script block logging** (a registry value): made by ``prohori-service.exe --admin
  checkup-fix``, the way the administrator prompt runs it; the check is then OK; the undo deletes
  the value again (it did not exist before), rather than writing 0.
- **Firewall logging** (``Set-NetFirewallProfile``): made and undone through ``prohori checkup
  fix`` with ``PROHORI_ALWAYS_PROMPT=1``, so the command takes the same path as from an ordinary
  prompt (the runner's administrator is never asked, so the prompt passes by itself).

- **A block of a browser extension** (step 58b): one entry of Chrome's policy list, for a made-up
  ID; an entry someone else adds beside it must stay.

- **A program set aside** (step 61b): a copy of ``ping.exe`` that runs is frozen and its file moved
  to the quarantine by ``--admin contain``, and both are taken back with ``prohori respond undo``.
  The runner is never cut off the network: GitHub would lose it.

All are reversible at once, need no restart and break nothing. The audit log must hold every
step, and the fixes must be listed while in effect.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from scripts.live_drills import measured
from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

BUILD = os.environ.get("PROHORI_SERVICE_BUILD")
if not BUILD:
    pytest.skip("PROHORI_SERVICE_BUILD names no service build", allow_module_level=True)

assert sys.platform == "win32"  # mypy: the rest of this module is Windows only

import winreg

from prohori.cli import app
from prohori.endpoint.audit import read_records
from prohori.endpoint.checkup import Status, run_checks
from prohori.endpoint.checkup.windows import collect
from prohori.endpoint.service import acl, installer, pipe
from prohori.endpoint.service.admin import AdminExit
from prohori.endpoint.service.layout import DEFAULT_LAYOUT

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
POWERSHELL = (
    Path(os.environ.get("SYSTEMROOT", "C:\\Windows"))
    / "System32"
    / ("WindowsPowerShell\\v1.0\\powershell.exe")
)
SCRIPT_BLOCK_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"


def _script_block_value() -> object:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCRIPT_BLOCK_KEY) as key:
            return winreg.QueryValueEx(key, "EnableScriptBlockLogging")[0]
    except FileNotFoundError:
        return None


def _log_blocked(store: str = "PersistentStore") -> dict[str, str]:
    done = subprocess.run(
        [
            str(POWERSHELL),
            "-NoProfile",
            "-Command",
            f"Get-NetFirewallProfile -PolicyStore {store} | ForEach-Object "
            '{ "$($_.Name)=$($_.LogBlocked)" }',
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=120,
    )
    return dict(line.split("=", 1) for line in done.stdout.split() if "=" in line)


def _check(check_id: str) -> Status:
    (result,) = run_checks(collect(), [check_id])
    print(f"{check_id}: {result.status.value} ({result.state})")
    return result.status


def _hardening() -> list[dict[str, Any]]:
    return [r["data"] for r in read_records(DEFAULT_LAYOUT.audit_dir) if r["kind"] == "hardening"]


def _executable() -> Path:
    executable = DEFAULT_LAYOUT.installed(installer.query().command_line)
    assert executable is not None
    return executable


@pytest.fixture(scope="module")
def service() -> Iterator[dict[str, Any]]:
    assert not installer.query().installed, "the runner already has a Prohori service"
    baseline = {"script_block": _script_block_value(), "log_blocked": _log_blocked()}
    print(f"before: {baseline}")
    acl.enable_privileges()
    installer.install(Path(BUILD or ""), pipe.current_user_sid())
    installer.start()
    deadline = time.monotonic() + 120
    while not pipe.service_available() and time.monotonic() < deadline:
        time.sleep(1)
    try:
        yield baseline
    finally:
        installer.uninstall(keep_data=False)


def test_script_block_logging_fixed_and_undone_by_the_admin_step(service: dict[str, Any]) -> None:
    assert service["script_block"] is None  # the runner's baseline, seen in 47a
    exe = str(_executable())
    done = subprocess.run(
        [exe, "--admin", "checkup-fix", "--fix", "script-block-logging"], check=False, timeout=900
    )
    assert done.returncode == AdminExit.OK
    assert _script_block_value() == 1
    assert _check("script-block-logging") is Status.OK
    listed = pipe.PipeClient().send("checkup_fixes")
    assert [a["fix"] for a in listed.result["in_effect"]] == ["script-block-logging"]
    undone = subprocess.run(
        [exe, "--admin", "checkup-fix", "--fix", "script-block-logging", "--undo"],
        check=False,
        timeout=900,
    )
    assert undone.returncode == AdminExit.OK
    assert _script_block_value() is None  # deleted again, not set to 0
    assert _check("script-block-logging") is Status.WEAK
    phases = [d["phase"] for d in _hardening()]
    assert phases == ["intent", "done", "undo_intent", "undone"]


def test_firewall_logging_fixed_and_undone_through_the_command(service: dict[str, Any]) -> None:
    before = service["log_blocked"]
    print(f"LogBlocked before: {before}")
    os.environ["PROHORI_ALWAYS_PROMPT"] = "1"
    try:
        done = runner.invoke(app, ["checkup", "fix", "firewall-logging", "--yes"])
        print(done.output)
        assert done.exit_code == 0
        assert set(_log_blocked("ActiveStore").values()) == {"True"}
        assert _check("firewall-logging") is Status.OK
        listed = runner.invoke(app, ["checkup", "fix", "--list", "-f", "json"])
        in_effect = json.loads(listed.stdout)["in_effect"]
        assert [a["fix"] for a in in_effect] == ["firewall-logging"]
        undone = runner.invoke(app, ["checkup", "fix", "--undo", "firewall-logging", "--yes"])
        print(undone.output)
        assert undone.exit_code == 0
    finally:
        os.environ.pop("PROHORI_ALWAYS_PROMPT", None)
    assert _log_blocked() == before
    assert _check("firewall-logging") is Status.WEAK
    last = _hardening()[-1]
    assert last["phase"] == "undone"


def test_a_fix_windows_already_has_changes_nothing(service: dict[str, Any]) -> None:
    exe = str(_executable())
    count = len(_hardening())
    done = subprocess.run(
        [exe, "--admin", "checkup-fix", "--fix", "smb1"], check=False, timeout=900
    )
    assert done.returncode == AdminExit.OK  # SMBv1 is not installed on the runner: "already"
    assert len(_hardening()) == count
    job = pipe.PipeClient().send("checkup_fixes").result["jobs"][-1]
    print(job)
    assert job["result"]["outcome"] == "already"


BLOCKLIST = r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist"


def _blocklist() -> dict[str, str] | None:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, BLOCKLIST) as key:
            count = winreg.QueryInfoKey(key)[1]
            return {str(v[0]): str(v[1]) for v in (winreg.EnumValue(key, i) for i in range(count))}
    except FileNotFoundError:
        return None


def test_an_extension_is_blocked_and_unblocked(service: dict[str, Any]) -> None:
    assert _blocklist() is None, "the runner already blocks extensions"
    ours, theirs = "b" * 32, "c" * 32
    exe = str(_executable())
    block = [exe, "--admin", "checkup-fix", "--fix", f"extension:chrome:{ours}"]
    assert subprocess.run(block, check=False, timeout=900).returncode == AdminExit.OK
    assert _blocklist() == {"1": ours}
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, BLOCKLIST) as key:
        winreg.SetValueEx(key, "2", 0, winreg.REG_SZ, theirs)
    try:
        listed = runner.invoke(app, ["extensions", "blocked"])
        print(listed.output)
        assert ours in listed.output
        assert theirs not in listed.output
        assert subprocess.run([*block, "--undo"], check=False, timeout=900).returncode == 0
        assert _blocklist() == {"2": theirs}
    finally:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, BLOCKLIST, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, "2")
    # Once more, alone on the list: the key goes with the last entry.
    assert subprocess.run(block, check=False, timeout=900).returncode == AdminExit.OK
    assert subprocess.run([*block, "--undo"], check=False, timeout=900).returncode == 0
    assert _blocklist() is None


def test_a_program_is_set_aside_and_comes_back(service: dict[str, Any]) -> None:
    import psutil

    from prohori.endpoint.os.windows import WindowsOS
    from prohori.endpoint.service.admin import admin_arguments

    folder = Path.home() / f"prohori-aside-{os.getpid()}"
    folder.mkdir()
    program = folder / "tool.exe"
    system32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
    shutil.copyfile(system32 / "PING.EXE", program)
    process = subprocess.Popen(
        [str(program), "-n", "300", "127.0.0.1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        entry = WindowsOS().process(process.pid)
        assert entry is not None
        before = {a["id"] for a in pipe.PipeClient().send("actions", all=True).result}
        args = admin_arguments("contain", what="set-aside", processes=[entry.ref])
        done = subprocess.run([str(_executable()), *args], check=False, timeout=120)
        actions = pipe.PipeClient().send("actions", all=True).result
        made = [a for a in actions if a["id"] not in before]
        print(made)
        assert done.returncode == AdminExit.OK
        assert [a["action"] for a in made] == ["suspend_process", "quarantine_file"]
        assert psutil.Process(process.pid).status() == psutil.STATUS_STOPPED
        assert not program.exists()
        os.environ["PROHORI_ALWAYS_PROMPT"] = "1"
        for action in made:
            undone = runner.invoke(app, ["respond", "undo", action["id"]])
            print(undone.output)
            assert undone.exit_code == 0
        assert psutil.Process(process.pid).status() != psutil.STATUS_STOPPED
        assert program.exists()
    finally:
        os.environ.pop("PROHORI_ALWAYS_PROMPT", None)
        process.kill()
        process.wait(timeout=30)
        shutil.rmtree(folder, ignore_errors=True)


SPY_POLICY = """version: 1
mode: enforce
playbooks:
  - id: password-thief
    when: {rule: PRH-SPY-001}
    do: [suspend_process]
    mode: enforce
"""


def test_a_reader_of_saved_passwords_is_frozen(service: dict[str, Any]) -> None:
    """Step 69a: with the watch on, a helper that reads a made-up browser password file is frozen;
    the undo of the watch leaves no audit entry behind."""
    import psutil
    import win32security

    from prohori.endpoint.audit import read_records
    from prohori.endpoint.checkup import harden_windows
    from prohori.endpoint.credentials import FIX_ID, STORES

    home = Path.home()
    brave = next(path for path, name in STORES if name == "Brave's saved passwords")
    store = home.joinpath(*brave.split("\\")[1:])
    top = home / "AppData" / "Local" / "BraveSoftware"
    assert not top.exists(), "the runner has a Brave profile"
    store.parent.mkdir(parents=True)
    store.write_text("made up, no password", encoding="utf-8")

    def entries() -> str:
        """The file's own audit entries, asked from Windows and not through Prohori's reader."""
        harden_windows._security_privilege()
        what = win32security.SACL_SECURITY_INFORMATION
        found = win32security.GetNamedSecurityInfo(str(store), win32security.SE_FILE_OBJECT, what)
        text = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            found, win32security.SDDL_REVISION_1, what
        )
        return "".join(re.findall(r"\([^()]*\)", str(text)))

    def alerts() -> list[dict[str, Any]]:
        records = read_records(DEFAULT_LAYOUT.audit_dir)
        found = [r["data"] for r in records if r["kind"] == "alert"]
        return [a for a in found if a["rule"] == "PRH-SPY-001"]

    policy = DEFAULT_LAYOUT.policy_file
    old_policy = policy.read_text(encoding="utf-8") if policy.exists() else None
    exe = str(_executable())
    change = [exe, "--admin", "checkup-fix", "--fix", FIX_ID]
    helper: subprocess.Popen[bytes] | None = None
    try:
        assert entries() == ""
        assert subprocess.run(change, check=False, timeout=900).returncode == AdminExit.OK
        print("audit entries while watched:", entries()[:300])
        assert entries() != ""
        policy.write_text(SPY_POLICY, encoding="utf-8")
        assert pipe.PipeClient().send("reload_policy").ok
        code = "import sys, time; open(sys.argv[1], 'rb').read(); time.sleep(300)"
        python = getattr(sys, "_base_executable", sys.executable)
        began = time.monotonic()
        helper = subprocess.Popen([python, "-c", code, str(store)])
        process = psutil.Process(helper.pid)
        while process.status() != psutil.STATUS_STOPPED:
            assert time.monotonic() - began < 60, "not frozen"
            time.sleep(0.05)
        measured("password-reader", time.monotonic() - began)
        assert str(helper.pid) in {a["entities"].get("process.pid") for a in alerts()}
    finally:
        if helper is not None:
            helper.kill()
            helper.wait(timeout=30)
        if old_policy is None:
            policy.unlink(missing_ok=True)
        else:
            policy.write_text(old_policy, encoding="utf-8")
        pipe.PipeClient().send("reload_policy")
        undone = subprocess.run([*change, "--undo"], check=False, timeout=900).returncode
        left = entries()
        shutil.rmtree(top, ignore_errors=True)
    assert undone == AdminExit.OK
    assert left == ""


def test_an_unknown_program_at_the_microphone_is_alerted(service: dict[str, Any]) -> None:
    """Step 70: the runner has no microphone, so the note Windows would write is written here, in
    the user's part of the registry; the installed service finds it by the user's SID."""
    from prohori.endpoint import senses
    from prohori.endpoint.audit import read_records

    folder = Path.home() / f"prohori-senses-{os.getpid()}"
    folder.mkdir()
    program = folder / "listener.exe"
    program.write_bytes(b"MZ not a program")
    base = rf"{senses.STORE}\microphone\NonPackaged"
    name = str(program).replace("\\", "#")

    def alerts() -> list[dict[str, Any]]:
        records = read_records(DEFAULT_LAYOUT.audit_dir)
        found = [r["data"] for r in records if r["kind"] == "alert"]
        return [a for a in found if a["rule"] == "PRH-SPY-003"]

    before = len(alerts())
    time.sleep(30)  # the service's first look, 20 seconds after its start, is the baseline
    ticks = int((time.time() + 11_644_473_600) * 10_000_000)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{base}\{name}") as key:
        winreg.SetValueEx(key, "LastUsedTimeStart", 0, winreg.REG_QWORD, ticks)
        winreg.SetValueEx(key, "LastUsedTimeStop", 0, winreg.REG_QWORD, 0)
    began = time.monotonic()
    try:
        while len(alerts()) == before:
            assert time.monotonic() - began < 60, "no alert"
            time.sleep(0.25)
        measured("microphone", time.monotonic() - began)
        assert alerts()[-1]["entities"]["process.executable"].casefold() == str(program).casefold()
        shown = runner.invoke(app, ["senses"])
        assert "listener.exe" in shown.output
        assert "in use NOW" in shown.output
    finally:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{base}\{name}")
        shutil.rmtree(folder, ignore_errors=True)


#: Makes an authority that nobody holds a key of afterwards, trusts it, and tells its thumbprint.
TRUST = """
$ErrorActionPreference = 'Stop'
$where = 'Cert:\\LocalMachine\\My'
$made = New-SelfSignedCertificate -Subject 'CN=Prohori live test' -CertStoreLocation $where
$public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.RawData)
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$store.Open('ReadWrite'); $store.Add($public); $store.Close()
Remove-Item -LiteralPath $made.PSPath -DeleteKey
$made.Thumbprint
"""
DISTRUST = """
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$store.Open('ReadWrite')
$ours = @($store.Certificates | Where-Object Subject -eq 'CN=Prohori live test')
foreach ($one in $ours) { $store.Remove($one) }
$store.Close()
"""


def test_an_added_authority_is_alerted_and_the_network_is_read(service: dict[str, Any]) -> None:
    """Step 71a: the reader finds the runner's router, and the installed service tells an authority
    that was added to those the PC trusts. It is taken out again."""
    from prohori.endpoint import netstate
    from prohori.endpoint.audit import read_records

    state = netstate.read()
    print("router known:", bool(state.router), "hardware known:", bool(state.router_hardware))
    assert state.router
    assert state.authorities is not None

    def found() -> list[dict[str, Any]]:
        records = read_records(DEFAULT_LAYOUT.audit_dir)
        alerts = [r["data"] for r in records if r["kind"] == "alert"]
        return [a for a in alerts if a["rule"] == "PRH-LAN-003"]

    def run(script: str) -> str:
        done = subprocess.run(
            ["pwsh", "-NoProfile", "-Command", script], capture_output=True, text=True, check=False
        )
        assert done.returncode == 0, done.stderr[-800:]
        return done.stdout.strip()

    before = len(found())
    time.sleep(45)  # the service's first look, 30 seconds after its start, is the baseline
    try:
        thumbprint = run(TRUST).splitlines()[-1].strip()
        began = time.monotonic()
        while len(found()) == before:
            assert time.monotonic() - began < 90, "no alert"
            time.sleep(0.5)
        measured("authority", time.monotonic() - began)
        now = netstate.read().authorities or {}
        assert now.get(thumbprint) == "Prohori live test"
    finally:
        run(DISTRUST)
    assert thumbprint not in (netstate.read().authorities or {})


def test_neighbours_are_refused_and_allowed_again(service: dict[str, Any]) -> None:
    """Step 71b: the rule is there, enabled and for the local network only, and the undo removes it.
    Windows is asked directly, not through Prohori's reader."""
    from prohori.endpoint.neighbours import DOORS, FIX_ID

    script = """
$r = Get-NetFirewallRule -Name 'Prohori-neighbours' -ErrorAction SilentlyContinue
if ($r) {
  $ports = ($r | Get-NetFirewallPortFilter).LocalPort -join ','
  $from = ($r | Get-NetFirewallAddressFilter).RemoteAddress -join ','
  "$($r.Enabled) $($r.Direction) $($r.Action) $from $ports"
}
exit 0
"""

    def rule() -> str:
        done = subprocess.run(
            ["pwsh", "-NoProfile", "-Command", script], capture_output=True, text=True, check=True
        )
        return done.stdout.strip()

    assert rule() == ""
    change = [str(_executable()), "--admin", "checkup-fix", "--fix", FIX_ID]
    assert subprocess.run(change, check=False, timeout=900).returncode == AdminExit.OK
    try:
        print(rule())
        ports = ",".join(str(port) for port in DOORS)
        assert rule() == f"True Inbound Block LocalSubnet {ports}"
        assert "Remote Desktop" in runner.invoke(app, ["neighbours", "status"]).output
    finally:
        undone = subprocess.run([*change, "--undo"], check=False, timeout=900).returncode
    assert undone == AdminExit.OK
    assert rule() == ""


def test_the_boot_programs_are_read_unchanged_and_a_stranger_is_alerted(
    service: dict[str, Any], tmp_path: Path
) -> None:
    """Step 72a. Reading leaves the programs on the runner's EFI partition as they were. A file that
    no PC can start (text, named like a boot program) is put there, told by the installed service
    after its next start, and taken away again. Without such a partition only the reader runs."""
    import hashlib

    from prohori.endpoint import bootstate, bootstate_windows
    from prohori.endpoint.os.provenance import Signature, check_signature

    folder = bootstate_windows.efi_folder()
    state = bootstate.read()
    print("EFI partition:", folder, "programs:", state.files and len(state.files))
    print("measured:", state.log and (len(state.log.loaders), sorted(state.log.variables)))
    if state.log is not None:
        print("started by Windows' own copy:", [x in state.copies for x in state.log.loaders])
    assert state.copies
    if folder is None or state.files is None:
        copy = tmp_path / "EFI"
        shutil.copytree(Path(os.environ["WINDIR"]) / "Boot" / "EFI", copy)
        seen = bootstate_windows.read(copy).files
        assert seen
        assert set(seen.values()) <= state.copies
        return

    def content() -> dict[str, str]:
        return {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*.efi"))
        }

    before = content()
    assert before
    assert bootstate.read().files == state.files
    assert content() == before
    signed = {name: check_signature(f"{folder}\\{name}") for name in state.files}
    print({name: (s.value, state.files[name] in state.copies) for name, s in signed.items()})
    assert Signature.VALID in signed.values()

    def found() -> list[dict[str, Any]]:
        records = read_records(DEFAULT_LAYOUT.audit_dir)
        alerts = [r["data"] for r in records if r["kind"] == "alert"]
        return [a for a in alerts if str(a["rule"]).startswith("PRH-BOOT-")]

    def baseline() -> bool:
        return any(r["kind"] == "boot" for r in read_records(DEFAULT_LAYOUT.audit_dir))

    began = time.monotonic()
    while not baseline():
        assert time.monotonic() - began < 90, "no first look"
        time.sleep(1)
    assert found() == []
    ours = folder / "ProhoriTest"
    ours.mkdir()
    try:
        (ours / "test.efi").write_text("Prohori live test, no program", encoding="utf-8")
        installer.stop()
        installer.start()
        began = time.monotonic()
        while not found():
            assert time.monotonic() - began < 120, "no alert"
            time.sleep(0.5)
        measured("boot-file", time.monotonic() - began)
        assert [a["rule"] for a in found()] == ["PRH-BOOT-002"]
    finally:
        shutil.rmtree(ours)
    assert content() == before


def test_an_unsigned_driver_is_alerted_and_the_others_have_a_signer(
    service: dict[str, Any], tmp_path: Path
) -> None:
    """Step 72b. A text file is registered as a driver that nothing starts, told by the installed
    service after its next start, and its entry is taken away again."""
    from prohori.endpoint import drivers

    began = time.monotonic()
    listed = drivers.read()
    assert listed
    unsigned = [d.name for d in listed if not d.signer]
    print(f"{len(listed)} drivers in {time.monotonic() - began:.1f} s, unsigned: {unsigned}")
    print(sorted({d.signer for d in listed}))
    assert len(unsigned) < len(listed) / 50

    def records(kind: str) -> list[dict[str, Any]]:
        every = read_records(DEFAULT_LAYOUT.audit_dir)
        return [r["data"] for r in every if r["kind"] == kind]

    def found() -> list[dict[str, Any]]:
        return [a for a in records("alert") if a["rule"] == "PRH-DRV-002"]

    began = time.monotonic()
    while not records("drivers"):
        assert time.monotonic() - began < 150, "no first look"
        time.sleep(1)
    assert found() == []
    file = tmp_path / "prohori-test.sys"
    file.write_text("Prohori live test, no driver", encoding="utf-8")
    sc = str(Path(os.environ["WINDIR"]) / "System32" / "sc.exe")
    make = [sc, "create", "ProhoriTestDriver", "type=", "kernel", "start=", "demand"]
    subprocess.run([*make, "binPath=", str(file)], check=True)
    try:
        installer.stop()
        installer.start()
        began = time.monotonic()
        while not found():
            assert time.monotonic() - began < 150, "no alert"
            time.sleep(0.5)
        measured("driver", time.monotonic() - began)
        assert len(found()) == 1
    finally:
        subprocess.run([sc, "delete", "ProhoriTestDriver"], check=True)


def test_the_devices_are_read_and_remembered(service: dict[str, Any]) -> None:
    """Step 73a. A runner cannot be given a real keyboard, so only the reading is tried."""
    from prohori.endpoint import devices

    state = devices.read()
    assert state is not None
    print("devices:", [(d.kind.value, d.model, d.name) for d in state.devices])
    print("screen locked:", state.locked)
    records = [r["data"] for r in read_records(DEFAULT_LAYOUT.audit_dir) if r["kind"] == "devices"]
    assert records
    known = {key for record in records for key in record["devices"]}
    assert {f"{d.kind.value}|{d.model}" for d in state.devices} <= known


def test_an_ended_service_comes_back_and_tells(service: dict[str, Any]) -> None:
    """Step 75c: the service's process is ended, as malware with administrator rights would. Windows
    starts it again, and it alerts because the PC ran on."""
    import psutil

    def pid() -> int:
        found: int | None = psutil.win_service_get("Prohori").pid()
        return found or 0

    def told() -> bool:
        records = read_records(DEFAULT_LAYOUT.audit_dir)
        return any(r["kind"] == "alert" and r["data"]["rule"] == "PRH-SELF-005" for r in records)

    before = pid()
    assert before
    assert not told()
    began = time.monotonic()
    psutil.Process(before).kill()
    while not told():
        assert time.monotonic() - began < 180, "no alert"
        time.sleep(1)
    print(f"back and told {time.monotonic() - began:.0f} s after it was ended")
    assert pid() not in {0, before}


def test_names_are_looked_up_encrypted_and_filtered_and_put_back(
    service: dict[str, Any],
) -> None:
    """Step 86c: every adapter asks Quad9 encrypted, names are found, a test name it refuses is
    not, and the undo brings back exactly what was there."""
    from prohori.endpoint.checkup import filtered_dns
    from prohori.endpoint.checkup.harden_windows import WindowsHardener

    before = WindowsHardener()._names_read("")
    print("before:", before)
    change = [str(_executable()), "--admin", "checkup-fix", "--fix", "encrypted-dns"]
    done = subprocess.run(change, check=False, timeout=900).returncode
    print(pipe.PipeClient().send("checkup_fixes").result["jobs"][-1])
    assert done == AdminExit.OK
    try:
        now = WindowsHardener()._names_read("")
        assert filtered_dns.is_on(now), now
        assert socket.gethostbyname("example.com")
        with pytest.raises(socket.gaierror):  # made by Quad9 to be refused
            socket.gethostbyname("isitblocked.org")
    finally:
        undone = subprocess.run([*change, "--undo"], check=False, timeout=900).returncode
    assert undone == AdminExit.OK
    assert WindowsHardener()._names_read("") == before
    assert socket.gethostbyname("example.com")
