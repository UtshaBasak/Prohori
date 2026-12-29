# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The vault (step 64c); only in temporary folders."""

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy import parse_policy
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.vault import KEEP_FREE, Settings, Vault, VaultError

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
PLENTY = KEEP_FREE + 1024**3


class Rig:
    def __init__(self, base: Path) -> None:
        self.now = datetime(2026, 12, 24, 9, tzinfo=UTC)
        self.free = PLENTY
        self.home = base / "home"
        self.home.mkdir()
        self.vault = Vault(base / "vault", lambda: self.now, lambda: self.free)
        self.settings = Settings(folders=(str(self.home),))
        self.base = base

    def write(self, name: str, text: str) -> Path:
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def later(self, **span: float) -> None:
        self.now += timedelta(**span)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def restored(folder: Path) -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in folder.rglob("*") if p.is_file()}


def test_only_changes_are_copied_and_every_run_can_be_restored(rig: Rig) -> None:
    rig.write("a.txt", "one")
    rig.write("deep/b.txt", "same")
    rig.write("deep/c.txt", "same")
    first = rig.vault.back_up(rig.settings)
    assert (len(first.files), first.copied) == (3, 3)
    assert len(list((rig.vault.root / "blobs").glob("*/*"))) == 2  # one for equal contents
    rig.later(hours=6)
    rig.write("a.txt", "two!")
    second = rig.vault.back_up(rig.settings)
    assert second.copied == 1
    assert [r.id for r in rig.vault.runs()] == [second.id, first.id]
    done = rig.vault.restore(first.id, rig.base / "out")
    assert done == (3, [])

    assert restored(rig.base / "out") == {"a.txt": "one", "b.txt": "same", "c.txt": "same"}
    under = str(rig.home / "deep")
    done = rig.vault.restore(second.id, rig.base / "part", under)
    assert done[0] == 2

    assert (rig.home / "a.txt").read_text(encoding="utf-8") == "two!"  # the original stays


def test_after_an_encryption_the_good_run_is_never_removed(rig: Rig) -> None:
    for n in range(60):
        rig.write(f"f{n}.txt", f"text {n}")
    good = rig.vault.back_up(rig.settings)
    assert not good.mass_change
    rig.later(hours=6)
    for n in range(60):
        (rig.home / f"f{n}.txt").unlink()
        rig.write(f"f{n}.txt.locked", f"noise {n}")
    bad = rig.vault.back_up(rig.settings)
    assert bad.mass_change
    for _ in range(5):
        rig.later(days=30)
        assert not rig.vault.back_up(rig.settings).mass_change
    ids = {r.id for r in rig.vault.runs()}
    assert good.id in ids
    done = rig.vault.restore(good.id, rig.base / "out")
    assert done == (60, [])


def test_old_runs_and_their_contents_go(rig: Rig) -> None:
    rig.write("a.txt", "one")
    old = rig.vault.back_up(rig.settings)
    rig.later(days=15)
    rig.write("a.txt", "second")
    new = rig.vault.back_up(rig.settings)
    assert [r.id for r in rig.vault.runs()] == [new.id]
    assert old.files != new.files
    assert len(list((rig.vault.root / "blobs").glob("*/*"))) == 1


def test_a_damaged_list_removes_no_content(rig: Rig) -> None:
    rig.write("a.txt", "one")
    run = rig.vault.back_up(rig.settings)
    (rig.vault.root / "runs" / f"{run.id}.json").write_text("{", encoding="utf-8")
    rig.later(hours=1)
    (rig.home / "a.txt").unlink()
    rig.vault.back_up(rig.settings)
    assert len(list((rig.vault.root / "blobs").glob("*/*"))) == 1
    with pytest.raises(VaultError):
        rig.vault.get(run.id)


def test_limits(rig: Rig) -> None:
    rig.write("big.txt", "x" * 100)
    rig.write("small.txt", "y" * 10)
    rig.write("node_modules/m.js", "z")
    tight = Settings(folders=(str(rig.home), str(rig.base / "no")), max_file_bytes=50)
    run = rig.vault.back_up(tight)
    assert (run.too_large, [Path(p).name for p in run.files]) == (1, ["small.txt"])
    assert len(run.missing) == 1
    rig.free = KEEP_FREE  # the drive is nearly full
    rig.later(hours=1)
    rig.write("small.txt", "y" * 11)
    full = rig.vault.back_up(tight)
    assert (full.no_room, full.copied) == (1, 0)
    assert full.files == run.files  # the older version stays listed


def test_links_are_not_followed(rig: Rig) -> None:
    outside = rig.base / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    try:
        (rig.home / "link").symlink_to(outside, target_is_directory=True)
        (rig.home / "file.txt").symlink_to(outside / "secret.txt")
    except OSError:
        pytest.skip("this account may not create links")
    assert rig.vault.back_up(rig.settings).files == {}


def test_restore_replaces_nothing_and_checks_the_copy(rig: Rig) -> None:
    rig.write("a.txt", "one")
    run = rig.vault.back_up(rig.settings)
    with pytest.raises(VaultError, match="not empty"):
        rig.vault.restore(run.id, rig.home)
    with pytest.raises(VaultError):
        rig.vault.restore("../../x", rig.base / "out")
    (blob,) = (rig.vault.root / "blobs").glob("*/*")
    blob.write_text("bad", encoding="utf-8")
    written, failed = rig.vault.restore(run.id, rig.base / "out")
    assert (written, len(failed)) == (0, 1)
    assert restored(rig.base / "out") == {}


def test_a_list_cannot_lead_out_of_the_folder(rig: Rig) -> None:
    rig.write("a.txt", "one")
    run = rig.vault.back_up(rig.settings)
    file = rig.vault.root / "runs" / f"{run.id}.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    (entry,) = data["files"].values()
    data["files"] = {"/x/../../../evil.txt": entry}
    file.write_text(json.dumps(data), encoding="utf-8")
    done = rig.vault.restore(run.id, rig.base / "out")
    assert done[0] == 0

    assert not list(rig.base.glob("**/evil.txt"))


# ---------------------------------------------------------------- policy, service and commands


def test_the_policy_names_the_folders() -> None:
    policy, errors = parse_policy(
        {"version": 1, "vault": {"folders": ["C:\\Users\\me\\Documents"], "every": "2h"}}
    )
    assert policy is not None, errors
    assert policy.vault.folders == ("C:\\Users\\me\\Documents",)
    assert policy.vault.every == timedelta(hours=2)
    for bad in ("Documents", "%USERPROFILE%\\Documents", "\\\\server\\share", "C:\\"):
        assert parse_policy({"version": 1, "vault": {"folders": [bad]}})[0] is None, bad


@pytest.fixture
def service(tmp_path: Path) -> Any:
    machine = FakeOS()
    home = tmp_path / "home"
    home.mkdir()
    for n in range(60):
        (home / f"f{n}.txt").write_text(f"text {n}", encoding="utf-8")
    keys = MemoryKeyStore(b"v" * 32)
    log = AuditLog(tmp_path / "audit", clock=machine.now, keys=keys, fsync=False)
    vault = Vault(tmp_path / "vault", machine.now, lambda: PLENTY)
    core = ServiceCore(machine, log, builtin(), vault=vault)
    core.start()
    yield machine, core, home, tmp_path
    log.close()


def test_the_service_copies_only_what_the_policy_names(
    service: tuple[FakeOS, ServiceCore, Path, Path],
) -> None:
    machine, core, home, base = service
    assert core.vault_watch is not None
    core.vault_watch.run("every")
    assert not (base / "vault").exists()
    settings = Settings(folders=(str(home),))
    core.path.policy = replace(core.path.policy, vault=settings)
    core.vault_watch.run("every")
    for file in home.iterdir():
        file.write_text("noise", encoding="utf-8")
    machine.advance(6 * 3600)
    core.vault_watch.run("every")
    records = list(read_records(base / "audit"))
    runs = [r["data"] for r in records if r["kind"] == "vault"]
    assert [(r["files"], r["mass_change"]) for r in runs] == [(60, False), (60, True)]
    assert "f1.txt" not in json.dumps(runs)  # no file names in the log
    assert [r["data"]["rule"] for r in records if r["kind"] == "alert"] == ["PRH-RANSOM-004"]
    caller = Caller(user="S-1-5-21-1-1001", elevated=False, pid=44)
    answer = LoopbackClient(core.handle, caller).send("vault")
    assert answer.ok
    assert answer.result["mass_change"]
    assert answer.result["folders"] == 1


def test_the_commands(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.write("a.txt", "one")
    run = rig.vault.back_up(rig.settings)
    option = ["--dir", str(rig.vault.root)]
    listed = runner.invoke(app, ["vault", "list", *option])
    assert run.id in listed.output
    out = rig.base / "out"
    done = runner.invoke(app, ["vault", "restore", run.id, "--to", str(out), *option])
    assert done.exit_code == 0, done.output
    assert restored(out) == {"a.txt": "one"}
    again = runner.invoke(app, ["vault", "restore", run.id, "--to", str(out), *option])
    assert again.exit_code == 2

    def refused(self: Vault) -> list[Any]:
        raise PermissionError(13, "no")

    monkeypatch.setattr(Vault, "runs", refused)
    assert "administrator" in runner.invoke(app, ["vault", "list", *option]).output


def test_a_run_is_handed_out_and_taken_back(rig: Rig) -> None:
    rig.write("a.txt", "one")
    lost = rig.write("b.txt", "two")
    run = rig.vault.back_up(rig.settings)
    assert rig.vault.ids() == [run.id]
    rig.vault._blob(run.files[str(lost)][0]).unlink()
    secured = []
    (rig.vault.handed).mkdir()
    (rig.vault.handed / "of before").mkdir()
    written = rig.vault.hand_out(run.id, lambda p: secured.append((p, list(p.iterdir()))))
    assert written == 1
    assert secured == [(rig.vault.handed, [])]  # its rights come before the files
    found = restored(rig.vault.handed / run.id)
    assert found["a.txt"] == "one"
    assert "b.txt" in found["NOT BROUGHT BACK.txt"]
    rig.vault.take_back(3600)  # it was handed out just now
    assert rig.vault.handed.is_dir()
    rig.vault.take_back()
    assert not rig.vault.handed.exists()
    rig.vault.take_back()
    assert rig.vault.ids() == [run.id]


def test_nothing_is_handed_out_without_room(rig: Rig) -> None:
    rig.write("a.txt", "one")
    run = rig.vault.back_up(rig.settings)
    rig.free = KEEP_FREE
    with pytest.raises(VaultError, match="not enough room"):
        rig.vault.hand_out(run.id, lambda _p: None)
    with pytest.raises(VaultError):
        rig.vault.hand_out("../x", lambda _p: None)
    assert not rig.vault.handed.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' access lists")
def test_what_is_handed_out_can_be_read_by_one_user_and_changed_by_none(rig: Rig) -> None:
    """With Windows' own rights, where the tests run as an administrator (on GitHub)."""
    import ctypes

    if not ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("only an administrator can hand anything out")
    import win32security

    from prohori.endpoint.service import acl
    from prohori.endpoint.service.layout import handed_sddl

    rig.write("a.txt", "one")
    run = rig.vault.back_up(rig.settings)
    sid = "S-1-5-21-1-2-3-1001"
    acl.enable_privileges()
    acl.own_as_administrators()
    rig.vault.hand_out(run.id, lambda p: acl.secure_folder(p, handed_sddl(sid)))
    (file,) = list(rig.vault.handed.rglob("a.txt"))
    rights = win32security.GetNamedSecurityInfo(
        str(file), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
    ).GetSecurityDescriptorDacl()
    found = {
        win32security.ConvertSidToStringSid(rights.GetAce(i)[2]): rights.GetAce(i)[1]
        for i in range(rights.GetAceCount())
    }
    assert set(found) == {"S-1-5-18", "S-1-5-32-544", sid}
    writes = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000  # write, append, delete, change the rights
    assert found[sid] & writes == 0
    assert found[sid] & 0x1
