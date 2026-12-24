# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The installed layout and its checks: access lists, user SIDs, paths, which key signs which
log, and how a client decides the pipe is served by the installed service. Also the key file."""

import base64
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.endpoint.audit import (
    AuditLog,
    FileKeyStore,
    KeyringKeyStore,
    KeyStoreError,
    MemoryKeyStore,
)
from prohori.endpoint.os import FakeOS
from prohori.endpoint.service import layout as layout_module
from prohori.endpoint.service.layout import (
    DEFAULT_LAYOUT,
    PRIVATE_SDDL,
    SERVICE_SDDL,
    SHARED_SDDL,
    Layout,
    binary_of,
    is_under,
    keys_for,
    outside,
    same_path,
    server_problem,
    valid_user_sid,
)

EXE = "C:\\Program Files\\Prohori\\0a1b2c3d\\prohori-service.exe"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def test_every_folder_is_owned_by_administrators_and_protected() -> None:
    for _folder, sddl in DEFAULT_LAYOUT.folders():
        assert sddl.startswith("O:BAG:SYD:PAI")  # owner Administrators, nothing inherited
        assert "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" in sddl


def test_users_may_read_shared_folders_and_never_write() -> None:
    assert "(A;OICI;0x1200a9;;;BU)" in SHARED_SDDL
    for sddl in (SHARED_SDDL, PRIVATE_SDDL):
        for ace in sddl.split("(")[1:]:
            if ace.endswith(";;;BU)"):
                assert ";FA;" not in ace
                assert "0x1200a9" in ace  # read and run only


def test_the_key_quarantine_snapshots_and_bookmarks_are_administrators_only() -> None:
    private = {f.name for f, sddl in DEFAULT_LAYOUT.folders() if sddl == PRIVATE_SDDL}
    assert private == {"keys", "quarantine", "snapshots", "state", "vault"}
    assert DEFAULT_LAYOUT.bookmark_file.parent == DEFAULT_LAYOUT.state_dir
    assert "BU" not in PRIVATE_SDDL
    assert DEFAULT_LAYOUT.key_file.parent == DEFAULT_LAYOUT.keys_dir


def test_the_folders_match_the_response_engine_defaults() -> None:
    from prohori.endpoint.response.actions import DEFAULT_QUARANTINE_DIR, DEFAULT_SNAPSHOT_DIR

    assert same_path(DEFAULT_LAYOUT.quarantine_dir, DEFAULT_QUARANTINE_DIR)
    assert same_path(DEFAULT_LAYOUT.snapshot_dir, DEFAULT_SNAPSHOT_DIR)


def test_signed_in_users_may_only_query_the_service() -> None:
    au = next(ace for ace in SERVICE_SDDL.split("(") if ace.endswith(";;;AU)"))
    rights = au.split(";")[2]
    pairs = {rights[i : i + 2] for i in range(0, len(rights), 2)}
    assert pairs == {"CC", "LC", "SW", "LO", "CR", "RC"}  # query, interrogate, read
    assert not pairs & {"RP", "WP", "DT", "SD", "WD", "WO", "DC"}  # start, stop, change


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("S-1-5-21-1004336348-1177238915-682003330-1001", True),
        ("S-1-5-18", False),  # SYSTEM
        ("S-1-1-0", False),  # Everyone
        ("S-1-5-32-545", False),  # Users
        ("S-1-5-21-1-2-3-1001)(A;;GA;;;WD", False),  # an injected access entry
        ("", False),
        (None, False),
        (1001, False),
    ],
)
def test_valid_user_sid(text: object, ok: bool) -> None:
    assert (valid_user_sid(text) is not None) is ok


@pytest.mark.parametrize(
    ("path", "root", "inside"),
    [
        ("C:\\Program Files\\Prohori\\_internal\\x.pyd", "C:\\Program Files\\Prohori", True),
        ("c:\\program files\\prohori", "C:\\Program Files\\Prohori\\", True),
        ("C:\\Program Files\\Prohori-evil\\x.py", "C:\\Program Files\\Prohori", False),
        ("C:\\Program Files\\Prohori\\..\\evil\\x.py", "C:\\Program Files\\Prohori", False),
        ("C:\\Users\\me\\x.py", "C:\\Program Files\\Prohori", False),
    ],
)
def test_is_under(path: str, root: str, inside: bool) -> None:
    assert is_under(path, root) is inside


def test_outside_lists_each_foreign_path_once() -> None:
    paths = ["C:\\P\\a.py", "C:\\U\\b.py", "C:\\U\\b.py", "", "C:\\P"]
    assert outside(paths, "C:\\P") == ["C:\\U\\b.py"]


@pytest.mark.parametrize(
    ("command_line", "binary"),
    [
        (f'"{EXE}"', EXE),
        (f'"{EXE}" --flag', EXE),
        ("C:\\Program Files\\Prohori\\0a1b2c3d\\prohori-service.exe -x", EXE),
        ('"C:\\unterminated', "C:\\unterminated"),
        ("C:\\tools\\svc", "C:\\tools\\svc"),
    ],
)
def test_binary_of(command_line: str, binary: str) -> None:
    assert binary_of(command_line) == binary


def test_the_installed_service_is_trusted() -> None:
    assert server_problem(900, 900, f'"{EXE}"') is None
    assert same_path(DEFAULT_LAYOUT.executable("0a1b2c3d"), EXE)
    found = DEFAULT_LAYOUT.installed(f'"{EXE}"')
    assert found is not None
    assert same_path(found, EXE)


@pytest.mark.parametrize(
    ("pid", "service_pid", "command_line", "words"),
    [
        (900, None, None, "no Prohori service is installed"),
        (900, 0, f'"{EXE}"', "it is not running"),
        (900, 901, f'"{EXE}"', "not by the installed service"),
        (900, 900, '"C:\\Users\\me\\prohori-service.exe"', "not prohori-service.exe"),
        (900, 900, '"C:\\Program Files\\Prohori\\prohori-service.exe"', "not prohori-service"),
        (900, 900, '"C:\\Program Files\\Prohori\\x\\y\\prohori-service.exe"', "not prohori"),
        (900, 900, '"C:\\Program Files\\Prohori\\0a1b\\other.exe"', "not prohori-service"),
        (900, 900, '"C:\\Program Files\\Prohori\\..\\x\\prohori-service.exe"', "not prohori"),
    ],
)
def test_anything_else_is_refused(
    pid: int, service_pid: int | None, command_line: str | None, words: str
) -> None:
    problem = server_problem(pid, service_pid, command_line)
    assert problem is not None
    assert words in problem


# ---------------------------------------------------------------------- the key file


def test_the_key_file_is_created_once_and_read_back(tmp_path: Path) -> None:
    store = FileKeyStore(tmp_path / "audit.key")
    assert store.get() is None
    key = store.get_or_create()
    assert len(key) == 32
    assert FileKeyStore(tmp_path / "audit.key").get_or_create() == key
    assert base64.b64decode((tmp_path / "audit.key").read_bytes()) == key


@pytest.mark.parametrize(
    ("content", "words"),
    [("not base64!", "not valid"), (base64.b64encode(b"short").decode(), "wrong length")],
)
def test_a_changed_key_file_is_refused(tmp_path: Path, content: str, words: str) -> None:
    (tmp_path / "audit.key").write_text(content, encoding="ascii")
    with pytest.raises(KeyStoreError, match=words):
        FileKeyStore(tmp_path / "audit.key").get()


def test_an_unreadable_key_file_needs_an_administrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> str:
        raise PermissionError

    path = tmp_path / "audit.key"
    path.write_text("x", encoding="ascii")
    monkeypatch.setattr(Path, "read_text", refuse)
    with pytest.raises(KeyStoreError, match="administrator prompt"):
        FileKeyStore(path).get()


def test_a_missing_key_folder_is_reported(tmp_path: Path) -> None:
    with pytest.raises(KeyStoreError, match="cannot be created"):
        FileKeyStore(tmp_path / "missing" / "audit.key").get_or_create()


def test_a_key_written_by_another_writer_first_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.key"
    other = b"k" * 32
    store = FileKeyStore(path)
    real_get = store.get
    calls = {"n": 0}

    def racing_get() -> bytes | None:
        calls["n"] += 1
        if calls["n"] == 1:
            path.write_text(base64.b64encode(other).decode(), encoding="ascii")
            return None  # read before the other writer finished
        return real_get()

    monkeypatch.setattr(store, "get", racing_get)
    assert store.get_or_create() == other


# ---------------------------------------------------------------------- which key


def test_the_installed_log_uses_the_key_file(tmp_path: Path) -> None:
    layout = Layout(install_dir=tmp_path / "i", data_dir=tmp_path / "d")
    assert isinstance(keys_for(layout.audit_dir, layout), FileKeyStore)
    assert isinstance(keys_for(tmp_path / "other", layout), KeyringKeyStore)
    assert isinstance(keys_for(tmp_path / "other"), KeyringKeyStore)


def test_audit_verify_checks_the_installed_log_with_the_key_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = Layout(install_dir=tmp_path / "i", data_dir=tmp_path / "d")
    monkeypatch.setattr(layout_module, "DEFAULT_LAYOUT", layout)
    layout.keys_dir.mkdir(parents=True)
    machine = FakeOS()
    with AuditLog(
        layout.audit_dir,
        clock=machine.now,
        keys=FileKeyStore(layout.key_file),
        checkpoint_every=2,
        fsync=False,
    ) as log:
        for n in range(5):
            log.append("note", {"n": n})
    result = runner.invoke(app, ["audit", "verify", "--dir", str(layout.audit_dir), "-f", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["checkpoints_verified"] >= 2
    assert data["key_id"] is not None


def test_audit_verify_says_where_the_missing_key_should_be(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout = Layout(install_dir=tmp_path / "i", data_dir=tmp_path / "d")
    monkeypatch.setattr(layout_module, "DEFAULT_LAYOUT", layout)
    machine = FakeOS()
    with AuditLog(layout.audit_dir, clock=machine.now, keys=MemoryKeyStore(), fsync=False) as log:
        log.append("note", {"n": 1})
    result = runner.invoke(app, ["audit", "verify", "--dir", str(layout.audit_dir)])
    assert "no audit key in the service's key file" in result.output
