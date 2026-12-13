# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Keys moved out of MCP settings into the credential store (step 51c): the references, the
proxy reading them when it starts a server, and the fix with its undo, on ``FakeOS`` and a
credential store in memory. No test here touches the real credential store."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from prohori.cli.guard import hook_settings
from prohori.endpoint.agents import credentials, inventory
from prohori.endpoint.agents.credentials import CredentialError, MemoryCredentials
from prohori.endpoint.agents.fixes import Fixer, FixError
from prohori.endpoint.agents.model import Kind
from prohori.endpoint.audit import read_records
from prohori.endpoint.mcp import run as run_module
from prohori.endpoint.os.fake import FakeOS
from prohori.endpoint.response.journal import State
from tests.unit.endpoint.test_agents_fixes import PYTHON, STATE, DiskOS, finding
from tests.unit.endpoint.test_agents_inventory import HOOKED, places, put
from tests.unit.endpoint.test_guard_dlp import GITHUB, rnd


@pytest.fixture(autouse=True)
def no_real_store(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        msg = "a test reached the real credential store"
        raise AssertionError(msg)

    monkeypatch.setattr(credentials.KeyringCredentials, "_keyring", refuse)


def make(tmp_path: Path, fake: Any, store: Any) -> Fixer:
    return Fixer(
        fake,
        root=tmp_path / "agents",
        python=PYTHON,
        hook_settings=hook_settings(PYTHON),
        credential_store=store,
    )


def _file(entry: dict[str, Any]) -> str:
    return json.dumps({"numStartups": 1, "mcpServers": {"gh": entry}}, indent=2) + "\n"


TARGET = ("mcpServers", "gh", "env", "GITHUB_TOKEN")


# ---------------------------------------------------------------- references


def test_references_and_resolving() -> None:
    store = MemoryCredentials()
    store.set("gh/GITHUB_TOKEN/ab12", GITHUB)
    env = {"PATH": "x", "GITHUB_TOKEN": credentials.reference("gh/GITHUB_TOKEN/ab12")}
    assert credentials.resolve(env, store) == {"PATH": "x", "GITHUB_TOKEN": GITHUB}
    assert credentials.resolve({"PATH": "x"}) is None  # nothing referred to: no store needed
    assert credentials.referenced("prohori-credential:a/b/c") == "a/b/c"
    assert credentials.referenced("prohori-credential:") is None
    assert credentials.referenced("prohori-credential:a\nb") is None
    with pytest.raises(CredentialError, match="GITHUB_TOKEN") as raised:
        credentials.resolve({"GITHUB_TOKEN": credentials.reference("gone")}, MemoryCredentials())
    assert "gone" not in str(raised.value)


def test_a_reference_is_not_a_secret_to_the_checkup(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(Path(p.home) / ".claude" / "settings.json", HOOKED)
    entry = {
        "command": "node",
        "args": ["s.js"],
        "env": {"GITHUB_TOKEN": credentials.reference(f"gh/{rnd(8)}")},
    }
    put(Path(p.home) / ".claude.json", {"mcpServers": {"gh": entry}})
    assert [f for f in inventory.check(p).findings if f.kind is Kind.PLAIN_SECRET] == []


def test_the_checkup_offers_to_move_keys_of_local_servers_only(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(Path(p.home) / ".claude" / "settings.json", HOOKED)
    put(
        Path(p.home) / ".claude.json",
        {
            "mcpServers": {
                "gh": {"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}},
                "web": {
                    "type": "http",
                    "url": "https://mcp.example.com",
                    "headers": {"Authorization": f"Bearer {rnd(30)}"},
                },
            }
        },
    )
    by_where = {f.where: f for f in inventory.check(p).findings if f.kind is Kind.PLAIN_SECRET}
    assert by_where["mcpServers.gh.env.GITHUB_TOKEN"].fix_kind == "credential"
    assert by_where["mcpServers.gh.env.GITHUB_TOKEN"].target == TARGET
    assert by_where["mcpServers.web.headers.Authorization"].fix_kind == ""


# ---------------------------------------------------------------- the proxy


def test_the_proxy_gives_the_server_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    store = MemoryCredentials()
    store.set("gh/T/1", GITHUB)
    monkeypatch.setattr(credentials, "KeyringCredentials", lambda: store)
    monkeypatch.setenv("GITHUB_TOKEN", credentials.reference("gh/T/1"))
    seen: dict[str, Any] = {}

    def fake_run(name: str, command: list[str], **kwargs: Any) -> int:
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(run_module, "run", fake_run)
    assert run_module.main(["--name", "gh", "--", "node", "s.js"]) == 0
    assert seen["env"]["GITHUB_TOKEN"] == GITHUB


def test_the_proxy_does_not_start_a_server_without_its_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(credentials, "KeyringCredentials", MemoryCredentials)
    monkeypatch.setenv("GITHUB_TOKEN", credentials.reference("gh/T/missing"))
    monkeypatch.setattr(run_module, "run", lambda *_a, **_k: pytest.fail("started"))
    assert run_module.main(["--name", "gh", "--", "node", "s.js"]) == 2
    err = capsys.readouterr().err
    assert "GITHUB_TOKEN" in err
    assert "was not started" in err


# ---------------------------------------------------------------- the fix


def test_a_key_is_moved_out_and_back(tmp_path: Path) -> None:
    fake = FakeOS()
    original = _file(
        {"command": "npx", "args": ["-y", "gh@1.0.0"], "env": {"GITHUB_TOKEN": GITHUB, "LOG": "1"}}
    )
    fake.write_text(STATE, original)
    store = MemoryCredentials()
    f = make(tmp_path, fake, store)
    plan = f.plan(finding("credential", STATE, TARGET), places(tmp_path))
    assert "behind Prohori's proxy" in plan.lines[0]
    assert GITHUB not in " ".join(plan.lines)
    action = f.apply(plan)
    entry = json.loads(fake.read_text(STATE))["mcpServers"]["gh"]
    (account,) = store.stored
    assert store.stored[account] == GITHUB
    assert entry["env"] == {"GITHUB_TOKEN": credentials.reference(account), "LOG": "1"}
    assert entry["command"] == PYTHON
    # the key is nowhere on disk but in the store: not in the file, the journal or a copy
    assert all(GITHUB.encode() not in stored.data for stored in fake._files.values())
    assert GITHUB not in json.dumps(read_records(tmp_path / "agents" / "journal"))
    assert "removed from the credential store" in f.undo(action)
    assert fake.read_text(STATE) == original
    assert store.stored == {}
    assert f.journal().actions[action].state is State.UNDONE


def test_an_already_wrapped_server_only_moves_the_key(tmp_path: Path) -> None:
    fake = FakeOS()
    wrapped = {
        "command": PYTHON,
        "args": ["-m", "prohori.endpoint.mcp.run", "--name", "gh", "--", "node", "s.js"],
        "env": {"GITHUB_TOKEN": GITHUB},
    }
    fake.write_text(STATE, _file(wrapped))
    f = make(tmp_path, fake, MemoryCredentials())
    plan = f.plan(finding("credential", STATE, TARGET), places(tmp_path))
    assert [op["op"] for op in plan.ops] == ["credential"]


def test_a_store_that_refuses_changes_nothing(tmp_path: Path) -> None:
    class Refusing(MemoryCredentials):
        def set(self, name: str, secret: str) -> None:
            msg = "the credential store refused the write: X"
            raise CredentialError(msg)

    fake = FakeOS()
    original = _file({"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}})
    fake.write_text(STATE, original)
    store = Refusing()
    f = make(tmp_path, fake, store)
    with pytest.raises(FixError, match="refused the write"):
        f.apply(f.plan(finding("credential", STATE, TARGET), places(tmp_path)))
    assert fake.read_text(STATE) == original
    assert store.stored == {}
    (record,) = f.fixes()
    assert record.state is State.FAILED


def test_a_failed_write_takes_the_stored_copy_away(tmp_path: Path) -> None:
    class Unwritable(FakeOS):
        def write_text(self, path: str, text: str) -> None:
            if path == STATE and GITHUB not in text:
                msg = "disk full"
                raise OSError(msg)
            super().write_text(path, text)

    fake = Unwritable()
    fake.write_text(
        STATE, _file({"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}})
    )
    store = MemoryCredentials()
    f = make(tmp_path, fake, store)
    with pytest.raises(FixError, match="disk full"):
        f.apply(f.plan(finding("credential", STATE, TARGET), places(tmp_path)))
    assert store.stored == {}


def test_undo_needs_the_stored_key(tmp_path: Path) -> None:
    fake = FakeOS()
    fake.write_text(
        STATE, _file({"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}})
    )
    store = MemoryCredentials()
    f = make(tmp_path, fake, store)
    action = f.apply(f.plan(finding("credential", STATE, TARGET), places(tmp_path)))
    moved = fake.read_text(STATE)
    store.stored.clear()  # removed by hand in Credential Manager
    with pytest.raises(FixError, match="no longer in the credential store"):
        f.undo(action)
    assert fake.read_text(STATE) == moved


def test_without_a_store_or_with_a_reference_there_is_nothing_to_move(tmp_path: Path) -> None:
    fake = FakeOS()
    fake.write_text(
        STATE, _file({"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}})
    )
    with pytest.raises(FixError, match="not available"):
        make(tmp_path, fake, None).plan(finding("credential", STATE, TARGET), places(tmp_path))
    fake.write_text(
        STATE,
        _file({"command": "node", "args": [], "env": {"GITHUB_TOKEN": credentials.reference("x")}}),
    )
    with pytest.raises(FixError, match="no longer where it was found"):
        make(tmp_path, fake, MemoryCredentials()).plan(
            finding("credential", STATE, TARGET), places(tmp_path)
        )


def test_check_fix_check_undo_on_real_files(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(Path(p.home) / ".claude" / "settings.json", HOOKED)
    state = Path(p.home) / ".claude.json"
    original = _file({"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}})
    put(state, original)
    store = MemoryCredentials()
    f = make(tmp_path, DiskOS(), store)
    (secret,) = [x for x in inventory.check(p).findings if x.kind is Kind.PLAIN_SECRET]
    action = f.apply(f.plan(secret, p))
    assert [x for x in inventory.check(p).findings if x.kind is Kind.PLAIN_SECRET] == []
    assert GITHUB not in state.read_text(encoding="utf-8")
    f.undo(action)
    assert state.read_text(encoding="utf-8") == original


# ---------------------------------------------------------------- the real store's wrapper


class FakeKeyring:
    """``keyring``'s three calls, in memory; ``broken`` makes each one fail like a backend."""

    def __init__(self, *, broken: bool = False) -> None:
        self.stored: dict[tuple[str, str], str] = {}
        self.broken = broken

    def _check(self) -> None:
        if self.broken:
            msg = "backend error"
            raise RuntimeError(msg)

    def get_password(self, service: str, name: str) -> str | None:
        self._check()
        return self.stored.get((service, name))

    def set_password(self, service: str, name: str, secret: str) -> None:
        self._check()
        self.stored[(service, name)] = secret

    def delete_password(self, service: str, name: str) -> None:
        self._check()
        del self.stored[(service, name)]


def test_the_keyring_wrapper(monkeypatch: pytest.MonkeyPatch) -> None:
    backend = FakeKeyring()
    monkeypatch.setattr(credentials.KeyringCredentials, "_keyring", lambda _self: backend)
    store = credentials.KeyringCredentials()
    assert store.get("a") is None
    store.set("a", GITHUB)
    assert backend.stored == {(credentials.SERVICE, "a"): GITHUB}
    assert store.get("a") == GITHUB
    store.delete("a")
    store.delete("a")  # already gone: nothing happens
    assert backend.stored == {}


def test_the_keyring_wrapper_hides_backend_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        credentials.KeyringCredentials, "_keyring", lambda _self: FakeKeyring(broken=True)
    )
    store = credentials.KeyringCredentials()
    calls: list[tuple[Callable[[], object], str]] = [
        (lambda: store.get("a"), "refused the read: RuntimeError"),
        (lambda: store.set("a", GITHUB), "refused the write: RuntimeError"),
        (lambda: store.delete("a"), "refused the removal: RuntimeError"),
    ]
    for call, words in calls:
        with pytest.raises(CredentialError, match=words) as raised:
            call()
        assert GITHUB not in str(raised.value)


def test_without_keyring_the_store_says_what_to_install(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    real_import = builtins.__import__

    def no_keyring(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "keyring":
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.undo()  # the autouse guard replaced _keyring; this test needs the real one
    monkeypatch.setattr(builtins, "__import__", no_keyring)
    with pytest.raises(CredentialError, match="endpoint extra"):
        credentials.KeyringCredentials().get("a")


def test_an_undo_whose_store_fails_says_so(tmp_path: Path) -> None:
    class Failing(MemoryCredentials):
        fail_get = False
        fail_delete = False

        def get(self, name: str) -> str | None:
            if self.fail_get:
                msg = "the credential store refused the read: X"
                raise CredentialError(msg)
            return super().get(name)

        def delete(self, name: str) -> None:
            if self.fail_delete:
                msg = "the credential store refused the removal: X"
                raise CredentialError(msg)
            super().delete(name)

    fake = FakeOS()
    fake.write_text(
        STATE, _file({"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": GITHUB}})
    )
    store = Failing()
    f = make(tmp_path, fake, store)
    action = f.apply(f.plan(finding("credential", STATE, TARGET), places(tmp_path)))
    store.fail_get = True
    with pytest.raises(FixError, match="refused the read"):
        f.undo(action)
    store.fail_get = False
    store.fail_delete = True
    with pytest.raises(FixError, match="its copy in the store stays"):
        f.undo(action)
    assert GITHUB in fake.read_text(STATE)


def test_the_fixer_for_this_pc(monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.cli import agents as agents_cli

    made = agents_cli.make_fixer()
    assert isinstance(made.credentials, credentials.KeyringCredentials)
    assert made.python
    with pytest.raises(RuntimeError, match="does not use this registry"):
        made.os.registry_read("HKCU\\x\\y")
