# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup's parts (step 51a): reading configuration files without trusting
them, how an MCP server is launched, secrets in configuration, and exposure decisions.

Fake keys come from the secret-scanner tests, which build them at run time from pieces, so this
file holds no string a secret scanner would report.
"""

# ruff: noqa: S104 - listening addresses are what is tested
import sys
from pathlib import Path

import pytest

from prohori.endpoint.agents import exposure, launch, read, secrets
from prohori.endpoint.agents.exposure import Ace, Listener
from tests.unit.endpoint.test_guard_dlp import FAKES, rnd

# ---------------------------------------------------------------- reading


def test_jsonc_comments_and_trailing_commas_are_dropped_strings_kept() -> None:
    text = """{
  // a comment with "quotes"
  "url": "http://example.com/a//b", /* block
  comment */ "list": [1, 2,],
  "s": "a /* not a comment */ \\" quote",
}"""
    assert read.parse(text, "jsonc") == {
        "url": "http://example.com/a//b",
        "list": [1, 2],
        "s": 'a /* not a comment */ " quote',
    }


def test_an_empty_jsonc_file_is_no_settings() -> None:
    assert read.parse("  \n", "jsonc") == {}
    assert read.parse("", "yaml") == {}


@pytest.mark.parametrize(
    ("fmt", "text", "reason"),
    [
        ("json", '{"a": 1,,}', "not valid JSON: line 1"),
        ("jsonc", '{\n  "a": [1, 2\n}', "not valid JSON: line 3"),
        ("toml", "approval_policy = never", "not valid TOML"),
        ("yaml", "a: [1, 2\nb: c", "not valid YAML"),
    ],
)
def test_broken_files_say_what_is_wrong(fmt: str, text: str, reason: str) -> None:
    with pytest.raises(read.Unreadable, match=reason):
        read.parse(text, fmt)


def test_very_deep_nesting_is_refused_or_read() -> None:
    # Python 3.14 reads it where older versions run out of stack; either is fine, since the
    # walk over what was read is bounded (see the inventory tests).
    text = "[" * 100_000 + "]" * 100_000
    try:
        parsed: object = read.parse(text, "json")
    except read.Unreadable as why:
        parsed = str(why)
    assert parsed == "nested too deeply" or isinstance(parsed, list)


def test_load_wants_a_mapping_and_reads_a_bom(tmp_path: Path) -> None:
    listed = tmp_path / "list.json"
    listed.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(read.Unreadable, match="not the expected layout"):
        read.load(str(listed), "json")
    bom = tmp_path / "bom.json"
    bom.write_bytes(b'\xef\xbb\xbf{"a": 1}')
    assert read.load(str(bom), "json").data == {"a": 1}
    with pytest.raises(FileNotFoundError):
        read.load(str(tmp_path / "missing.json"), "json")


def test_large_binary_and_folder_files_are_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(read, "MAX_BYTES", 10)
    big = tmp_path / "big.json"
    big.write_text('{"a": "0123456789"}', encoding="utf-8")
    with pytest.raises(read.Unreadable, match="larger than"):
        read.read_text(str(big))
    monkeypatch.setattr(read, "MAX_BYTES", 1024)
    binary = tmp_path / "bin.json"
    binary.write_bytes(b"\xff\xfe\x00{")
    with pytest.raises(read.Unreadable, match="not UTF-8"):
        read.read_text(str(binary))
    with pytest.raises(read.Unreadable, match="not a plain file"):
        read.read_text(str(tmp_path))


def test_links_are_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("making a link needs extra rights here")
    assert read.is_link(str(link))
    with pytest.raises(read.Unreadable, match="a link"):
        read.read_text(str(link))


# ---------------------------------------------------------------- launch


@pytest.mark.parametrize(
    ("command", "args", "spec", "pinned", "remote"),
    [
        (
            "npx",
            ["-y", "@modelcontextprotocol/server-github"],
            "@modelcontextprotocol/server-github",
            False,
            False,
        ),
        ("npx", ["-y", "@scope/server@1.4.2"], "@scope/server@1.4.2", True, False),
        ("npx.cmd", ["--yes", "server@latest"], "server@latest", False, False),
        ("npx", ["server@^1.2.0"], "server@^1.2.0", False, False),
        (
            r"C:\Program Files\nodejs\npx.cmd",
            ["-y", "server@2.0.0-beta.1"],
            "server@2.0.0-beta.1",
            True,
            False,
        ),
        ("cmd", ["/c", "npx", "-y", "server"], "server", False, False),
        ("cmd", ["/c", "npx -y server@1.0.0"], "server@1.0.0", True, False),
        ("npx", ["-p", "server@1.0.0", "server-cli"], "server@1.0.0", True, False),
        ("npx", ["--package=server", "server-cli"], "server", False, False),
        ("pnpm", ["dlx", "server"], "server", False, False),
        ("bunx", ["server@3.1.4"], "server@3.1.4", True, False),
        ("yarn", ["dlx", "server"], "server", False, False),
        ("npx", ["github:someone/server"], "github:someone/server", False, True),
        ("npx", ["someone/server"], "someone/server", False, True),
        ("npx", ["https://example.com/server.tgz"], "https://example.com/server.tgz", False, True),
        ("uvx", ["mcp-server-fetch"], "mcp-server-fetch", False, False),
        ("uvx", ["mcp-server-fetch==2025.4.7"], "mcp-server-fetch==2025.4.7", True, False),
        ("uvx", ["mcp-server-fetch@2025.4.7"], "mcp-server-fetch@2025.4.7", True, False),
        ("uvx", ["mcp-server-fetch>=1"], "mcp-server-fetch>=1", False, False),
        (
            "uvx",
            ["--from", "git+https://example.com/a/b", "b"],
            "git+https://example.com/a/b",
            False,
            True,
        ),
        ("uvx", ["--python", "3.12", "server"], "server", False, False),
        ("uv", ["tool", "run", "server==1.0"], "server==1.0", True, False),
        ("pipx", ["run", "server"], "server", False, False),
    ],
)
def test_the_package_a_server_fetches(
    command: str, args: list[str], spec: str, pinned: bool, remote: bool
) -> None:
    found = launch.package(command, args)
    assert found is not None
    assert (found.spec, found.pinned, found.remote) == (spec, pinned, remote)


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("node", ["server.js"]),
        ("python", ["-m", "server"]),
        ("npx", ["-y", "./local-server"]),
        ("npx", [r"C:\tools\server.tgz"]),
        ("uvx", ["--from", "./folder", "server"]),
        ("npx", ["-y"]),
        ("docker", ["run", "-i", "image"]),
    ],
)
def test_local_programs_fetch_nothing(command: str, args: list[str]) -> None:
    assert launch.package(command, args) is None


def test_the_shown_command_hides_secrets() -> None:
    key = FAKES["github-token"][0]
    plain = rnd(16)
    line = launch.shown(
        "npx", ["-y", "server", "--api-key", plain, f"--token={key}", f"--note={key}"]
    )
    assert plain not in line
    assert key not in line
    assert "--api-key [REDACTED]" in line
    assert "--token=[REDACTED]" in line
    assert "--note=[REDACTED]" in line
    assert launch.shown("x", ["a" * 300]).endswith("…")


# ---------------------------------------------------------------- secrets


@pytest.mark.parametrize(
    "name",
    [
        "GITHUB_TOKEN",
        "apiKey",
        "STRIPE_KEY",
        "authToken",
        "openai-api-key",
        "DB_PASSWORD",
        "Authorization",
        "client_secret",
        "passphrase",
    ],
)
def test_secret_names(name: str) -> None:
    assert secrets.secret_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "keyboard",
        "max_tokens",
        "apiKeyHelper",
        "TOKEN_URL",
        "monkey",
        "token_file",
        "keys",
        "MAX_OUTPUT_TOKENS",
        "command",
        "secret_store",
    ],
)
def test_names_that_are_not_secrets(name: str) -> None:
    assert not secrets.secret_name(name)


@pytest.mark.parametrize("kind", sorted(k for k in FAKES if k != "generic-secret"))
def test_every_known_kind_is_found_in_a_setting(kind: str) -> None:
    value = FAKES[kind][0]
    found = secrets.find({"env": {"NOTE": value}})
    assert found, kind
    assert found[0].where == "env.NOTE"


def test_secrets_by_name_and_references() -> None:
    value = rnd(20)
    document = {
        "mcpServers": {
            "s": {
                "args": ["--api-key", value, f"--secret={value}", "--token=${TOKEN}"],
                "env": {
                    "API_KEY": value,
                    "OPENAI_API_KEY": "${env:OPENAI_API_KEY}",
                    "SLACK_TOKEN": "SLACK_TOKEN",
                    "WIN_TOKEN": "%MY_TOKEN%",
                    "UNIX_TOKEN": "$MY_TOKEN",
                    "INPUT_TOKEN": "${input:token}",
                    "PLACEHOLDER_KEY": "your-api-key-here",
                    "DB_PASSWORD": "hun" + "ter" + "22",
                    "SHORT_TOKEN": "abc",
                    "MAX_TOKENS": "40960000000",
                    "TOKEN_FILE": "C:/keys/token.txt",
                },
                "headers": {"Authorization": f"Bearer {value}"},
            }
        },
        "apiKeyHelper": "/usr/local/bin/key-helper",
        "set-env": [f"OPENAI_API_KEY={value}"],
    }
    places = {s.where for s in secrets.find(document)}
    assert places == {
        "mcpServers.s.args[1]",
        "mcpServers.s.args[2]",
        "mcpServers.s.env.API_KEY",
        "mcpServers.s.env.DB_PASSWORD",
        "mcpServers.s.headers.Authorization",
        "set-env[0]",
    }


def test_low_entropy_values_under_secret_names_are_not_secrets() -> None:
    assert secrets.find({"API_KEY": "aaaaaaaaaaaaaaaaaaaa"}) == []


# ---------------------------------------------------------------- exposure


def test_access_list_decisions() -> None:
    write = exposure.FILE_WRITE_DATA
    owner = Ace(exposure.ACCESS_ALLOWED, 0, 0x1F01FF, "S-1-5-21-1-2-3-1001")
    assert exposure.others_who_write([owner]) == []
    assert exposure.others_who_write(None) == ["Everyone"]
    users_read = Ace(exposure.ACCESS_ALLOWED, 0, 0x120089, "S-1-5-32-545")
    assert exposure.others_who_write([owner, users_read]) == []
    modify = Ace(exposure.ACCESS_ALLOWED, 0, 0x1301BF, "S-1-5-11")
    assert exposure.others_who_write([owner, modify]) == ["Authenticated Users"]
    inherit_only = Ace(exposure.ACCESS_ALLOWED, exposure.INHERIT_ONLY, write, "S-1-1-0")
    assert exposure.others_who_write([inherit_only]) == []
    denied = Ace(exposure.ACCESS_DENIED, 0, write, "S-1-1-0")
    allowed = Ace(exposure.ACCESS_ALLOWED, 0, write, "S-1-1-0")
    assert exposure.others_who_write([denied, allowed]) == []
    assert exposure.others_who_write([allowed, denied]) == ["Everyone"]
    generic = Ace(exposure.ACCESS_ALLOWED, 0, exposure.GENERIC_ALL, "S-1-5-32-546")
    assert exposure.others_who_write([generic]) == ["Guests"]


@pytest.mark.skipif(sys.platform == "win32", reason="mode bits are not used on Windows")
def test_mode_bits_on_other_systems(tmp_path: Path) -> None:
    path = tmp_path / "CLAUDE.md"
    path.write_text("x", encoding="utf-8")
    path.chmod(0o600)
    assert exposure.writers(str(path)) == []
    path.chmod(0o666)
    assert exposure.writers(str(path)) == ["the file's group", "everyone"]
    assert exposure.writers(str(tmp_path / "missing")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="reads a Windows access list")
def test_a_new_file_in_the_temp_folder_is_not_writable_by_others(tmp_path: Path) -> None:
    path = tmp_path / "CLAUDE.md"
    path.write_text("x", encoding="utf-8")
    assert exposure.writers(str(path)) == []


@pytest.mark.parametrize(
    ("value", "opened"),
    [
        ("0.0.0.0", True),
        ("0.0.0.0:11434", True),
        ("http://0.0.0.0:11434", True),
        ("[::]:11434", True),
        ("::", True),
        ("192.0.2.10", True),
        ("myhost:11434", True),
        ("127.0.0.1", False),
        ("127.0.0.1:11434", False),
        ("localhost:11434", False),
        ("::1", False),
        ("[::1]:11434", False),
        (":11434", False),
    ],
)
def test_ollama_host_values(value: str, opened: bool) -> None:
    assert exposure.open_address(value) is opened


def test_which_listeners_are_model_servers() -> None:
    assert exposure.model_server(Listener("0.0.0.0", 11434, "ollama.exe")) == "Ollama"
    assert exposure.model_server(Listener("0.0.0.0", 1234, "LM Studio.exe")) == "LM Studio"
    assert exposure.model_server(Listener("0.0.0.0", 11434, "")) == "Ollama"
    assert exposure.model_server(Listener("0.0.0.0", 11434, "nginx.exe")) is None
    assert exposure.is_open("0.0.0.0")
    assert not exposure.is_open("127.0.0.1")


def test_listeners_reads_this_pc() -> None:
    found = exposure.listeners()
    assert found is None or all(isinstance(item, Listener) for item in found)
