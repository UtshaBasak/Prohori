# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Packages an agent installs (step 57a): read from the command line in every shell, and names that
look like popular ones are asked about."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from prohori.endpoint.guard import Environment, Shell, network, packages
from prohori.endpoint.guard.classify import classify
from prohori.endpoint.guard.hook import Context, judge, settings_from_policy
from prohori.endpoint.guard.settings import GuardSettings
from prohori.endpoint.guard.shell import parse
from prohori.endpoint.policy import load_policy
from prohori.supply import registry, remembered
from prohori.supply.malicious import Entry, MaliciousList
from prohori.supply.names import Ecosystem
from prohori.supply.registry import PackageInfo

B, P, C = Shell.BASH, Shell.POWERSHELL, Shell.CMD


def _names(text: str, shell: Shell = B) -> list[str]:
    return [f"{i.ecosystem}:{i.name}" for i in classify(parse(text, shell)).installs]


@pytest.mark.parametrize(
    ("text", "names"),
    [
        ("pip install requests", ["pypi:requests"]),
        ("pip3 install -U 'flask[async]>=3,<4' django==5.0", ["pypi:flask", "pypi:django"]),
        ("python -m pip install --index-url https://x.example/simple tool", ["pypi:tool"]),
        ("py -m pip install numpy", ["pypi:numpy"]),
        ("pip install -r requirements.txt", []),
        ("pip install . ./lib dist/x-1.0-py3-none-any.whl x.whl", []),
        ("pip install git+https://github.com/x/y 'z @ https://files.example.net/z.whl'", []),
        ("pip install $NAME", []),
        ("pip uninstall requests", []),
        ("pip", []),
        ("uv pip install --system pandas", ["pypi:pandas"]),
        ("uv add --group dev ruff pytest@9", ["pypi:ruff", "pypi:pytest"]),
        ("uv tool install --with rich ruff", ["pypi:ruff", "pypi:rich"]),
        ("uv tool run --from httpie http GET x", ["pypi:httpie"]),
        ("uvx --with rich ruff@0.17 check .", ["pypi:rich", "pypi:ruff"]),
        ("uv run --with rich,typer script.py --with nothing", ["pypi:rich", "pypi:typer"]),
        ("uv run --with rich", ["pypi:rich"]),
        ("uv sync", []),
        ("pipx install black", ["pypi:black"]),
        ("pipx run --spec cowsay==6 cowsay hello", ["pypi:cowsay"]),
        ("pipx list", []),
        ("poetry add -G dev mypy", ["pypi:mypy"]),
        ("pdm install", []),
        ("npm install", []),
        ("npm i -D vitest@latest @types/node@22", ["npm:vitest", "npm:@types/node"]),
        ("npm install ./local github:x/y left@npm:right@1", ["npm:right"]),
        ("npm run build", []),
        ("cargo add serde@1.0.5 tokio -F full", ["crates:serde", "crates:tokio"]),
        ("cargo +nightly install ripgrep --locked", ["crates:ripgrep"]),
        ("cargo binstall just && cargo-binstall bat", ["crates:just", "crates:bat"]),
        ("cargo add mine --path ../mine", []),
        ("cargo install --git https://git.example/x y", []),
        ("cargo build --release", []),
        ("go get -u github.com/spf13/cobra@v1.8.0 ./...", ["go:github.com/spf13/cobra"]),
        ("go install golang.org/x/tools/gopls@latest", ["go:golang.org/x/tools/gopls"]),
        ("go run github.com/a/b@latest c.example/d", ["go:github.com/a/b"]),
        ("go run ./cmd && go run main.go && go get github.com/a/b@none", []),
        ("pnpm add --filter web zod", ["npm:zod"]),
        ("yarn add react", ["npm:react"]),
        ("yarn install react", []),
        ("yarn global add serve", ["npm:serve"]),
        ("bun add hono", ["npm:hono"]),
        ("npx -y cowsay hi", ["npm:cowsay"]),
        ("npx --package=typescript tsc --init", ["npm:typescript"]),
        ("npm exec -- eslint .", ["npm:eslint"]),
        ("pnpm dlx create-vite app", ["npm:create-vite"]),
        ("bunx prettier .", ["npm:prettier"]),
        ("npm create vite@latest web", ["npm:create-vite"]),
        ("npm init @team", ["npm:@team/create"]),
        ("npm init @team/app", ["npm:@team/create-app"]),
        ("npm init -y", []),
        ("bash -c 'pip install one && npm i two'", ["pypi:one", "npm:two"]),
    ],
)
def test_what_a_command_installs(text: str, names: list[str]) -> None:
    assert _names(text) == names


def test_other_shells() -> None:
    assert _names("cd app; npm install lodash", P) == ["npm:lodash"]
    assert _names("cd app && pip.exe install requests", C) == ["pypi:requests"]


CONTEXT = Context(Environment(cwd="C:\\Users\\me\\shop", home="C:\\Users\\me"))


def _judged(command: str, settings: GuardSettings | None = None) -> str:
    context = Context(CONTEXT.env, settings) if settings else CONTEXT
    found = judge({"tool_name": "Bash", "tool_input": {"command": command}}, context)
    return f"{found.verdict}: {found.reason}" if found else ""


def test_a_look_alike_is_asked_about_and_never_refused() -> None:
    assert _judged("pip install requests numpy") == ""
    said = _judged("pip install requets")
    assert said.startswith("ask: pip install would fetch requets")
    assert "requests" in said
    assert "[package-name]" in said
    assert _judged("npm i 1odash").startswith("ask")


def test_the_policy_can_allow_names_and_turn_it_off(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text(
        "version: 1\nguard:\n  packages:\n    allow: [requets, 'our-*']\n"
        "    internal: [acme-]\n    online: true\n",
        encoding="utf-8",
    )
    settings = settings_from_policy(load_policy(file))
    assert settings.packages_online
    settings = replace(settings, packages_online=False)
    assert _judged("pip install Requets our-reqeusts", settings) == ""
    assert "private packages (acme-)" in _judged("pip install acme-auth", settings)
    file.write_text("version: 1\nguard: {packages: {mode: off}}\n", encoding="utf-8")
    off = settings_from_policy(load_policy(file))
    assert _judged("pip install requets", off) == ""
    installs = classify(parse("pip install requets", B)).installs
    assert packages.judge(installs, off) == []


def test_known_malicious_packages_are_refused() -> None:
    known = MaliciousList()  # in the test's own folder
    bad = [
        Entry("evil-tool", "MAL-1", True),
        Entry("chalk", "MAL-2", False, ("5.6.1",)),
        Entry("half-bad", "MAL-3", False, ("1.0.0",)),
    ]
    known.store(Ecosystem.NPM, bad, datetime.now(UTC))
    assert _judged("npm install evil-tool").startswith("deny: npm install would fetch evil-tool")
    assert "MAL-1" in _judged("npx evil-tool")
    assert _judged("npm install chalk") == ""
    assert _judged("npm install chalk@5.6.1").startswith("deny")
    assert _judged("npm install half-bad").startswith("ask")
    assert _judged("pip install evil-tool") == ""  # another registry
    allowed = GuardSettings(packages_allow=("evil-*",))
    assert _judged("npm install evil-tool", allowed) == ""


ONLINE = GuardSettings(packages_online=True, packages_internal=("acme-",))


def _registry(monkeypatch: pytest.MonkeyPatch, answers: dict[str, PackageInfo | str]) -> list[str]:
    """The registry answers from ``answers``; the names it was asked about."""
    asked: list[str] = []

    def look_up(name: str, _ecosystem: Ecosystem, _client: object) -> PackageInfo:
        asked.append(name)
        found = answers.get(name, "HTTP 500")
        if isinstance(found, str):
            raise registry.RegistryError(found)
        return found

    monkeypatch.setattr(remembered, "look_up", look_up)
    return asked


def test_online_a_made_up_name_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    old, fresh = now - timedelta(days=900), now - timedelta(days=3)
    answers: dict[str, PackageInfo | str] = {
        "made-up-by-a-model": PackageInfo(False),
        "brand-new-tool": PackageInfo(True, fresh, fresh, "0.1", 1),
        "quarantined-tool": PackageInfo(
            True, old, old, "1", 1, warning="PyPI marks it as quarantined"
        ),
        "honest-little-tool": PackageInfo(True, old, old, "1", 9, runs_code="it runs code"),
    }
    asked = _registry(monkeypatch, answers)
    assert _judged("pip install requests honest-little-tool", ONLINE) == ""
    assert _judged("pip install made-up-by-a-model", ONLINE).startswith("deny")
    assert _judged("pip install quarantined-tool", ONLINE).startswith("deny")
    said = _judged("pip install brand-new-tool", ONLINE)
    assert (said[:4], "3 days ago" in said) == ("ask:", True)
    assert "could not be asked about it (HTTP 500)" in _judged("pip install unanswered", ONLINE)
    _judged("pip install acme-secret-project", ONLINE)
    _judged("pip install brand-new-tool honest-little-tool", ONLINE)
    # Popular and private names are never sent, and an answer is remembered.
    assert sorted(asked) == sorted([*answers, "unanswered"])
    assert _judged("pip install made-up-by-a-model") == ""  # not without the policy


def test_online_a_long_list_does_not_hold_the_agent_up(monkeypatch: pytest.MonkeyPatch) -> None:
    old = datetime.now(UTC) - timedelta(days=900)
    names = [f"little-tool-{n}x" for n in range(12)]
    asked = _registry(monkeypatch, dict.fromkeys(names, PackageInfo(True, old, old, "1", 9)))
    said = _judged(f"pip install {' '.join(names)}", ONLINE)
    assert (len(asked), said.count("no time")) == (10, 2)


def test_versions() -> None:
    found = classify(parse("pip install a==1.2 b>=1 'c == 2.0 ; x' d@3 e", B)).installs
    assert [i.version for i in found] == ["1.2", "", "2.0", "3", ""]
    found = classify(parse("npm i a@1.2.3 @s/b@2.0.0-rc.1 c@latest d@^1.0.0 e@1", B)).installs
    assert [i.version for i in found] == ["1.2.3", "2.0.0-rc.1", "", "", ""]


def test_versions_of_crates_and_modules() -> None:
    text = "cargo add a@1.2.3 b@=1.2.3; cargo install c --version 1.2.3; go get d.example/e@v1.2.3"
    found = {i.name: i.version for i in classify(parse(text, B)).installs}
    # "a" may become any newer 1.x, so no version is fixed.
    assert found == {"a": "", "b": "1.2.3", "c": "1.2.3", "d.example/e": "v1.2.3"}


def test_online_a_module_that_is_not_found_may_be_private(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remembered, "ask", lambda *_: PackageInfo(False))
    settings = replace(GuardSettings(), packages_online=True)
    for command, verdict in (("go get git.example/team/x", "ask"), ("cargo add madeup", "deny")):
        (found,) = packages.check("Bash", {"command": command}, settings)
        assert found.verdict == verdict, found


def test_only_shell_commands_are_read() -> None:
    assert packages.check("Write", {"file_path": "x"}, GuardSettings()) == []
    assert packages.check("Bash", {"command": 5}, GuardSettings()) == []
    assert network.check("Write", {"file_path": "x"}, GuardSettings()).findings == []
