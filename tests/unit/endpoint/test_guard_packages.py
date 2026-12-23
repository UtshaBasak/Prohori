# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Packages an agent installs (step 57a): read from the command line in every shell, and names that
look like popular ones are asked about."""

from pathlib import Path

import pytest

from prohori.endpoint.guard import Environment, Shell, network, packages
from prohori.endpoint.guard.classify import classify
from prohori.endpoint.guard.hook import Context, judge, settings_from_policy
from prohori.endpoint.guard.settings import GuardSettings
from prohori.endpoint.guard.shell import parse
from prohori.endpoint.policy import load_policy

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
        "version: 1\nguard:\n  packages:\n    allow: [requets, 'our-*']\n    internal: [acme-]\n",
        encoding="utf-8",
    )
    settings = settings_from_policy(load_policy(file))
    assert _judged("pip install Requets our-reqeusts", settings) == ""
    assert "private packages (acme-)" in _judged("pip install acme-auth", settings)
    file.write_text("version: 1\nguard: {packages: {mode: off}}\n", encoding="utf-8")
    off = settings_from_policy(load_policy(file))
    assert _judged("pip install requets", off) == ""
    installs = classify(parse("pip install requets", B)).installs
    assert packages.judge(installs, off) == []


def test_only_shell_commands_are_read() -> None:
    assert packages.check("Write", {"file_path": "x"}, GuardSettings()) == []
    assert packages.check("Bash", {"command": 5}, GuardSettings()) == []
    assert network.check("Write", {"file_path": "x"}, GuardSettings()).findings == []
