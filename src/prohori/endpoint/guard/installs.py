# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which packages a command would install (step 57a).

Read from the words of one program's command line: pip, uv, pipx, Poetry and PDM for Python, npm,
pnpm, Yarn and Bun for JavaScript, Cargo for Rust and Go's own tool, with those that fetch a package
just to run it (``npx``, ``uvx``, ``npm create``, ``go run``). Only names that come from a public
registry are returned: a folder, a file or a web address is not a name (addresses are judged by the
network check).

A requirements file or a project's own list (``pip install -r``, ``npm install`` alone) is not read
here; ``prohori pkg lock`` checks those.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

PYPI, NPM, CRATES, GO = "pypi", "npm", "crates", "go"


@dataclass(frozen=True)
class Install:
    ecosystem: str
    name: str
    #: The command, for the reason (``pip install``, ``npx``).
    by: str
    #: The version, when the command names exactly one.
    version: str = ""


_PIP_VALUES = frozenset(
    {
        "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
        "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
        "--src", "--platform", "--python-version", "--implementation", "--abi", "--proxy",
        "--timeout", "--retries", "--cache-dir", "--log", "--trusted-host", "--cert",
        "--client-cert", "--python", "--no-binary", "--only-binary", "--progress-bar", "--report",
        "--upgrade-strategy", "-C", "--config-settings", "--global-option", "--exists-action",
    }
)  # fmt: skip
_UV_VALUES = _PIP_VALUES | {
    "-p", "--group", "--extra", "--optional", "--index", "--default-index", "--tag", "--rev",
    "--branch", "--package", "--script", "--project", "--directory", "--marker", "-m", "--source",
    "--suffix", "--pip-args", "--exclude-newer", "--resolution", "--with-requirements",
    "--with-editable", "--env-file",
}  # fmt: skip
_NPM_VALUES = frozenset(
    {
        "--registry", "-w", "--workspace", "--prefix", "-C", "--dir", "--cwd", "--tag", "--filter",
        "-F", "--cache", "--omit", "--include", "--loglevel", "--userconfig", "--otp", "--scope",
        "--store-dir", "--reporter", "-c", "--call",
    }
)  # fmt: skip
_REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*+(?:\[[^\]]*\]\s*+)?(?:$|[=<>!~;@])")
_NPM_NAME = re.compile(r"(?:@[^/@\s]+/)?[^/@\s:]+")
_NPM_EXACT = re.compile(r"\d+\.\d+\.\d++[\w.+-]*")


def _words(args: list[str], values: Iterable[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """The words that are not options, and the options that take a value."""
    words, options = [], []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            words.extend(args[i + 1 :])
            break
        if arg.startswith("-") and len(arg) > 1:
            name, sep, value = arg.partition("=")
            if sep:
                options.append((name, value))
            elif arg in values:
                options.append((arg, args[i + 1] if i + 1 < len(args) else ""))
                i += 1
        else:
            words.append(arg)
        i += 1
    return words, options


def _python(words: Iterable[str], by: str) -> list[Install]:
    found = []
    for word in words:
        before = word.partition("@")[0]
        if re.search(r"[/\\$]|^\.|\.(?:whl|zip|gz)$", before) or "://" in word:
            continue  # a folder, file or address, or a name only known when the command runs
        match = _REQUIREMENT.match(word)
        if match:
            exact = re.search(r"(?:===?|@)\s*(v?\d[\w.!+-]*)\s*(?:;|$)", word)
            found.append(Install(PYPI, match.group(1), by, exact.group(1) if exact else ""))
    return found


def _javascript(words: Iterable[str], by: str) -> list[Install]:
    found = []
    for word in words:
        _alias, sep, real = word.partition("@npm:")
        text = real if sep else word
        if "$" in text or text.startswith((".", "/", "~")) or "\\" in text:
            continue
        at = text.find("@", 1)  # the first character may be a scope's
        name, version = (text[:at], text[at + 1 :]) if at > 0 else (text, "")
        if _NPM_NAME.fullmatch(name):
            exact = version if _NPM_EXACT.fullmatch(version) else ""
            found.append(Install(NPM, name, by, exact))
    return found


def _creator(word: str) -> str:
    """The package behind ``npm create NAME``: ``vite`` is ``create-vite``."""
    scope, sep, rest = word.rpartition("/")
    if sep:
        return f"{scope}/create-{rest}"
    if word.startswith("@"):
        name, at, version = word[1:].partition("@")
        return f"@{name}/create{at}{version}"
    return f"create-{word}"


def _pip(name: str, args: list[str]) -> list[Install]:
    words, _ = _words(args, _PIP_VALUES)
    return _python(words[1:], f"{name} install") if words[:1] == ["install"] else []


def _uv(_name: str, args: list[str]) -> list[Install]:
    words, options = _words(args, _UV_VALUES | {"--with", "--from"})
    extra = [v for o, value in options if o in ("--with", "--from") for v in value.split(",")]
    if words[:2] == ["pip", "install"]:
        return _python(words[2:], "uv pip install")
    if words[:1] == ["add"]:
        return _python(words[1:], "uv add")
    if words[:2] == ["tool", "install"]:
        return _python([*words[2:3], *extra], "uv tool install")
    if words[:2] == ["tool", "run"]:
        return _uvx("uv tool run", args[args.index("run") + 1 :])
    if words[:1] == ["run"]:
        # What follows the program belongs to it, so only the options before it count.
        before = args[: args.index(words[1])] if len(words) > 1 else args
        _, options = _words(before, _UV_VALUES | {"--with"})
        extra = [v for o, value in options if o == "--with" for v in value.split(",")]
        return _python(extra, "uv run --with")
    return []


def _uvx(name: str, args: list[str]) -> list[Install]:
    return _runs_a_package(name, args, _UV_VALUES, ("--from", "--with", "--spec"), _python)


def _runs_a_package(
    name: str,
    args: list[str],
    values: Iterable[str],
    sources: tuple[str, ...],
    read: Callable[[Iterable[str], str], list[Install]],
) -> list[Install]:
    """A tool that fetches a package and runs it: the first word, unless an option names it."""
    i, named = 0, []
    replaced = False
    known = {*values, *sources}
    while i < len(args) and args[i].startswith("-"):
        option, sep, value = args[i].partition("=")
        if not sep and option in known:
            value = args[i + 1] if i + 1 < len(args) else ""
            i += 1
        if option in sources:
            named.extend(value.split(","))
            replaced = replaced or option != "--with"
        i += 1
    if not replaced:
        named.extend(args[i : i + 1])
    return read(named, name)


def _pipx(_name: str, args: list[str]) -> list[Install]:
    if args[:1] == ["run"]:
        return _uvx("pipx run", args[1:])
    words, _ = _words(args, _UV_VALUES)
    return _python(words[1:], "pipx install") if words[:1] == ["install"] else []


def _adds(name: str, args: list[str]) -> list[Install]:
    words, _ = _words(args, _UV_VALUES | {"-G", "-E", "--extras"})
    return _python(words[1:], f"{name} add") if words[:1] == ["add"] else []


_NPM_INSTALL = frozenset({"install", "i", "in", "ins", "add", "isntall"})


def _npm(name: str, args: list[str]) -> list[Install]:
    words, _ = _words(args, _NPM_VALUES)
    verb, rest = (words[0] if words else ""), words[1:]
    if name == "yarn" and verb == "global":
        verb, rest = (rest[0] if rest else ""), rest[1:]
    if verb in _NPM_INSTALL and not (name == "yarn" and verb != "add"):
        return _javascript(rest, f"{name} {verb}")
    if verb in ("exec", "x", "dlx"):
        return _npx(f"{name} {verb}", args[args.index(verb) + 1 :])
    if verb in ("create", "init", "innit") and rest and not rest[0].startswith("-"):
        return _javascript([_creator(rest[0])], f"{name} {verb}")
    return []


def _npx(name: str, args: list[str]) -> list[Install]:
    args = [a for a in args if a != "--"]
    return _runs_a_package(name, args, _NPM_VALUES, ("-p", "--package"), _javascript)


_CARGO_VALUES = frozenset(
    {
        "-F", "--features", "--rename", "-p", "--package", "--target", "--manifest-path", "--color",
        "--config", "-Z", "--root", "-j", "--jobs", "--profile", "--target-dir", "--message-format",
        "--bin", "--example", "--lockfile-path", "--strategies", "--disable-strategies",
        "--pkg-url", "--pkg-fmt", "--bin-dir", "--install-path", "--targets",
    }
)  # fmt: skip
_CARGO_VERSION = frozenset({"--version", "--vers"})
#: With one of these the package does not come from crates.io.
_CARGO_ELSEWHERE = frozenset(
    {"--path", "--git", "--registry", "--index", "--branch", "--tag", "--rev", "--base"}
)
_SEMVER = re.compile(r"v?\d+\.\d+\.\d++[\w.+-]*")


def _cargo(name: str, args: list[str]) -> list[Install]:
    if args[:1] and args[0].startswith("+"):  # the toolchain, as in "cargo +nightly add"
        args = args[1:]
    if name == "cargo-binstall":
        args = ["binstall", *args]
    words, options = _words(args, _CARGO_VALUES | _CARGO_VERSION | _CARGO_ELSEWHERE)
    verb = words[0] if words else ""
    if verb not in ("add", "install", "binstall") or any(o in _CARGO_ELSEWHERE for o, _ in options):
        return []
    given = next((v for o, v in options if o in _CARGO_VERSION), "")
    found = []
    for word in words[1:]:
        crate, _, version = word.partition("@")
        if not re.fullmatch(r"[A-Za-z0-9][\w-]*", crate):
            continue
        version = version or given
        # "cargo add serde@1.0.5" takes any newer 1.x as well, "=1.0.5" only that one.
        exact = version.startswith("=") if verb == "add" else True
        version = version.lstrip("= ")
        version = version if exact and _SEMVER.fullmatch(version) else ""
        found.append(Install(CRATES, crate, f"cargo {verb}", version))
    return found


_GO_VALUES = frozenset(
    {
        "-C", "-p", "-tags", "-ldflags", "-gcflags", "-asmflags", "-mod", "-modfile", "-overlay",
        "-o", "-exec", "-buildmode", "-compiler", "-gccgoflags", "-installsuffix", "-pgo",
        "-pkgdir", "-toolexec",
    }
)  # fmt: skip


def _go(_name: str, args: list[str]) -> list[Install]:
    words, _ = _words(args, _GO_VALUES)
    verb, rest = (words[0] if words else ""), words[1:]
    if verb not in ("get", "install", "run"):
        return []
    if verb == "run":  # what follows belongs to the program
        rest = rest[:1]
    found = []
    for word in rest:
        path, at, version = word.partition("@")
        host = path.partition("/")[0]
        # "go run ./cmd" and "go install tool" are the project's own or Go's.
        if "." not in host.strip(".") or path.endswith(".go") or version == "none" or "$" in path:
            continue
        if verb == "run" and not at:
            continue  # a package the project already lists
        path = path.removesuffix("/...")
        exact = version if _SEMVER.fullmatch(version) else ""
        found.append(Install(GO, path, f"go {verb}", exact))
    return found


_READERS: dict[str, Callable[[str, list[str]], list[Install]]] = {
    "pip": _pip,
    "pip3": _pip,
    "uv": _uv,
    "uvx": _uvx,
    "pipx": _pipx,
    "poetry": _adds,
    "pdm": _adds,
    "npm": _npm,
    "pnpm": _npm,
    "yarn": _npm,
    "bun": _npm,
    "npx": _npx,
    "bunx": _npx,
    "pnpx": _npx,
    "cargo": _cargo,
    "cargo-binstall": _cargo,
    "go": _go,
}


_PY_VALUES = frozenset({"-X", "-W", "--check-hash-based-pycs"})


def _module(args: list[str]) -> tuple[str, list[str]] | None:
    """``pip`` or ``pipx`` started through Python, whatever options stand before ``-m``."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        before, option, value = args[i][1:].partition("m")
        if option and (not before or (before.isascii() and before.isalpha())):
            rest = [value, *args[i + 1 :]] if value else args[i + 1 :]
            return (rest[0], rest[1:]) if rest[:1] in (["pip"], ["pipx"]) else None
        i += 2 if args[i] in _PY_VALUES else 1
    return None


def installs(name: str, args: list[str]) -> list[Install]:
    """The packages ``name`` with ``args`` would fetch from a public registry."""
    if re.fullmatch(r"py(?:thon[\d.]*w?)?", name):
        name, args = _module(args) or (name, args)
    if name == "corepack" and args:
        name, args = args[0].partition("@")[0], args[1:]
    if re.fullmatch(r"pip[\d.]+", name):
        name = "pip"
    reader = _READERS.get(name)
    return list(dict.fromkeys(reader(name, args))) if reader is not None else []
