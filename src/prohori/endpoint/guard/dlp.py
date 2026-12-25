# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Secrets in agent traffic: a scanner for keys and tokens, and where the guard applies it.

**The scanner** (:func:`find_secrets`, :func:`redact`) looks for credentials by their shape
(:data:`PATTERNS`: cloud keys, source-hosting and package-registry tokens, chat and payment
keys, AI service keys, private keys, signed tokens, passwords in addresses) and, for values
assigned to names like ``password`` or ``api_key``, by their randomness (Shannon entropy), so
``password = "changeme"`` is not reported but a random 32-character value is. Documentation
placeholders (``AKIAIOSFODNN7EXAMPLE``, ``your-token-here``) are left alone.

**Where the guard uses it** (:func:`check`), for the agent's tool calls:

- **Sending:** a command that sends data out (``curl -d``, ``gh api -f``, ``Invoke-RestMethod
  -Body``, ``scp``, ...) is refused when its own text holds a secret, or when a file it sends
  (``curl -F file=@.env``, ``-T``, ``-InFile``, ``gh gist create``, ``scp`` sources) is a secret
  file or holds a secret.
- **Reading:** reading a file that usually holds secrets (``.env``, ``id_ed25519``,
  ``.git-credentials``, ...) or whose first 256 KB hold one is asked about. Claude Code cannot
  have a built-in tool's result changed before the agent sees it, so a read is asked about or
  not; it cannot be redacted.
- **Writing:** writing a secret into a file (``Write``, ``Edit``), other than a secret file
  such as ``.env``, is asked about: hard-coded keys end up in commits.

Paths the policy's ``guard.secrets.allow_paths`` match (test fixtures) are not checked. The
``agent`` audit record carries the command with secrets replaced by ``[REDACTED:kind]``.
"""

# Paths stay strings, as the guard's paths do.
# ruff: noqa: PTH118, PTH123

import fnmatch
import math
import os
import re
import stat
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from prohori.endpoint.guard.classify import _option, _ps, _remote, classify_one, whole_line
from prohori.endpoint.guard.decide import _CD, _cd_target
from prohori.endpoint.guard.model import Check, Decision, Finding, PathKind, Verdict
from prohori.endpoint.guard.paths import Area, Environment, has_wildcard, unescape
from prohori.endpoint.guard.shell import Command, Shell, parse

#: Files are read up to this size; more is not scanned.
MAX_SCAN_BYTES = 256 * 1024
#: Text (a command, a file's content) is scanned up to this length.
MAX_TEXT = 1024 * 1024
#: A value assigned to a secret-like name counts when it is at least this long and random.
MIN_GENERIC_LENGTH = 12
MIN_GENERIC_ENTROPY = 3.5


@dataclass(frozen=True)
class Pattern:
    kind: str
    #: Plain words for the reason: "an AWS access key".
    words: str
    regex: re.Pattern[str]
    #: The group holding the secret itself (0: the whole match).
    group: int = 0


def _p(kind: str, words: str, regex: str, group: int = 0, flags: int = 0) -> Pattern:
    return Pattern(kind, words, re.compile(regex, flags), group)


#: Credentials recognised by their shape. Each kind has a test built from fake values. A part that
#: can hold the beginning of its own pattern has an end: without one, a text made for it takes
#: minutes, and an agent does not wait that long for its guard.
PATTERNS: tuple[Pattern, ...] = (
    _p("aws-access-key", "an AWS access key", r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"),
    _p(
        "aws-secret-key",
        "an AWS secret key",
        r"\baws_?secret_?(?:access_?)?key\b[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])",
        1,
        re.IGNORECASE,
    ),
    _p("github-token", "a GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    _p("github-token", "a GitHub token", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    _p("gitlab-token", "a GitLab token", r"\bglpat-[A-Za-z0-9_-]{20}\b"),
    _p("slack-token", "a Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    _p(
        "slack-webhook",
        "a Slack webhook address",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}",
    ),
    _p(
        "discord-webhook",
        "a Discord webhook address",
        r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,}",
    ),
    _p("stripe-key", "a Stripe secret key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b"),
    _p("google-api-key", "a Google API key", r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    _p(
        "anthropic-key",
        "an Anthropic API key",
        r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}",
    ),
    _p(
        "openai-key",
        "an OpenAI API key",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,300}T3BlbkFJ[A-Za-z0-9_-]{20,}",
    ),
    _p("huggingface-token", "a Hugging Face token", r"\bhf_[A-Za-z0-9]{34}\b"),
    _p("npm-token", "an npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _p("pypi-token", "a PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    _p(
        "sendgrid-key",
        "a SendGrid key",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])",
    ),
    _p(
        "azure-storage-key",
        "an Azure storage key",
        r"AccountKey=([A-Za-z0-9+/]{86}==)",
        1,
        re.IGNORECASE,
    ),
    _p(
        "private-key",
        "a private key",
        # the header and a body: code that only names the header is not a key
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        r"[ \t]*\r?\n(?:[\w-]+:[^\r\n]*\r?\n){0,10}(?:\r?\n)?(?:[A-Za-z0-9+/=]{40,}\r?\n){2}",
    ),
    _p(
        "auth-header",
        "a password or token in an Authorization header",
        r"\bauthorization[\"']?\s{0,5}:\s{0,5}[\"']?(?:bearer|basic|token|bot)\s+"
        r"([A-Za-z0-9._~+/=-]{8,})",
        1,
        re.IGNORECASE,
    ),
    _p(
        "bearer-token",
        "a bearer token",
        r"\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)",
        1,
        re.IGNORECASE,
    ),
    _p(
        "api-key-header",
        "a key in a request header",
        r"\b(?:x-api-key|api-key|private-token|x-auth-token|x-access-token)[\"']?\s{0,5}:"
        r"\s{0,5}[\"']?([^\s\"']{8,})",
        1,
        re.IGNORECASE,
    ),
    _p(
        "user-password",
        "a password given to a command",
        r"(?:^|\s)(?:-u|--user)\s+[\"']?[^\s:\"']+:([^\s\"']{3,})",
        1,
    ),
    _p(
        "password-option",
        "a password given to a command",
        r"(?:^|\s)--(?:password|passwd|pass)(?:=|\s+)[\"']?([^\s\"']{3,})",
        1,
    ),
    _p(
        "jwt",
        "a signed token (JWT)",
        r"\beyJ[A-Za-z0-9_-]{10,1000}\.eyJ[A-Za-z0-9_-]{10,16000}\.[A-Za-z0-9_-]{10,}",
    ),
    _p(
        "url-password",
        "a password in an address",
        r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"']{1,64}:([^\s:/@\"']{3,128})@[^\s/\"']+",
        1,
        re.IGNORECASE,
    ),
)
#: A value assigned to a name that says it is secret (checked for randomness).
_GENERIC = re.compile(
    r"(?i)(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|auth[_-]?key|credentials?)[\w.-]{0,40}?[\"']?\s{0,5}(?::=|=|:)\s{0,5}[\"']?"
    r"([^\s\"',;`)]{" + str(MIN_GENERIC_LENGTH) + r",})"
)
_PLACEHOLDER = re.compile(
    r"(?i)example|dummy|fake|sample|placeholder|your[_-]|changeme|redacted|xxxx|\*\*\*|<[^<>]*>"
    r"|\$\{|\$\(|\{\{|%[a-z_]+%|\.\.\.|^\$\w|^@"
)
#: Kinds known by where they stand (a header, an option), not by their own shape: a value
#: another pattern already names keeps that more telling kind.
_BY_PLACE = frozenset(
    {"auth-header", "bearer-token", "api-key-header", "user-password", "password-option", "jwt"}
)
#: Kinds whose shape alone is reason enough to ask before a file is read. Values assigned to
#: secret-like names, passwords in addresses and signed tokens are too common in ordinary code
#: and libraries (measured: see ADR-0079); they count in what is sent, written or recorded.
READ_KINDS = frozenset(
    {
        "aws-access-key",
        "aws-secret-key",
        "github-token",
        "gitlab-token",
        "slack-token",
        "slack-webhook",
        "discord-webhook",
        "stripe-key",
        "google-api-key",
        "anthropic-key",
        "openai-key",
        "huggingface-token",
        "npm-token",
        "pypi-token",
        "sendgrid-key",
        "azure-storage-key",
        "private-key",
    }
)


@dataclass(frozen=True)
class Hit:
    kind: str
    words: str
    start: int
    end: int


def entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def find_secrets(text: str, only: frozenset[str] | None = None) -> list[Hit]:
    """The secrets in ``text`` (the first :data:`MAX_TEXT` characters), in order; ``only``
    limits the search to those kinds."""
    text = text[:MAX_TEXT]
    hits: list[Hit] = []
    taken = bytearray(len(text))

    def add(hit: Hit) -> None:
        hits.append(hit)
        taken[hit.start : hit.end] = b"\1" * (hit.end - hit.start)

    for pattern in PATTERNS:
        if only is not None and pattern.kind not in only:
            continue
        for match in pattern.regex.finditer(text):
            value = match.group(pattern.group)
            if pattern.kind != "private-key" and _PLACEHOLDER.search(value):
                continue
            if pattern.kind == "url-password" and entropy(value) < 2.5:
                continue  # user:pass@ in examples and local test databases
            start, end = match.span(pattern.group)
            if pattern.kind in _BY_PLACE and taken.find(1, start, end) >= 0:
                continue  # a token already known by its shape (a GitHub token in a header)
            add(Hit(pattern.kind, pattern.words, start, end))
    for match in _GENERIC.finditer(text) if only is None or "generic-secret" in only else ():
        value = match.group(1)
        start, end = match.span(1)
        if taken.find(1, start, end) >= 0:
            continue
        if _PLACEHOLDER.search(value) or entropy(value) < MIN_GENERIC_ENTROPY:
            continue
        add(Hit("generic-secret", "a password or key", start, end))
    return sorted(hits, key=lambda h: h.start)


def redact(text: str) -> str:
    """``text`` with every secret replaced by ``[REDACTED:kind]``."""
    out: list[str] = []
    last = 0
    for hit in find_secrets(text):
        if hit.start < last:
            continue
        out.append(text[last : hit.start])
        out.append(f"[REDACTED:{hit.kind}]")
        last = hit.end
    out.append(text[last:])
    return "".join(out)


def kinds(hits: Iterable[Hit]) -> str:
    """The kinds found, in plain words: "an AWS access key and a GitHub token"."""
    words = list(dict.fromkeys(h.words for h in hits))
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


# ---------------------------------------------------------------- secret files

#: File names that usually hold secrets (lower case). ``.env.example`` and the like do not.
SECRET_FILE_NAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_ecdsa_sk",
        "id_ed25519_sk",
        ".git-credentials",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        ".pgpass",
        "credentials",
        "credentials.json",
        "secrets.json",
        "secrets.yml",
        "secrets.yaml",
        "terraform.tfvars",
        "kubeconfig",
        ".dockercfg",
    }
)
SECRET_FILE_SUFFIXES = (".p12", ".pfx", ".keystore", ".jks", ".kdbx", ".ppk")
_NOT_SECRET_ENV = (".example", ".sample", ".template", ".dist", ".defaults")


def secret_file(path: str) -> bool:
    """Whether the file's name says it usually holds secrets."""
    name = re.split(r"[\\/]", path)[-1].lower()
    if name.startswith(".env.") or name.endswith(".env"):
        return not name.endswith(_NOT_SECRET_ENV)
    return name in SECRET_FILE_NAMES or name.endswith(SECRET_FILE_SUFFIXES)


def scan_file(path: str, only: frozenset[str] | None = None) -> list[Hit]:
    """The secrets in the first :data:`MAX_SCAN_BYTES` of a plain file (none for anything
    else, or a file that cannot be read); ``only`` as for :func:`find_secrets`."""
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            return []
        with open(path, "rb") as handle:
            data = handle.read(MAX_SCAN_BYTES)
    except OSError:
        return []
    if b"\0" in data[:8192]:
        return []  # a binary file
    return find_secrets(data.decode("utf-8", errors="replace"), only)


def allowed(path: str, allow_paths: Iterable[str]) -> bool:
    """Whether a policy pattern exempts ``path`` (compared in lower case, ``/`` or ``\\``)."""
    plain = path.replace("\\", "/").lower()
    return any(fnmatch.fnmatchcase(plain, p.replace("\\", "/").lower()) for p in allow_paths)


# ---------------------------------------------------------------- the guard's check

_SHELL_TOOLS = {"Bash": Shell.BASH, "PowerShell": Shell.POWERSHELL, "Cmd": Shell.CMD}
_READ_TOOLS = {"Read": "file_path", "Grep": "path"}
_WRITE_TOOLS = {"Write": ("file_path", "content"), "Edit": ("file_path", "new_string")}


def check(
    tool_name: str,
    tool_input: Mapping[str, Any],
    env: Environment,
    decision: Decision,
    allow_paths: tuple[str, ...] = (),
) -> list[Finding]:
    """Findings about secrets in one tool call (see the module docstring)."""
    if tool_name in _SHELL_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return []
        return check_command(command, _SHELL_TOOLS[tool_name], env, decision, allow_paths)
    if tool_name in _READ_TOOLS:
        target = tool_input.get(_READ_TOOLS[tool_name])
        if not isinstance(target, str) or not target:
            return []
        return _read(_absolute(target, env), tool_name, allow_paths, env=env)
    if tool_name in _WRITE_TOOLS or tool_name == "MultiEdit":
        return _write(tool_name, tool_input, env, allow_paths)
    if tool_name == "Patch":  # Codex's apply_patch: the lines it adds to each file
        changes = tool_input.get("changes")
        return [
            finding
            for change in (changes if isinstance(changes, list) else [])
            if isinstance(change, Mapping) and change.get("kind") == "write"
            for finding in _write("Write", change, env, allow_paths, by="apply_patch")
        ]
    return []


def _absolute(target: str, env: Environment) -> str:
    """The tool's path, made absolute the way the guard reads paths (for the agent's OS)."""
    return env.resolve(target) or os.path.normpath(os.path.join(env.cwd, target))


def _read(
    path: str,
    by: str,
    allow_paths: Iterable[str],
    verdict: Verdict = Verdict.ASK,
    env: Environment | None = None,
) -> list[Finding]:
    """A read of a secret file, or of a file holding a key: asked about, or refused when the
    same command line sends data out (``curl -d "$(cat .env)" ...``). Reads in the key folders
    are already asked about (``read-keys``), so only a refusal is added there."""
    if allowed(path, allow_paths):
        return []
    if env is not None and verdict is Verdict.ASK:
        resolved = env.resolve(path)
        if resolved and any(area is Area.KEYS for area, _ in env.areas(resolved)):
            return []
    if secret_file(path):
        reason = f"{by} reads {path}, a file that usually holds passwords or keys"
        if verdict is Verdict.DENY:
            reason += ", in a command that sends data out"
        return [Finding(Check.SECRET, verdict, reason)]
    hits = scan_file(path, READ_KINDS)
    if not hits:
        return []
    reason = f"{by} reads {path}, which holds what looks like {kinds(hits)}"
    return [Finding(Check.SECRET, verdict, reason)]


def _write(
    tool_name: str,
    tool_input: Mapping[str, Any],
    env: Environment,
    allow_paths: Iterable[str],
    by: str = "",
) -> list[Finding]:
    target = tool_input.get("file_path")
    if not isinstance(target, str) or not target:
        return []
    path = _absolute(target, env)
    if secret_file(path) or allowed(path, allow_paths):
        return []
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        texts = (
            [e.get("new_string") for e in edits if isinstance(e, Mapping)]
            if isinstance(edits, list)
            else []
        )
    else:
        texts = [tool_input.get(_WRITE_TOOLS[tool_name][1])]
    hits = [h for text in texts if isinstance(text, str) for h in find_secrets(text)]
    if not hits:
        return []
    reason = (
        f"{by or tool_name} writes what looks like {kinds(hits)} into {path}; keys in code end "
        "up in commits (keep them in .env or a secret store)"
    )
    return [Finding(Check.SECRET, Verdict.ASK, reason)]


def check_command(
    text: str,
    shell: Shell,
    env: Environment,
    decision: Decision,
    allow_paths: tuple[str, ...] = (),
) -> list[Finding]:
    """Findings about secrets in a command line, given the guard's decision about it (whether
    it sends data out)."""
    findings: list[Finding] = []
    sends = any(f.check is Check.OUTBOUND for f in decision.findings)
    if sends:
        hits = find_secrets(text)
        if hits:
            reason = f"the command would send what looks like {kinds(hits)}"
            findings.append(Finding(Check.SECRET, Verdict.DENY, reason))
    for command in whole_line(parse(text, shell))[0]:
        if command.opaque:
            continue
        if command.name in _CD:
            env = env.change_directory(_cd_target(command, env))
            continue
        for op in classify_one(command).paths:
            if op.kind is PathKind.READ:
                path = env.resolve(op.pattern or op.target)
                if path is not None and not has_wildcard(path):
                    path = unescape(path)
                    verdict = Verdict.DENY if sends else Verdict.ASK
                    by = op.by or command.name
                    findings.extend(_read(path, by, allow_paths, verdict, env))
        if sends:
            findings.extend(_sent(command, env, allow_paths))
    return findings


def _sent(command: Command, env: Environment, allow_paths: Iterable[str]) -> list[Finding]:
    findings = []
    for target in sent_files(command):
        path = env.resolve(target)
        if path is None or allowed(path, allow_paths):
            continue
        if secret_file(path):
            reason = f"{command.name} would send {target}, a file that usually holds secrets"
            findings.append(Finding(Check.SECRET, Verdict.DENY, reason))
            continue
        hits = scan_file(path)
        if hits:
            what = kinds(hits)
            reason = f"{command.name} would send {target}, which holds what looks like {what}"
            findings.append(Finding(Check.SECRET, Verdict.DENY, reason))
    return findings


_CURL_FILE_OPTIONS = ("-d", "--data", "--data-binary", "--data-ascii", "--data-urlencode", "--json")


def sent_files(command: Command) -> list[str]:
    """The local files a sending command uploads, as written in it."""
    args = list(command.argv[1:])
    name = command.name
    found: list[str] = []
    # In PowerShell curl and wget may be the real programs or Invoke-WebRequest: read as both.
    alias = command.shell is Shell.POWERSHELL and name in ("curl", "wget")
    if name == "curl":
        for index, arg in enumerate(args):
            value = args[index + 1] if index + 1 < len(args) else ""
            if arg in ("-T", "--upload-file"):
                found.append(value)
            elif arg in _CURL_FILE_OPTIONS and value.startswith("@"):
                found.append(value[1:])
            elif arg in ("-F", "--form") and "=@" in value:
                found.append(value.split("=@", 1)[1].split(";")[0])
            elif arg[:2] in ("-d", "-F", "-T") and len(arg) > 2:
                inline = arg[2:]
                if arg.startswith("-T"):
                    found.append(inline)
                elif inline.startswith("@"):
                    found.append(inline[1:])
                elif "=@" in inline:
                    found.append(inline.split("=@", 1)[1].split(";")[0])
    elif name == "wget":
        post = _option(args, ("--post-file", "--body-file"))
        if post:
            found.append(post)
    elif name == "gh":
        words = [a for a in args if not a.startswith("-")]
        if words[:2] == ["gist", "create"]:
            found.extend(words[2:])
        elif words[:2] == ["release", "upload"]:
            found.extend(w.split("#")[0] for w in words[3:])
    elif name in ("scp", "rsync"):
        operands = [a for a in args if not a.startswith("-")]
        found.extend(o for o in operands[:-1] if not _remote(o))
    if alias or name in ("invoke-restmethod", "invoke-webrequest", "irm", "iwr"):
        named, _positional = _ps(args, ("uri", "method", "body", "infile", "outfile", "form"))
        if "infile" in named:
            found.append(named["infile"])
    return [f for f in found if f and f != "-"]


def redacted_command(command: str | None, limit: int = 500) -> str | None:
    """A command for the audit record: secrets replaced, cut to ``limit`` characters."""
    if command is None:
        return None
    text = redact(command)
    return text if len(text) <= limit else text[: limit - 3] + "..."
