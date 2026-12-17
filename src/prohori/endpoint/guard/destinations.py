# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Where a command connects to: the hosts named in its words (step 53a).

The guard reads the commands of programs that reach the network and takes the host from each
address they name:

- **Web clients** (``curl``, ``wget``, ``Invoke-WebRequest``, ``Invoke-RestMethod``,
  ``Start-BitsTransfer``, ``certutil``, ``bitsadmin``): every address (``https://...``), and a
  bare host given as the address (``curl evil.example``). ``curl -K`` and ``wget -i`` read their
  addresses from a file, so the host cannot be known.
- **git** (``clone``, ``fetch``, ``pull``, ``push``, ``ls-remote``, ``remote add``/``set-url``,
  ``submodule add``): addresses and ``user@host:path``. A remote given by name (``origin``) is
  not looked up.
- **Remote shells and copies** (``ssh``, ``scp``, ``sftp``, ``rsync``, ``nc``, ``ncat``,
  ``telnet``, ``ftp``, ``socat``): the host they connect to.
- **Name lookups and probes** (``nslookup``, ``dig``, ``host``, ``ping``, ``Resolve-DnsName``,
  ``Test-NetConnection``): a lookup of ``secret.attacker.example`` sends the secret to the
  attacker's name server, so the name counts as a destination.
- **Package tools** (``pip``, ``uv``, ``npm``, ``pnpm``, ``yarn``, ``npx``, ``bun``,
  ``poetry``): addresses such as ``--index-url`` and ``--registry`` values, and
  ``--trusted-host``.
- **Interpreters** (``python``, ``node``, ``deno``, ``bun``, ``perl``, ``ruby``, ``php``) and
  PowerShell's .NET calls (``(New-Object Net.WebClient).DownloadString('https://...')``): every
  address in their words, in inline code (``python -c``) or given to a script.

A host the guard cannot read (a variable, ``$(...)``) is reported as unknown (``None``), so the
guard can ask about it. Scripts and programs not listed here are not read: what a script does is
not on its command line (step 53c watches the agent's process tree on the network instead).
"""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from prohori.endpoint.guard.shell import SUBSTITUTION, Command, Shell


@dataclass(frozen=True)
class Destination:
    """A host a command connects to; ``host`` is ``None`` when it cannot be read."""

    host: str | None
    by: str


#: An address with a scheme, anywhere in a word (``--url=https://...``, ``@{Uri='https://...'}``).
_URL = re.compile(
    r"(?i)\b(?:https?|ftps?|wss?|ssh|git|sftp|scp|rsync|telnet|ldaps?|smb|tcp|udp)://[^\s'\"<>`]+"
)
#: A bare host: ``evil.example``, ``evil.example:8080/path``, ``10.0.0.5``.
_BARE_HOST = re.compile(r"^([\w-]+(?:\.[\w-]+)+)(?::\d{1,5})?(?:/.*)?$")
#: ``user@host:path`` and ``host:path`` (git, scp, rsync); a one-letter ``C:`` is a drive.
_SCP_LIKE = re.compile(r"^(?:[\w.+-]+@)?([\w.-]{2,}|\[[0-9a-fA-F:]+\]):(?!//)")
#: ``user@host`` (ssh, sftp).
_USER_HOST = re.compile(r"^(?:[\w.+-]+@)?([\w.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$")
#: Characters of a value the guard cannot know: a variable or a substitution.
_UNKNOWN = re.compile(r"[$%{}()`]")
_HOST_TEXT = re.compile(r"^[a-z0-9._-]+$")

_WEB = frozenset(
    {
        "curl",
        "wget",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr",
        "irm",
        "start-bitstransfer",
        "certutil",
        "bitsadmin",
    }
)
#: Options of curl and wget that take a value which is not the address.
_WEB_VALUES = frozenset(
    {
        "-o",
        "--output",
        "-d",
        "--data",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--data-ascii",
        "--json",
        "-H",
        "--header",
        "-X",
        "--request",
        "-F",
        "--form",
        "--form-string",
        "-T",
        "--upload-file",
        "-u",
        "--user",
        "-A",
        "--user-agent",
        "-e",
        "--referer",
        "-w",
        "--write-out",
        "-b",
        "--cookie",
        "-c",
        "--cookie-jar",
        "-m",
        "--max-time",
        "--connect-timeout",
        "--retry",
        "-r",
        "--range",
        "--cacert",
        "--cert",
        "--key",
        "-E",
        "-O",
        "--output-document",
        "-P",
        "--directory-prefix",
        "-U",
        "--post-data",
        "--body-data",
        "--method",
        "-t",
        "--tries",
        "--timeout",
        "-a",
        "--append-output",
        "-outfile",
        "-method",
        "-body",
        "-headers",
        "-contenttype",
        "-infile",
        "-form",
        "-destination",
        "-useragent",
        "-timeoutsec",
        "-credential",
        "-websession",
        "-sessionvariable",
    }
)
#: Options that make curl or wget read their addresses from a file.
_FROM_FILE = frozenset({"-K", "--config", "-i", "--input-file"})
_GIT_REMOTE = frozenset({"clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule"})
_SSH_VALUES = frozenset("bcDEeFIiJLlmOopQRSWw")
_CONNECT = frozenset({"nc", "ncat", "netcat", "telnet", "ftp", "tftp", "sftp"})
_LOOKUP = frozenset(
    {
        "nslookup",
        "dig",
        "host",
        "ping",
        "ping6",
        "resolve-dnsname",
        "test-netconnection",
        "tnc",
        "test-connection",
    }
)
_LOOKUP_VALUES = frozenset(
    {
        "-type",
        "-server",
        "-port",
        "-n",
        "-c",
        "-w",
        "-l",
        "-i",
        "-t",
        "-p",
        "-q",
        "-count",
        "-commontcpport",
    }
)
_PACKAGES = frozenset(
    {"pip", "pip3", "uv", "pipx", "poetry", "npm", "pnpm", "yarn", "npx", "bun", "bunx"}
)
_INLINE = frozenset(
    {"python", "python3", "py", "pythonw", "node", "deno", "bun", "perl", "ruby", "php"}
)
_SOCAT = re.compile(r"(?i)^(?:tcp|udp|openssl|ssl)[46]?(?:-connect)?:([^:,]+)")
_DOTNET = re.compile(r"(?i)webclient|httpclient|net\.sockets|webrequest|restmethod|tcpclient")


def host_of(text: str) -> str | None:
    """The host of an address or a bare host, lower case; ``None`` when it cannot be read."""
    authority = text
    if "://" in text:
        authority = re.split(r"[/?#]", text.split("://", 1)[1], maxsplit=1)[0]
    if _UNKNOWN.search(authority):
        return None  # a variable or a substitution in the host: the destination is not known
    try:
        host = urlsplit(text).hostname if "://" in text else text
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    return host if _HOST_TEXT.match(host) else None


def allowed(host: str, hosts: Iterable[str]) -> bool:
    """Whether ``host`` is one of ``hosts`` (``*.example.com``: a subdomain of it)."""
    host = host.lower().rstrip(".")
    for entry in hosts:
        entry = entry.lower().rstrip(".")
        if entry.startswith("*."):
            if host.endswith(entry[1:]):
                return True
        elif host == entry:
            return True
    return False


def loopback(host: str) -> bool:
    """``localhost`` and loopback addresses: the machine itself, never a destination."""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _urls(words: list[str]) -> list[str]:
    return [m.group(0) for word in words for m in _URL.finditer(word)]


def _positionals(args: list[str], values: frozenset[str]) -> list[str]:
    """Words that are not options or option values (``=`` values are part of their option)."""
    found: list[str] = []
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith("-") and len(arg) > 1:
            name = arg.split("=", 1)[0]
            skip = "=" not in arg and (name in values or name.lower() in values)
            continue
        found.append(arg)
    return found


def _bare(word: str) -> str | None:
    """The host of ``evil.example/path``, or ``None`` when the word is not a bare host."""
    if _UNKNOWN.search(word) or SUBSTITUTION in word:
        return word
    match = _BARE_HOST.match(word)
    return match.group(1) if match else None


def destinations(name: str, args: list[str], command: Command) -> list[Destination]:
    """The hosts one command connects to (``name`` is the program, aliases resolved)."""
    by = re.split(r"[\\/]", command.argv[0])[-1] if command.argv else name
    words = [command.argv[0], *args] if command.argv else args
    if command.argv and _URL.match(command.argv[0]):
        # PowerShell: ``(New-Object Net.WebClient).DownloadString('https://...')`` leaves the
        # address as a command of its own.
        return [Destination(host_of(u), ".NET call") for u in _urls([command.argv[0]])]
    texts: list[str] = []
    if name in _WEB:
        texts = _urls(args)
        if any(a.split("=", 1)[0] in _FROM_FILE for a in args):
            return [*(_found(texts, by)), Destination(None, by)]
        if not texts:
            texts = [b for p in _positionals(args, _WEB_VALUES) if (b := _bare(p))]
    elif name == "git":
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in _GIT_REMOTE:
            texts = _urls(args) + [a for a in args if _SCP_LIKE.match(a) and "://" not in a]
    elif name in ("ssh", "scp", "rsync"):
        texts = _urls(args) + [a for a in args if _SCP_LIKE.match(a) and "://" not in a]
        if name == "ssh" and not texts:
            first = _ssh_target(args)
            texts = [first] if first else []
    elif name in _CONNECT or name in _LOOKUP:
        values = _LOOKUP_VALUES if name in _LOOKUP else frozenset({"-p", "-w", "-s", "-e"})
        texts = _urls(args) or _positionals(args, values)[:1]
    elif name == "socat":
        texts = [m.group(1) for a in args if (m := _SOCAT.match(a))]
    elif name in _PACKAGES:
        texts = _urls(args) + [
            args[i + 1] for i, a in enumerate(args[:-1]) if a == "--trusted-host"
        ]
    elif name in _INLINE or (command.shell is Shell.POWERSHELL and _DOTNET.search(" ".join(words))):
        texts = _urls(args)
    return _found(texts, by)


def _found(texts: list[str], by: str) -> list[Destination]:
    seen: dict[str | None, Destination] = {}
    for text in texts:
        if text.isdigit():
            continue  # a port (``nc -l 4444``), not a host
        host = host_of(_scp_host(text))
        seen.setdefault(host, Destination(host, by))
    return list(seen.values())


def _scp_host(text: str) -> str:
    """``git@github.com:me/repo`` -> ``github.com``; other text unchanged."""
    if "://" in text:
        return text
    match = _SCP_LIKE.match(text) or _USER_HOST.match(text)
    return match.group(1) if match else text


def _ssh_target(args: list[str]) -> str | None:
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith("-"):
            skip = len(arg) == 2 and arg[1] in _SSH_VALUES
            continue
        return arg
    return None
