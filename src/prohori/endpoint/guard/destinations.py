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

from prohori.endpoint.guard.shell import SUBSTITUTION, Command, Shell, command_name


@dataclass(frozen=True)
class Destination:
    """A host a command connects to; ``host`` is ``None`` when it cannot be read."""

    host: str | None
    by: str
    #: Why this counts, when the usual "connects to" does not say it (a settings file).
    reason: str = ""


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
#: ``user@`` or ``user:password@`` before a host.
_CREDENTIALS = re.compile(r"^[^/:@\s]*(?::[^/@\s]*)?@")
#: Characters of a value the guard cannot know: a variable or a substitution.
_UNKNOWN = re.compile(r"[$%{}()`]")
_HOST_TEXT = re.compile(r"^[a-z0-9._-]+$")

_WEB = frozenset({"curl", "wget"})
_PS_WEB = frozenset({"invoke-webrequest", "invoke-restmethod", "iwr", "irm", "start-bitstransfer"})
#: Windows tools that download only with certain words; only their addresses are read.
_URL_ONLY = frozenset({"certutil", "bitsadmin"})
#: Options that take a value which is not an address, per tool.
_CURL_VALUES = frozenset(
    [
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
        "--retry-delay",
        "--retry-max-time",
        "-r",
        "--range",
        "--cacert",
        "--capath",
        "--cert",
        "--key",
        "--cert-type",
        "--key-type",
        "-E",
        "-Y",
        "-y",
        "-z",
        "--limit-rate",
        "--max-filesize",
        "--output-dir",
        "--proto",
        "--proto-redir",
        "--interface",
        "--local-port",
        "-U",
        "--proxy-user",
        "--oauth2-bearer",
        "--aws-sigv4",
        "--variable",
        "--dns-interface",
        "--dns-ipv4-addr",
        "--dns-ipv6-addr",
        "--trace",
        "--trace-ascii",
        "--stderr",
        "-D",
        "--dump-header",
        "--max-redirs",
        "--expect100-timeout",
        "--keepalive-time",
    ]
)
_WGET_VALUES = frozenset(
    [
        "-O",
        "--output-document",
        "-o",
        "--output-file",
        "-a",
        "--append-output",
        "-P",
        "--directory-prefix",
        "-U",
        "--user-agent",
        "--header",
        "--post-data",
        "--post-file",
        "--body-data",
        "--body-file",
        "--method",
        "-t",
        "--tries",
        "-T",
        "--timeout",
        "-w",
        "--wait",
        "--user",
        "--password",
        "--http-user",
        "--http-password",
        "--load-cookies",
        "--save-cookies",
        "-A",
        "-R",
        "--accept",
        "--reject",
        "-l",
        "--level",
        "-Q",
        "--quota",
        "--limit-rate",
    ]
)
_PS_VALUES = frozenset(
    [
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
        "-maximumredirection",
        "-transferencoding",
        "-certificate",
        "-certificatethumbprint",
        "-custommethod",
        "-proxycredential",
        "-displayname",
        "-description",
        "-priority",
        "-transfertype",
    ]
)
#: Options whose value is where the traffic really goes (a proxy, a jump host).
_CURL_VIA = frozenset(
    [
        "-x",
        "--proxy",
        "--preproxy",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
        "--proxy1.0",
    ]
)
#: Options that make curl or wget read their addresses from a file.
_FROM_FILE = frozenset({"-K", "--config", "-i", "--input-file"})
_GIT_REMOTE = frozenset({"clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule"})
_GIT_VALUES = frozenset({"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env"})
_SSH_VALUES = frozenset(
    [
        "-b",
        "-c",
        "-D",
        "-E",
        "-e",
        "-F",
        "-I",
        "-i",
        "-L",
        "-l",
        "-m",
        "-O",
        "-p",
        "-P",
        "-Q",
        "-R",
        "-S",
        "-W",
        "-w",
        "-B",
    ]
)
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
    [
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
        "-s",
        "-e",
    ]
)
_PACKAGES = frozenset(
    {"pip", "pip3", "uv", "pipx", "poetry", "npm", "pnpm", "yarn", "npx", "bun", "bunx"}
)
_PACKAGE_VIA = frozenset({"--proxy", "--https-proxy", "--trusted-host", "--registry"})
_INLINE = frozenset(
    {"python", "python3", "py", "pythonw", "node", "deno", "bun", "perl", "ruby", "php"}
)
_SET_VARIABLE = frozenset({"export", "set", "setx", "declare", "typeset", "local", "env"})
_SOCAT = re.compile(r"(?i)^(?:tcp|udp|openssl|ssl)[46]?(?:-connect)?:([^:,]+)")
_DOTNET = re.compile(r"(?i)webclient|httpclient|net\.sockets|webrequest|restmethod|tcpclient")
#: Settings (variables, git and package-tool keys) whose value is where traffic goes.
_VIA_SETTING = re.compile(
    r"(?i)^(?!no_)(?:.*[._-])?(?:proxy|registry|index[_-]url|extra[_-]index[_-]url|find[_-]links|"
    r"trusted[_-]host|remote\..+\.(?:push)?url)$"
)
#: Settings that run a command to connect: where it goes cannot be read.
_RUNS_SETTING = re.compile(
    r"(?i)(?:sshcommand|ssh_command|gitproxy|proxy_command|proxycommand|^git_ssh|^rsync_rsh)$"
)
#: git's ``url.<base>.insteadOf``: the base, in the key, is where traffic goes.
_INSTEAD_OF = re.compile(r"(?i)^url\.(.+)\.(?:push)?insteadof$")


def host_of(text: str) -> str | None:
    """The host of an address or a bare host, lower case; ``None`` when it cannot be read."""
    if re.match(r"(?i)https?:", text):
        text = text.replace("\\", "/")  # as browsers and Node read it: the host ends there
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


def _bare(word: str) -> str | None:
    """The host of ``evil.example/path``, or ``None`` when the word is not a bare host."""
    if _UNKNOWN.search(word) or SUBSTITUTION in word:
        return word
    match = _BARE_HOST.match(word)
    return match.group(1) if match else None


def destinations(name: str, args: list[str], command: Command) -> list[Destination]:
    """The hosts one command connects to (``name`` is the program, aliases resolved)."""
    by = re.split(r"[\\/]", command.argv[0])[-1] if command.argv else name
    found = _settings(list(command.env), by)
    if not command.argv:
        return found
    first = command.argv[0]
    if _URL.match(first):
        # PowerShell: ``(New-Object Net.WebClient).DownloadString('https://...')`` leaves the
        # address as a command of its own.
        return found + _found(_urls([first]), ".NET call")
    if first.lower().startswith("$env:"):  # PowerShell: $env:HTTPS_PROXY = '...'
        return found + _settings(["".join(command.argv)[5:]], "$env:")
    return _unique(found + _program(name, args, command, by))


#: Settings files that send later commands' traffic somewhere: proxies, registries, package
#: indexes, ssh jump hosts (step 53b). Compared by name, in lower case.
SETTINGS_FILES = frozenset(
    {
        ".curlrc",
        "_curlrc",
        ".wgetrc",
        "_wgetrc",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        "pip.ini",
        "pip.conf",
        ".pydistutils.cfg",
        "uv.toml",
        ".gitconfig",
    }
)
_SETTING_KEY = re.compile(r"[A-Za-z][\w.@:/-]*")
_SSH_HOSTS = frozenset({"proxyjump", "hostname"})


def settings_file(path: str) -> bool:
    """Whether ``path`` is a settings file that redirects later commands' traffic: one of
    :data:`SETTINGS_FILES`, or ``.ssh/config``."""
    parts = re.split(r"[\\/]", path.lower())
    return parts[-1] in SETTINGS_FILES or parts[-2:] == [".ssh", "config"]


def settings_text(text: str, by: str) -> list[Destination]:
    """Where a settings file's text sends traffic: its addresses, and the values of its proxy,
    registry, index and jump-host settings (``ProxyCommand`` cannot be read)."""
    found = _found(_urls([text]), by)
    for line in text.splitlines()[:5000]:
        setting = _setting(line)
        if setting is None:
            continue
        key, value = setting
        if key.lower() in _SSH_HOSTS:
            found += _found(value.split(","), by)
        elif key.lower() in ("proxycommand", "localcommand"):
            found.append(Destination(None, by))
        elif not _URL.match(value):
            found += _settings([f"{key}={value}"], by)
    return _unique(found)


def _setting(line: str) -> tuple[str, str] | None:
    """``key = value``, ``key: value`` or ``key value`` (ssh) in one line, or ``None``."""
    text = line.strip()
    match = _SETTING_KEY.match(text)
    if match is None:
        return None
    key, rest = match.group(0).rstrip(":"), text[match.end() :].lstrip()
    if rest[:1] in ("=", ":"):
        rest = rest[1:].lstrip()
    elif match.group(0).endswith(":"):
        pass  # ``registry: value`` read the colon into the key
    elif rest == text[match.end() :]:
        return None  # no separator at all
    value = rest.strip().strip("'\"")
    return (key, value) if value else None


def _unique(found: list[Destination]) -> list[Destination]:
    seen: dict[str | None, Destination] = {}
    for destination in found:
        seen.setdefault(destination.host, destination)
    return list(seen.values())


def _program(name: str, args: list[str], command: Command, by: str) -> list[Destination]:
    if name in _WEB or name in _PS_WEB:
        # In PowerShell curl and wget may be the real programs or Invoke-WebRequest: read as both.
        raw = command_name(command.argv[0]) if command.argv else name
        found = []
        if raw in _WEB:
            found += _web(args, by, _CURL_VALUES if raw == "curl" else _WGET_VALUES)
        if raw not in _WEB or command.shell is Shell.POWERSHELL:
            found += _web(args, by, _PS_VALUES, via=frozenset({"-proxy"}))
        return found
    if name in _URL_ONLY:
        return _found(_urls(args), by)
    if name == "git":
        return _git(args, by)
    if name in ("ssh", "scp", "rsync", "sftp"):
        return _ssh(name, args, by)
    if name in _CONNECT or name in _LOOKUP:
        values = _LOOKUP_VALUES if name in _LOOKUP else frozenset({"-p", "-w", "-s", "-e"})
        return _found(_urls(args) or _positionals(args, values)[:1], by)
    if name == "socat":
        return _found([m.group(1) for a in args if (m := _SOCAT.match(a))], by)
    if name in _PACKAGES:
        return _packages(name, args, by)
    if name in _SET_VARIABLE:
        pairs = [a for a in args if "=" in a]
        if name == "setx" and len(args) >= 2 and "=" not in args[0]:
            pairs.append(f"{args[0]}={args[1]}")
        return _settings(pairs, by)
    if name in _INLINE or (
        command.shell is Shell.POWERSHELL and _DOTNET.search(" ".join(command.argv))
    ):
        return _found(_urls(args), by)
    return []


def _web(
    args: list[str], by: str, values: frozenset[str], via: frozenset[str] = _CURL_VIA
) -> list[Destination]:
    """curl, wget and PowerShell's web commands: addresses, bare hosts, proxies; a word that
    should name the host but does not is an unknown destination (fail closed)."""
    options, positionals = _options(
        args, values | via | _FROM_FILE | {"--connect-to", "--resolve", "-e"}
    )
    texts = _urls(args)
    texts += [v for name in via for v in options.get(name, [])]
    texts += [_connect_to(v) for v in options.get("--connect-to", [])]
    texts += [a for v in options.get("--resolve", []) for a in _resolve(v)]
    texts += [
        v.split("=", 1)[1] for v in options.get("-e", []) if _VIA_SETTING.match(v.split("=")[0])
    ]
    unknown = any(a.split("=", 1)[0] in _FROM_FILE for a in args)
    bare = [b for p in positionals if not _URL.search(p) and (b := _bare(p))]
    texts += bare
    if not _urls(args) and not bare and positionals:
        unknown = True  # a word in the address's place that is not a host the guard can read
    return _found(texts, by) + ([Destination(None, by)] if unknown else [])


def _git(args: list[str], by: str) -> list[Destination]:
    options, words = _options(args, _GIT_VALUES)
    pairs = list(options.get("-c", []))
    sub = words[0] if words else ""
    texts: list[str] = []
    if sub in _GIT_REMOTE:
        texts = _urls(words) + [a for a in words if _SCP_LIKE.match(a) and "://" not in a]
    elif sub == "config":
        rest = [w for w in words[1:] if not w.startswith("-")]
        if len(rest) >= 2:
            pairs.append(f"{rest[0]}={rest[1]}")
    return _found(texts, by) + _settings(pairs, by)


def _ssh(name: str, args: list[str], by: str) -> list[Destination]:
    options, positionals = _options(args, _SSH_VALUES | {"-J", "-o", "--rsh"})
    texts = _urls(args) + [a for a in positionals if _SCP_LIKE.match(a) and "://" not in a]
    if name in ("ssh", "sftp") and not texts and positionals:
        texts = positionals[:1]
    texts += [h for v in options.get("-J", []) for h in v.split(",")]
    found = _found(texts, by)
    for value in options.get("-o", []):
        key, _, setting = value.replace(" ", "=", 1).partition("=")
        if key.lower() in ("proxyjump", "hostname"):
            found += _found(setting.split(","), by)
        elif key.lower() in ("proxycommand", "localcommand"):
            found.append(Destination(None, by))
    shells = options.get("-e", []) + options.get("--rsh", []) if name == "rsync" else []
    if any(re.search(r"(?i)-J|-o|proxy", s) for s in shells):
        found.append(Destination(None, by))
    return found


def _packages(name: str, args: list[str], by: str) -> list[Destination]:
    options, words = _options(args, _PACKAGE_VIA)
    texts = _urls(args) + [v for o in _PACKAGE_VIA for v in options.get(o, [])]
    pairs: list[str] = []
    if name in ("npm", "pnpm", "yarn", "pip", "pip3") and words[:2] == ["config", "set"]:
        rest = words[2:]
        pairs = [rest[0]] if rest and "=" in rest[0] else []
        if len(rest) >= 2 and "=" not in rest[0]:
            pairs.append(f"{rest[0]}={rest[1]}")
    return _found(texts, by) + _settings(pairs, by)


def _settings(pairs: list[str], by: str) -> list[Destination]:
    """``NAME=VALUE`` settings that send traffic somewhere: proxies, registries, index URLs,
    git remotes and ``insteadOf`` bases; one that runs a command is an unknown destination."""
    found: list[Destination] = []
    for pair in pairs:
        key, _, value = pair.partition("=")
        key = key.strip().strip("'\"")
        value = value.strip().strip("'\"")
        instead = _INSTEAD_OF.match(key)
        if instead:
            found += _found([instead.group(1)], by)
        elif _RUNS_SETTING.search(key):
            found.append(Destination(None, by))
        elif _VIA_SETTING.match(key) and value:
            found += _found([v for v in re.split(r"[\s,;]+", value) if v], by)
    return found


def _options(args: list[str], values: frozenset[str]) -> tuple[dict[str, list[str]], list[str]]:
    """The values of the options in ``values`` (``-x V``, ``--opt=V``, ``-oV``) and the words
    that are neither options nor option values. Option names are compared as given, then in
    lower case when they are words (PowerShell)."""
    options: dict[str, list[str]] = {}
    words: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if not arg.startswith("-") or len(arg) == 1:
            words.append(arg)
            continue
        name, equals, value = arg.partition("=")
        # PowerShell's parameters (-OutFile) are words and ignore case; -O and -o differ.
        folded = name.lower() if len(name) > 2 and name[1] != "-" else name
        key = name if name in values else folded if folded in values else ""
        if not key and len(name) > 2 and name[1] != "-" and name[:2] in values:
            key, value, equals = name[:2], arg[2:], "="  # a glued short option: -xproxy:8080
        if not key:
            continue
        if not equals:
            if index >= len(args):
                continue
            value = args[index]
            index += 1
        options.setdefault(key, []).append(value)
    return options, words


def _positionals(args: list[str], values: frozenset[str]) -> list[str]:
    return _options(args, values)[1]


def _connect_to(value: str) -> str:
    """curl's ``--connect-to HOST1:PORT1:HOST2:PORT2``: HOST2 (HOST1 when it is empty)."""
    parts = value.split(":")
    return parts[2] if len(parts) >= 3 and parts[2] else parts[0]


def _resolve(value: str) -> list[str]:
    """curl's ``--resolve [+]HOST:PORT:ADDR[,ADDR]``: the addresses."""
    parts = value.lstrip("+").split(":", 2)
    if len(parts) < 3:
        return [SUBSTITUTION]  # not in the form curl takes: read as an unknown destination
    return [a for a in parts[2].split(",") if a]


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
    text = _CREDENTIALS.sub("", text)  # user:password@proxy.example:3128
    match = _SCP_LIKE.match(text) or _USER_HOST.match(text)
    return match.group(1) if match else text
