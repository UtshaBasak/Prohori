# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The other commands of ``prohori`` in the app (ADR-0202): each a question in everyday words, a few
fields and a button. What comes back is what the command says; it was written for people already.

A tool names its command, and nothing a person types can become another one: values stand behind
``--`` or behind ``--option=``, and no shell takes part (:mod:`prohori.desktop.running`).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum


class Kind(StrEnum):
    TEXT = "text"
    LONG = "long"
    SECRET = "secret"  # noqa: S105 - the name of a kind
    #: A file handed over; the command gets a copy.
    FILE = "file"
    #: The full path of a folder, or of a file that is to be changed where it is.
    FOLDER = "folder"
    PATH = "path"
    CHOICE = "choice"
    CHECK = "check"
    #: One of the incidents the app knows.
    INCIDENT = "incident"


class Group(StrEnum):
    CHECKS = "checks"
    PC = "protect"
    AGENTS = "ai"
    MORE = "more"


GROUPS = {
    Group.CHECKS: (
        "Check something",
        "Before you open, click, type or install: ask here. Nothing is opened or run.",
    ),
    Group.PC: (
        "Protect this PC",
        "What starts by itself, who reads your passwords, false files as a trap, and your network.",
    ),
    Group.AGENTS: (
        "Tools for AI agents",
        "What AI helpers may use, what was copied before they changed it, and a harmless drill.",
    ),
    Group.MORE: (
        "More",
        "Messages elsewhere, explanations by a language model, and several PCs together.",
    ),
}


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    kind: Kind = Kind.TEXT
    #: ``--option`` it is given with; empty: it stands by itself.
    option: str = ""
    choices: tuple[tuple[str, str], ...] = ()
    hint: str = ""
    needed: bool = True
    start: str = ""


@dataclass(frozen=True)
class Tool:
    id: str
    command: str
    group: Group
    title: str
    about: str
    button: str
    fields: tuple[Field, ...] = ()
    #: Words that always go along.
    always: tuple[str, ...] = ()
    #: What it changes. The person has to tick that they read it.
    changes: str = ""
    #: What it sends, to whom.
    sends: str = ""
    #: Longest time it may take, in seconds.
    seconds: int = 180
    #: Whether its settings (keys, addresses) come from the app's own file.
    settings: bool = False
    windows: bool = False


_YES = ("--yes",)
_ADMIN = " Your system asks for an administrator."
_ID = "As the list shows it."
_ECOSYSTEMS = (
    ("pypi", "Python (PyPI)"),
    ("npm", "JavaScript (npm)"),
    ("crates", "Rust (crates.io)"),
    ("go", "Go"),
)


def _file(label: str, option: str = "") -> Field:
    return Field("file", label, Kind.FILE, option)


def _id(label: str, hint: str = _ID) -> Field:
    return Field("id", label, hint=hint)


_CHECKS = (
    Tool(
        "link",
        "url check",
        Group.CHECKS,
        "Is this link what it seems?",
        "Paste it here instead of clicking it. The link is not opened, and nobody is told.",
        "Check the link",
        (Field("link", "The link"),),
    ),
    Tool(
        "message",
        "url message",
        Group.CHECKS,
        "Is this message what it seems?",
        "Paste a message, chat or SMS. Prohori looks at its links and at words that press you.",
        "Check the message",
        (Field("text", "The message", Kind.LONG),),
    ),
    Tool(
        "mail",
        "mail check",
        Group.CHECKS,
        "Is this mail real?",
        "Save the mail first. Gmail: the three dots, Download message. Outlook and Thunderbird: "
        "Save as. Then drop the file here.",
        "Check the mail",
        (_file("The saved mail (.eml)"),),
    ),
    Tool(
        "file",
        "file check",
        Group.CHECKS,
        "May I open this file?",
        "Looks into documents, archives and pictures of disks for programs, macros and tricks.",
        "Check the file",
        (_file("The file"),),
    ),
    Tool(
        "program",
        "downloads check",
        Group.CHECKS,
        "Is this program signed by its maker?",
        "Give the place of a program you downloaded; it is not run.",
        "Check the program",
        (Field("path", "Its full path", Kind.PATH, hint=r"C:\Users\you\Downloads\setup.exe"),),
        windows=True,
    ),
    Tool(
        "downloads",
        "downloads list",
        Group.CHECKS,
        "Which downloaded programs does Prohori wait for you with?",
        "Programs from the internet that the service noticed, and what became of them.",
        "Show them",
    ),
    Tool(
        "password",
        "password check",
        Group.CHECKS,
        "Is this password weak, or known from a leak?",
        "It is never written down, shown or sent.",
        "Check the password",
        (
            Field("password", "The password", Kind.SECRET),
            Field(
                "online",
                "Also compare it with known leaks",
                Kind.CHECK,
                "--online",
                needed=False,
                hint="Sends 5 of the 40 characters of its fingerprint to api.pwnedpasswords.com.",
            ),
        ),
    ),
    Tool(
        "passwords",
        "password check",
        Group.CHECKS,
        "Check all passwords of my browser",
        "Have the browser write out its passwords as a file, drop it here, and then delete that "
        "file. Prohori removes its copy.",
        "Check them all",
        (
            _file("The list (.csv)", "--list"),
            Field(
                "online",
                "Also compare them with known leaks",
                Kind.CHECK,
                "--online",
                needed=False,
                hint="Sends 5 characters of each fingerprint, never a password.",
            ),
        ),
    ),
    Tool(
        "outdated",
        "outdated",
        Group.CHECKS,
        "Which of my programs have holes that attackers use?",
        "Compares on this PC with the list of the American agency CISA.",
        "Look",
        (
            Field(
                "update",
                "Fetch the newest list first",
                Kind.CHECK,
                "--update",
                needed=False,
                hint="About 20 MB. No name of a program is sent.",
            ),
        ),
        seconds=600,
        windows=True,
    ),
    Tool(
        "extensions",
        "extensions check",
        Group.CHECKS,
        "What can my browser's extensions do?",
        "Lists them in plain words, and says which want more than before.",
        "Look",
        (Field("all", "Also those that can do little", Kind.CHECK, "--all", needed=False),),
    ),
    Tool(
        "extension-off",
        "extensions block",
        Group.CHECKS,
        "Switch an extension off",
        "Its data is kept, and you can take it back.",
        "Switch it off",
        (_id("The extension's ID", "32 letters, as the list of extensions shows it."),),
        always=_YES,
        changes="The browser no longer loads this extension." + _ADMIN,
        windows=True,
    ),
    Tool(
        "extension-on",
        "extensions unblock",
        Group.CHECKS,
        "Switch an extension on again",
        "For one that Prohori switched off.",
        "Switch it on",
        (_id("The extension's ID", "32 letters, as the list below shows it."),),
        always=_YES,
        changes="The browser may load this extension again." + _ADMIN,
        windows=True,
    ),
    Tool(
        "extensions-off",
        "extensions blocked",
        Group.CHECKS,
        "Which extensions did Prohori switch off?",
        "The list, with the ID of each.",
        "Show them",
    ),
    Tool(
        "open-secrets",
        "secrets scan",
        Group.CHECKS,
        "Do passwords or keys lie open in my files?",
        "Says where and what, never the value.",
        "Look through the folder",
        (
            Field("folder", "The folder", Kind.FOLDER, start="~/Documents"),
            Field("all", "Also weaker signs", Kind.CHECK, "--all", needed=False),
        ),
        seconds=900,
    ),
    Tool(
        "hidden-orders",
        "scan",
        Group.CHECKS,
        "Does this text give hidden orders to an AI?",
        "For a page, README or document before an AI helper reads it.",
        "Check the text",
        (_file("The file"),),
    ),
    Tool(
        "package",
        "pkg check",
        Group.CHECKS,
        "Is this package real?",
        "Names that imitate well-known packages, and packages known as harmful.",
        "Check the name",
        (
            Field("name", "The name of the package"),
            Field("where", "From", Kind.CHOICE, "--ecosystem", _ECOSYSTEMS),
            Field(
                "online",
                "Also ask the public registry",
                Kind.CHECK,
                "--online",
                needed=False,
                hint="Sends it the name.",
            ),
        ),
    ),
    Tool(
        "lockfile",
        "pkg lock",
        Group.CHECKS,
        "Check a lock file",
        "uv.lock, package-lock.json, Cargo.lock, go.sum and others.",
        "Check it",
        (_file("The lock file"),),
    ),
    Tool(
        "packages-list",
        "pkg update",
        Group.CHECKS,
        "Fetch the list of harmful packages",
        "The two checks above get better with it.",
        "Fetch it",
        sends="Downloads the public list of the Open Source Security Foundation. Nothing about you "
        "is sent.",
        seconds=900,
    ),
    Tool(
        "model",
        "model scan",
        Group.CHECKS,
        "Is this AI model safe to load?",
        "Some model files run programs when they are loaded. Give the place of the file or folder.",
        "Look into it",
        (Field("path", "Its full path", Kind.PATH),),
        seconds=600,
    ),
    Tool(
        "address",
        "enrich",
        Group.CHECKS,
        "What is known about this address?",
        "Where it is, whose it is, and whether it was reported for attacks.",
        "Look it up",
        (
            Field("ip", "The IP address", hint="Such as 203.0.113.7"),
            Field(
                "online",
                "Ask AbuseIPDB and VirusTotal, too",
                Kind.CHECK,
                "",
                needed=False,
                hint="Sends them the address. Needs keys of yours in the settings.",
            ),
        ),
        settings=True,
    ),
    Tool(
        "lists-fetch",
        "intel update",
        Group.CHECKS,
        "Fetch the lists of known attackers",
        "Prohori then knows more about addresses, names and links, also without the internet.",
        "Fetch them",
        always=("feodo", "spamhaus-drop", "phishing-database"),
        sends="Downloads three public lists, about 11 MB. Nothing about you is sent.",
        settings=True,
        seconds=600,
    ),
    Tool(
        "lists",
        "intel list",
        Group.CHECKS,
        "Which lists are there?",
        "And how old they are.",
        "Show them",
    ),
    Tool(
        "lists-ask",
        "intel lookup",
        Group.CHECKS,
        "Is this on a list?",
        "An address, a name of a site, or a link.",
        "Look",
        (Field("value", "The address, name or link"),),
    ),
    Tool(
        "lists-own",
        "intel import",
        Group.CHECKS,
        "Add a list of my own",
        "One entry in a line.",
        "Add it",
        (
            _file("The list"),
            Field("name", "A name for it", option="--name", hint="Small letters, digits, dashes."),
            Field(
                "type",
                "What is in it",
                Kind.CHOICE,
                "--type",
                (("ip", "Addresses"), ("domain", "Names of sites"), ("url", "Links")),
            ),
        ),
    ),
    Tool(
        "lists-drop",
        "intel remove",
        Group.CHECKS,
        "Remove a list",
        "Prohori no longer looks at it.",
        "Remove it",
        (Field("name", "Its name"),),
        changes="The stored list is deleted. A public one can be fetched again.",
    ),
)

_PC = (
    Tool(
        "startup",
        "startup list",
        Group.PC,
        "What starts by itself?",
        "Everything that runs at each start, with a name for each.",
        "Show it",
        (Field("odd", "Only what looks odd", Kind.CHECK, "--odd", needed=False),),
    ),
    Tool(
        "startup-off",
        "startup disable",
        Group.PC,
        "Keep something from starting by itself",
        "The program stays; it only no longer starts alone.",
        "Switch it off",
        (_id("Its id"),),
        always=_YES,
        changes="This entry no longer starts. You can put it back." + _ADMIN,
    ),
    Tool(
        "startup-on",
        "startup restore",
        Group.PC,
        "Let it start by itself again",
        "For something Prohori switched off.",
        "Put it back",
        (_id("Its number", "act-…, as the list shows it."),),
        changes="The entry is there again as before." + _ADMIN,
    ),
    Tool(
        "passwords-watch",
        "credentials watch",
        Group.PC,
        "Watch over my saved passwords",
        "Windows then writes down who reads the passwords and sign-ins of your browsers, and "
        "Prohori tells you when it is not the browser.",
        "Watch over them",
        always=_YES,
        changes="A mark is set on those files, and a log of Windows is switched on." + _ADMIN,
        windows=True,
    ),
    Tool(
        "passwords-unwatch",
        "credentials unwatch",
        Group.PC,
        "No longer watch over them",
        "Takes the marks away again.",
        "Stop watching",
        always=_YES,
        changes="Nobody notices any more who reads your saved passwords." + _ADMIN,
        windows=True,
    ),
    Tool(
        "passwords-state",
        "credentials status",
        Group.PC,
        "Is it watched who reads them?",
        "And which files these are.",
        "Look",
    ),
    Tool(
        "keys-lying",
        "credentials find",
        Group.PC,
        "Find key files in a folder",
        "Files that open servers and clouds to whoever has them.",
        "Look through the folder",
        (Field("folder", "The folder", Kind.FOLDER, start="~"),),
        seconds=900,
    ),
    Tool(
        "decoys",
        "decoys place",
        Group.PC,
        "Set a trap for ransomware",
        "Prohori puts a few false documents among yours. Whoever changes them is up to no good.",
        "Put them there",
        always=_YES,
        changes="Three files appear on the desktop, in Documents and in Pictures. Leave them alone."
        + _ADMIN,
    ),
    Tool(
        "decoys-list",
        "decoys list",
        Group.PC,
        "Where are the false documents?",
        "And whether they are as they were.",
        "Show them",
    ),
    Tool(
        "decoys-renew",
        "decoys refresh",
        Group.PC,
        "Renew the false documents",
        "They then look new again, as files in use do.",
        "Renew them",
        always=_YES,
        changes="The false documents are written anew." + _ADMIN,
    ),
    Tool(
        "decoys-away",
        "decoys remove",
        Group.PC,
        "Take the false documents away",
        "Only Prohori's own files are deleted.",
        "Take them away",
        always=_YES,
        changes="The false documents are deleted, and with them the trap.",
    ),
    Tool(
        "folder-shield",
        "checkup protect",
        Group.PC,
        "Protect another folder",
        "Windows then lets only known programs change files in it.",
        "Protect it",
        (Field("folder", "The folder", Kind.FOLDER),),
        always=_YES,
        changes="The folder joins the protected folders of Windows. A program Windows does "
        "not know can no longer save there." + _ADMIN,
        windows=True,
    ),
    Tool(
        "folder-open",
        "checkup protect",
        Group.PC,
        "No longer protect that folder",
        "For one that Prohori protected.",
        "Open it again",
        (Field("folder", "The folder", Kind.FOLDER),),
        always=("--undo", *_YES),
        changes="Every program may change files there again." + _ADMIN,
        windows=True,
    ),
    Tool(
        "connections",
        "connections",
        Group.PC,
        "Who talks to the internet?",
        "Which program is connected with whom at this moment.",
        "Look",
    ),
    Tool(
        "router",
        "router",
        Group.PC,
        "Which doors has my router open?",
        "Asks your own router, nobody else.",
        "Ask the router",
    ),
    Tool(
        "senses",
        "senses",
        Group.PC,
        "Who used the camera or the microphone?",
        "As Windows wrote it down.",
        "Look",
    ),
    Tool(
        "look-now",
        "service look-now",
        Group.PC,
        "Look at everything now",
        "The service does not wait for its next round.",
        "Look now",
    ),
    Tool(
        "test-message",
        "service test-message",
        Group.PC,
        "Would I see a warning?",
        "One test message goes to your screen, and elsewhere if you set that up.",
        "Send it",
        changes="Nothing but one message." + _ADMIN,
    ),
    Tool(
        "drill",
        "drill pc",
        Group.PC,
        "Test my protection",
        "Plays harmless attacks on this PC and measures how fast Prohori tells you.",
        "Begin the drill",
        changes="Some harmless programs run for a few minutes, and alerts about them appear.",
        seconds=1200,
    ),
    Tool(
        "limit",
        "respond reset-limit",
        Group.PC,
        "Let Prohori act by itself again",
        "After very many actions at once it limits itself and only asks.",
        "Lift the limit",
        changes="Prohori acts by itself again where its level allows it." + _ADMIN,
    ),
    Tool(
        "rescue",
        "respond recovery-script",
        Group.PC,
        "The way back without Prohori",
        "A script for Windows that undoes what Prohori did, even if Prohori no longer starts. Keep "
        "it on a stick.",
        "Show it",
    ),
    Tool(
        "rules-in-force",
        "policy show",
        Group.PC,
        "What may Prohori do by itself?",
        "The policy in force, in sentences.",
        "Show it",
    ),
    Tool(
        "log",
        "audit show",
        Group.PC,
        "The last entries of Prohori's log",
        "What it saw and did, one line each.",
        "Show them",
        always=("--last=50",),
    ),
)

_AGENTS = (
    Tool(
        "agent-session",
        "agents session",
        Group.AGENTS,
        "What exactly did an AI agent do?",
        "One session, step by step.",
        "Show it",
        (_id("The session", "As the page AI agents shows it, or its beginning."),),
    ),
    Tool(
        "guard-state",
        "guard status",
        Group.AGENTS,
        "Is an AI agent paused?",
        "After too many refused actions Prohori stops an agent until you say so in a terminal.",
        "Look",
    ),
    Tool(
        "agent-targets",
        "guard destinations",
        Group.AGENTS,
        "Whom did AI agents talk to?",
        "The sites their commands reached, and whether the policy allows them.",
        "Show them",
    ),
    Tool(
        "agent-copies",
        "guard snapshots",
        Group.AGENTS,
        "What was copied before an agent changed it?",
        "The list, with an id for each.",
        "Show them",
    ),
    Tool(
        "agent-copy",
        "guard show",
        Group.AGENTS,
        "Look into one of those copies",
        "Which files it holds, and what became of them.",
        "Show it",
        (_id("Its id"),),
    ),
    Tool(
        "agent-files",
        "guard integrity",
        Group.AGENTS,
        "Were my agents' own files changed?",
        "Their instructions and settings, compared with what you approved.",
        "Compare",
    ),
    Tool(
        "mcp-pins",
        "mcp pins",
        Group.AGENTS,
        "Which tools do MCP servers offer?",
        "What each server promised at the start, and whether that has changed.",
        "Show them",
    ),
    Tool(
        "mcp-wrap",
        "mcp wrap",
        Group.AGENTS,
        "Put MCP servers behind Prohori",
        "Prohori then reads what they answer and what agents ask of them.",
        "Go on",
        (
            Field("path", "The settings file", Kind.PATH, hint=".mcp.json or .claude.json"),
            Field(
                "write",
                "Really change the file (without this you only see what would change)",
                Kind.CHECK,
                "--write",
                needed=False,
            ),
        ),
        changes="With the tick above, the file is rewritten. A copy of it is kept beside it.",
    ),
    Tool(
        "agent-drill",
        "drill agents",
        Group.AGENTS,
        "Test the guard for AI agents",
        "Plays harmful commands to the guard. None of them is run.",
        "Begin the drill",
        seconds=300,
    ),
)

_MORE = (
    Tool(
        "explain",
        "explain",
        Group.MORE,
        "Explain an incident to me",
        "In everyday words, by a language model if you set one up, or else from Prohori's notes.",
        "Explain it",
        (Field("incident", "The incident", Kind.INCIDENT),),
        settings=True,
        sends="If you chose Gemini or another service in the settings, it gets the incident, "
        "without account names. With Ollama nothing leaves this PC, and without a model nothing is "
        "sent.",
    ),
    Tool(
        "ask",
        "ask",
        Group.MORE,
        "Ask about security",
        "Answers come from the public knowledge of MITRE ATT&CK and Prohori's runbooks.",
        "Ask",
        (Field("question", "Your question", Kind.LONG),),
        settings=True,
        sends="If you chose Gemini or another service in the settings, it gets your question.",
    ),
    Tool(
        "send",
        "notify",
        Group.MORE,
        "Send an incident to somebody",
        "To the mail, Slack or webhook that you set up in the settings.",
        "Send it",
        (
            Field("incident", "The incident", Kind.INCIDENT),
            Field(
                "try",
                "Only show what would be sent",
                Kind.CHECK,
                "--dry-run",
                needed=False,
            ),
            Field("again", "Send it once more", Kind.CHECK, "--again", needed=False),
        ),
        always=("--min-severity=low",),
        settings=True,
        sends="The incident goes there, with account names taken out.",
    ),
    Tool(
        "team-key",
        "team new-key",
        Group.MORE,
        "Several PCs: make a key",
        "Once, on one PC. Carry the file to the others on a stick, not by mail.",
        "Make the key",
        (Field("folder", "Folder for the key", Kind.FOLDER, start="~/Documents"),),
        changes="A new file team.key is written there. Whoever has it can read your team's files.",
    ),
    Tool(
        "team-collect",
        "team collect",
        Group.MORE,
        "Several PCs: pack what this one saw",
        "A sealed file for the one who looks after your PCs.",
        "Pack it",
        (
            Field("key", "The team's key file", Kind.PATH, "--key"),
            Field("name", "A name for this PC", option="--name", hint="Such as reception."),
            Field("folder", "Folder for the file", Kind.FOLDER, start="~/Documents"),
        ),
        seconds=600,
    ),
    Tool(
        "team-report",
        "team report",
        Group.MORE,
        "Several PCs: one report of all",
        "From the sealed files of the PCs, all in one folder.",
        "Make the report",
        (
            Field("key", "The team's key file", Kind.PATH, "--key"),
            Field("folder", "The folder with the files", Kind.FOLDER),
        ),
        always=("--exit-zero",),
        seconds=600,
    ),
    Tool(
        "team-word",
        "team word",
        Group.MORE,
        "Several PCs: who is behind a made-up name?",
        "Reports show made-up names. Type a real one to see which it became.",
        "Look",
        (
            Field("key", "The team's key file", Kind.PATH, "--key"),
            Field("name", "The account or PC"),
        ),
    ),
    Tool(
        "labs-reset",
        "learn reset",
        Group.MORE,
        "Begin the labs again",
        "Your answers and points are forgotten.",
        "Forget them",
        changes="All answers in the labs are deleted.",
    ),
)

TOOLS: Mapping[str, Tool] = {t.id: t for t in (*_CHECKS, *_PC, *_AGENTS, *_MORE)}


def of_group(group: Group, *, windows: bool) -> list[Tool]:
    return [t for t in TOOLS.values() if t.group is group and (windows or not t.windows)]
