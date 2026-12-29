# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Everything Prohori does, in everyday words, for the website.

Every command of ``prohori`` belongs to one of these, or to ``INSIDE`` with the reason why it is not
shown; ``tests/unit/test_site_features.py`` fails for a new one that nobody thought about.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Feature:
    name: str
    about: str
    #: The commands that belong to it, without ``prohori``.
    commands: tuple[str, ...] = ()
    #: What to type to try it, without ``prohori``. Empty: there is nothing to type.
    type: str = ""
    #: Where to read more, seen from docs/, or from the top of the site with a slash before it.
    more: str = ""
    #: The first version that has it, if that is not out yet or was the last one.
    since: str = ""


@dataclass(frozen=True)
class Group:
    id: str
    title: str
    about: str
    icon: str
    features: tuple[Feature, ...]
    #: A picture of the app that shows it, and what is on it.
    picture: str = ""
    picture_says: str = ""


V2 = "2.0.0"

CHECK = Group(
    "check",
    "Check before you click",
    "Ask Prohori before you open, click, type or install. Nothing is opened or run, and nobody is "
    "told.",
    "magnify-scan",
    (
        Feature(
            "Is this link real?",
            "Paste a link instead of clicking it. Prohori says where it really leads, and warns of "
            "names that imitate a bank or a shop.",
            ("url check",),
            "url check https://example.com",
            "ENDPOINT.md#links",
        ),
        Feature(
            "Is this message a trick?",
            "For an SMS, a chat or a letter. It looks at the links in it, and at words that press "
            "you to act at once.",
            ("url message",),
            "url message message.txt",
            "ENDPOINT.md#a-whole-message",
        ),
        Feature(
            "Is this mail real?",
            "Save the mail and hand it over. Prohori looks at who really sent it, its links and "
            "what is attached.",
            ("mail check",),
            "mail check letter.eml",
            "ENDPOINT.md#is-this-mail-what-it-seems",
        ),
        Feature(
            "May I open this file?",
            "Looks into documents, archives and disk images for hidden programs, macros and tricks "
            "with names.",
            ("file check",),
            "file check invoice.pdf",
            "ENDPOINT.md#may-i-open-this-file",
        ),
        Feature(
            "Is this program from its maker?",
            "Says who signed a program you downloaded, and which new downloads wait for your yes.",
            ("downloads check", "downloads list"),
            "downloads check setup.exe",
            "ENDPOINT.md#downloaded-programs",
        ),
        Feature(
            "Is my password known from a leak?",
            "Checks one password, or all your browser has saved, against a public list of leaks. "
            "Only five signs of its fingerprint are sent, never the password.",
            ("password check",),
            "password check --online",
            "ENDPOINT.md#known-passwords",
        ),
        Feature(
            "Which programs are dangerously old?",
            "Compares your programs with the public list of holes that attackers use right now.",
            ("outdated",),
            "outdated",
            "ENDPOINT.md#programs-with-holes-attackers-use",
        ),
        Feature(
            "What can my browser's extensions do?",
            "Lists them in plain words, tells you when one wants more than before, and switches "
            "one off if you like.",
            ("extensions check", "extensions block", "extensions unblock", "extensions blocked"),
            "extensions check",
            "ENDPOINT.md#browser-extensions",
        ),
        Feature(
            "Do passwords lie open in my files?",
            "Finds passwords and keys in ordinary files. It says where and what kind, never the "
            "value.",
            ("secrets scan",),
            "secrets scan Documents",
            "ENDPOINT.md#keys-and-passwords-lying-in-files",
        ),
        Feature(
            "What is known about this address?",
            "Where an internet address is, whose it is, and whether it was reported for attacks. "
            "Public lists of attackers can be kept on your PC.",
            (
                "enrich",
                "intel update",
                "intel list",
                "intel lookup",
                "intel import",
                "intel remove",
            ),
            "enrich 203.0.113.7 --offline",
            "ENRICHMENT.md",
        ),
        Feature(
            "Is this package what it says?",
            "For people who write programs: finds names that imitate a well-known package, and "
            "packages known as harmful.",
            ("pkg check", "pkg lock", "pkg update"),
            "pkg check requests",
            "SUPPLY_CHAIN.md",
        ),
        Feature(
            "Is this AI model safe to load?",
            "Some model files run a program when they are loaded. Prohori looks inside without "
            "loading them.",
            ("model scan",),
            "model scan model.pt",
            "SUPPLY_CHAIN.md",
        ),
    ),
    "link",
    "The app after a link was checked: the name looks the same as paypal.com and is not it",
)

WATCH = Group(
    "watch",
    "Watch over your PC",
    "A part of Prohori stays awake in the background, also when no window is open. It adds to "
    "Microsoft Defender and does not replace it.",
    "shield-check",
    (
        Feature(
            "Protection around the clock",
            "Sees new programs, sign-ins and changes as they happen, and tells you within about a "
            "second. On and off with one button in the app.",
            (
                "service install",
                "service update",
                "service status",
                "service start",
                "service stop",
                "service uninstall",
                "service sysmon",
                "service look-now",
            ),
            "service status",
            "ENDPOINT.md#installing-it-on-your-pc",
        ),
        Feature(
            "Stops ransomware",
            "Notices a program that rewrites your files, and can freeze it. False documents among "
            "yours serve as a trap.",
            ("decoys place", "decoys list", "decoys refresh", "decoys remove"),
            "decoys place",
            "ENDPOINT.md#ransomware",
        ),
        Feature(
            "Keeps copies of your files",
            "Name your most important folders, and the vault keeps copies of them where the "
            "programs you use cannot change them.",
            ("vault status", "vault list", "vault test", "vault restore"),
            "vault status",
            "ENDPOINT.md#the-vault",
        ),
        Feature(
            "Guards your saved passwords",
            "Tells you when something other than your browser reads the passwords and sign-ins it "
            "keeps.",
            ("credentials watch", "credentials unwatch", "credentials status", "credentials find"),
            "credentials watch",
            "ENDPOINT.md#saved-passwords-and-keys",
        ),
        Feature(
            "Sees harmful and hidden programs",
            "Hidden scripts, programs that follow your keyboard, programs that take orders from "
            "outside, and programs nobody vouches for.",
            more="ENDPOINT.md#suspicious-programs-and-scripts",
        ),
        Feature(
            "Slows down secret miners",
            "Set a limit, and a program that uses up your PC to earn money for somebody else is "
            "slowed down first, and frozen if it goes on.",
            more="ENDPOINT.md#limits-for-programs",
        ),
        Feature(
            "Camera and microphone",
            "Says which program used them and when, and warns you of one it does not know.",
            ("senses",),
            "senses",
            "ENDPOINT.md#camera-and-microphone",
        ),
        Feature(
            "Sticks and new devices",
            "Notices a new keyboard or stick, and programs that start from one. Some false sticks "
            "type commands by themselves.",
            more="ENDPOINT.md#what-is-plugged-in",
        ),
        Feature(
            "Your network",
            "Who talks to the internet right now, which doors your router has open, and one button "
            "that closes your PC to the devices around it.",
            (
                "connections",
                "router",
                "neighbours refuse",
                "neighbours allow",
                "neighbours status",
            ),
            "connections",
            "ENDPOINT.md#the-network-around-you",
        ),
        Feature(
            "What starts by itself",
            "Lists everything that runs when the PC starts, and keeps one from starting if you "
            "say so.",
            ("startup list", "startup disable", "startup restore"),
            "startup list",
            "ENDPOINT.md#what-starts-by-itself",
        ),
        Feature(
            "Checkup of your PC",
            "Looks at 34 protections of Windows, such as updates, firewall and drive encryption, "
            "says what is missing, and repairs much of it for you.",
            ("checkup", "checkup fix", "checkup protect"),
            "checkup",
            "ENDPOINT.md#security-checkup",
        ),
        Feature(
            "Start, drivers and firmware",
            "Tells you when something new is put where the PC starts from, or a new driver comes "
            "that nobody signed.",
            more="ENDPOINT.md#what-the-pc-starts-from",
        ),
        Feature(
            "Files you name yourself",
            "Name a file that should not change, and hear about it when it does.",
            more="ENDPOINT.md#files-you-watch",
        ),
        Feature(
            "Exchanged bank addresses",
            "Some malware swaps the account you copied for a thief's. The app warns you before you "
            "pay. For Windows; switch it on in the settings.",
            more="APP.md#what-it-does",
            since=V2,
        ),
        Feature(
            "Messages that reach you",
            "On your screen, by mail, in Slack or to your own program. You choose, and you can "
            "send a test.",
            ("notify", "service test-message"),
            "service test-message",
            "NOTIFY.md",
        ),
        Feature(
            "Test your protection",
            "Plays harmless attacks on your PC and measures how fast Prohori notices.",
            ("drill pc",),
            "drill pc",
            "ENDPOINT.md#try-it-yourself",
        ),
        Feature(
            "Linux and Mac, too",
            "Prohori watches there, too. On a Mac it tells you what it sees and can stop little. "
            "The first steps need a terminal.",
            more="ENDPOINT.md#linux",
        ),
    ),
    "home",
    "The app's first page: three things need your attention, and buttons to check a link or a file",
)

CONTROL = Group(
    "control",
    "You stay in charge",
    "At first Prohori only tells you what it sees. You decide how far it may go, and you can take "
    "back what it did.",
    "tune-variant",
    (
        Feature(
            "Three levels",
            "Watch only, Ask me, or Protect by itself. Change it whenever you like, or write exact "
            "rules of your own.",
            (
                "policy init",
                "policy show",
                "policy validate",
                "policy explain",
                "policy reload",
            ),
            "policy show",
            "ENDPOINT.md#ready-made-policies",
        ),
        Feature(
            "It asks before it acts",
            "A question in plain words, with the reason and two buttons: Do it, or Leave it alone.",
            ("respond waiting", "respond approve", "respond decline"),
            "respond waiting",
            "ENDPOINT.md#answering-a-question",
        ),
        Feature(
            "Take it back",
            "Every action is listed with a way back. Only ending a program cannot be undone, so "
            "Prohori freezes it instead.",
            (
                "respond list",
                "respond undo",
                "respond release",
                "respond recovery-script",
                "respond reset-limit",
            ),
            "respond list",
            "ENDPOINT.md#the-response-engine",
        ),
        Feature(
            "The whole story",
            "What happened, how sure Prohori is, what to do now, and everything the program "
            "touched, on one page.",
            ("story list", "story show"),
            "story list",
            "ENDPOINT.md#one-story",
        ),
        Feature(
            "Your week in five lines",
            "Once a week, a few sentences: what was watched, what was found, what waits for you.",
            ("summary",),
            "summary",
            "ENDPOINT.md#your-week-in-five-lines",
        ),
        Feature(
            "A log nobody can bend",
            "What Prohori saw and did is written down so that a changed or missing line shows.",
            ("audit show", "audit verify"),
            "audit verify",
            "ENDPOINT.md#the-audit-log",
        ),
    ),
    "pc",
    "The app asks: may it cut this PC off the network? The buttons are Do it and Leave it alone",
)

HELP = Group(
    "help",
    "Help when it happened",
    "Calm steps, the most urgent first, in English and Bangla.",
    "lifebuoy",
    (
        Feature(
            "I think I've been hacked",
            "Say what happened: a caller, a locked file, a stolen account, a lost laptop. You get "
            "steps that fit, and whom to call in Bangladesh.",
            ("help-me",),
            "help-me",
            "ENDPOINT.md#i-think-ive-been-hacked",
        ),
        Feature(
            "Has my PC been hacked?",
            "Looks back over the last 30 days for signs of an attack, and tells you what it found.",
            ("check-pc",),
            "check-pc",
            "ENDPOINT.md#has-my-pc-been-hacked",
        ),
        Feature(
            "Undo everything",
            "If something stopped working and Prohori may be the cause, one button takes back all "
            "it did. A script does the same without Prohori.",
            type="respond release --all",
            more="ENDPOINT.md#recovery",
        ),
    ),
    "help",
    "The app's help page: six situations to choose from, each in English and Bangla",
)

AI = Group(
    "ai",
    "Keep AI helpers in check",
    "AI helpers such as Claude Code, Cursor, Gemini CLI, Codex CLI and Cline can run commands on "
    "your PC. Once you connect one, Prohori reads each command first.",
    "robot-outline",
    (
        Feature(
            "Asks before harm is done",
            "Deleting much, sending keys out, or switching off protection is refused or put to you "
            "as a question. Ordinary work goes on.",
            (
                "guard hook-config",
                "guard check",
                "guard exec",
                "guard shell",
                "guard rm",
                "guard status",
                "guard resume",
            ),
            "guard hook-config",
            "ENDPOINT.md#ai-agent-guard",
        ),
        Feature(
            "Deleted files come back",
            "What a helper deletes in large amounts is set aside first, and goes back with one "
            "click.",
            ("guard staged", "guard restore", "guard purge"),
            "guard staged",
            "ENDPOINT.md#deletes-you-can-take-back",
        ),
        Feature(
            "Take back a whole session",
            "See step by step what a helper did, and undo all of it without losing your own later "
            "work.",
            (
                "agents sessions",
                "agents session",
                "agents rollback",
                "guard rollback",
                "guard snapshots",
                "guard show",
            ),
            "agents sessions",
            "ENDPOINT.md#rolling-a-session-back",
        ),
        Feature(
            "Risky settings",
            "Finds the helpers on your PC, says which of their settings are risky, and changes "
            "them if you like.",
            ("agents check", "agents fix"),
            "agents check",
            "ENDPOINT.md#ai-setup-checkup",
        ),
        Feature(
            "Hidden orders",
            "Web pages and documents can hold orders meant for an AI. Prohori finds many of them, "
            "and notices when a helper's own files were changed.",
            ("scan", "guard integrity"),
            "scan README.md",
            "ENDPOINT.md#content-from-outside",
        ),
        Feature(
            "Whom helpers talk to",
            "Lists the sites their commands reached, and can limit them to those you allow.",
            ("guard destinations",),
            "guard destinations",
            "ENDPOINT.md#network-destinations",
        ),
        Feature(
            "Added tools (MCP)",
            "Stands between a helper and its extra tools, notices when a tool changes, and keeps "
            "your keys from leaving through one.",
            ("mcp wrap", "mcp pins", "mcp approve", "mcp seal"),
            "mcp pins",
            "ENDPOINT.md#mcp-servers",
        ),
        Feature(
            "Test the guard",
            "Plays harmful commands to the guard and shows which it stops. None of them is run.",
            ("drill agents",),
            "drill agents",
            "AGENT_BENCHMARK.md",
        ),
    ),
)

LOGS = Group(
    "logs",
    "Find attacks in log files",
    "Your website, server or cloud account writes down what happens. Drop that file on Prohori and "
    "read whether somebody broke in.",
    "file-search-outline",
    (
        Feature(
            "Check a log",
            "One step from a log file to a list of attacks, the most serious first, each with what "
            "to do now.",
            ("triage", "detect", "incidents", "parse"),
            "triage access.log -o result",
            "INCIDENTS.md",
        ),
        Feature(
            "Reads what you have",
            "Linux, web servers, Windows, Sysmon, Suricata, Zeek, AWS, Azure, Google Cloud, "
            "Microsoft Entra ID, and your own format.",
            more="PARSERS.md",
        ),
        Feature(
            "Reports to hand on",
            "As a web page, PDF, text or table. Names and addresses can be made unreadable first.",
            ("report",),
            "report incident.json -f html -o report.html",
            "REPORTS.md",
        ),
        Feature(
            "Rules you can read",
            "RULES rules, each tested and explained. Add your own, or bring rules in the Sigma "
            "format.",
            ("rules list", "rules validate", "rules test", "rules import-sigma"),
            "rules list",
            "RULES.md",
        ),
        Feature(
            "Explained by an assistant",
            "Ask about an incident or about security. It works with a language model of your "
            "choice, or without one from Prohori's own notes.",
            ("explain", "ask"),
            'ask "What is password spraying?"',
            "LLM_ANALYST.md",
        ),
        Feature(
            "Finds the unusual",
            "Learned models point at behaviour that no rule describes. How good they are is "
            "measured and published.",
            ("score",),
            more="ANOMALY.md",
        ),
        Feature(
            "Several PCs, one report",
            "Each PC packs what it saw into a sealed file. One person reads them all together.",
            ("team new-key", "team collect", "team report", "team word"),
            "team report pc-one.bundle pc-two.bundle",
            "TEAM.md",
        ),
        Feature(
            "Live, with dashboards",
            "For servers: read logs as they grow, keep the results in a database, and see them on "
            "dashboards.",
            (
                "pipeline replay",
                "pipeline tail",
                "pipeline run",
                "pipeline up",
                "pipeline down",
                "pipeline status",
                "pipeline digest",
                "pipeline check-recall",
                "pipeline load-labels",
                "pipeline load-results",
                "pipeline refresh-enrichment",
            ),
            "pipeline status",
            "PIPELINE.md",
        ),
    ),
)

LEARN = Group(
    "learn",
    "Learn by doing",
    "Short exercises on made-up data. Nothing can break, and nothing is sent anywhere.",
    "school-outline",
    (
        Feature(
            "LABS short labs",
            "From a guessed password to a false mail and ransomware. Each has hints, points and an "
            "explanation.",
            ("learn list", "learn start", "learn answer", "learn hint", "learn reset"),
            "learn list",
            "LEARN.md",
            V2,
        ),
        Feature(
            "The demo",
            "Plays three made-up attacks and shows what Prohori finds. It takes some seconds.",
            ("demo",),
            "demo",
            "/demo/",
        ),
        Feature(
            "Make your own attack",
            "Writes logs with a made-up attack hidden in ordinary traffic, to practise on or to "
            "test rules.",
            ("simulate",),
            "simulate account-takeover --out practice",
            "SIMULATOR.md",
        ),
    ),
    "learn",
    "The app's list of labs, with a level and the minutes for each",
)

TOOLS = Group(
    "tools",
    "Where you already are",
    "In a window, in the browser, in your editor or in a terminal: it is the same Prohori.",
    "application-outline",
    (
        Feature(
            "The app",
            "A window with everything on this page that a person needs. No terminal, no Python. "
            "For Windows, Mac and Linux.",
            more="APP.md",
            since=V2,
        ),
        Feature(
            "Beside the clock",
            "Prohori starts with Windows and stays beside the clock, so you see that it is there. "
            "The protection goes on even without it.",
            more="APP.md",
            since=V2,
        ),
        Feature(
            "Widgets for your desktop",
            "Small windows that say how your PC stands, check a link or a message, show what "
            "happened and lead you to help. For Windows.",
            more="APP.md",
            since=V2,
        ),
        Feature(
            "In Chrome, Edge and Firefox",
            "Mark a link or an address, click it with the right button, and choose Check with "
            "Prohori.",
            more="EXTENSIONS.md#browsers",
            since=V2,
        ),
        Feature(
            "In VS Code",
            "Open a log and click the shield. What looks like an attack is marked and explained.",
            more="EXTENSIONS.md#vs-code",
            since=V2,
        ),
        Feature(
            "In the terminal",
            "Every feature as a command, on Windows, Mac and Linux.",
            ("version",),
            "--help",
            "CLI.md",
        ),
        Feature(
            "As pages in your browser",
            "Shows incidents, rules and this PC as pages. Only you, on your own PC, can see them.",
            ("ui",),
            "ui",
            "UI.md",
            V2,
        ),
        Feature(
            "In a GitHub workflow",
            "Checks log files in your project and stops the job when something serious is in them.",
            more="GITHUB_ACTION.md",
            since=V2,
        ),
        Feature(
            "In your own Python program",
            "Six functions, a guide whose examples are tested, and a notebook.",
            more="LIBRARY.md",
            since=V2,
        ),
    ),
)

GROUPS: tuple[Group, ...] = (CHECK, WATCH, CONTROL, HELP, AI, LOGS, LEARN, TOOLS)
#: Commands that no feature names, and why.
INSIDE: dict[str, str] = {}
