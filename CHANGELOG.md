# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-29

The finished product. Prohori has a window, installers, extensions, labs and a library, all on top of what 1.x built. Nothing of 1.x was taken away: commands, options, rules and files stay as they are.

### Highlights

- **The app:** no terminal, no Python. It says how your PC stands, checks what you are about to open, turns on the protection with one button, asks before it acts, and takes everything back.
- **In your browser and in VS Code:** click a link with the right button and read whether it is dangerous; open a log and see what looks like an attack.
- **Learn it:** 16 short labs on made-up data.
- **For developers:** six Python functions and a GitHub Action.
- **A last review** of everything new by readers who had not written it.

### Added

- **The app beside the clock, starting with Windows, and four widgets** (ADR-0213, [docs/APP.md](docs/APP.md)): how the PC stands, a check for links and messages, what happened, and quick help. All of it is a choice in the app, Windows only.
- **The copies of your folders come back with a button.** Until now that needed an administrator's terminal.
- **The app deletes what you made in it:** checked logs with their reports, answers, connections of browsers, and the protection with its records.
- **A page for the extensions** in the app, a button that leads back, and a look with pictures and less text.
- **`prohori ui`: your incidents in the browser** (ADR-0191, [docs/UI.md](docs/UI.md)). A list you can search, every incident with what happened, how sure Prohori is and what to do now in
  everyday words before the full report, the alerts, and the built-in rules. It reads a folder of `triage` or `demo` or the DuckDB file of the pipeline, on this PC only, and can change nothing. Needs the new
  `ui` extra.
- **This PC, in the same pages:** whether Prohori watches it, what waits for your answer, each story with all it reached, every action with the command that takes it back, the last checkup, and whether the audit log is whole.
  The pages only ask the service; other computers never see them.
- **A lookup API for programs on the same PC** (ADR-0192, [docs/UI.md](docs/UI.md#the-lookup-api)), made for the browser extension and the desktop app of 2.0.0: what is known about an address, and the incidents it is
  part of. It needs a token; a browser gets one by typing six digits from the page **Connect**. Offline unless started with `prohori ui --online`; websites and other computers get no answer.

- **`prohori learn`: 16 short labs** (ADR-0194, [docs/LEARN.md](docs/LEARN.md)) teach to read security events on made-up data, from password guessing to ransomware, a false mail and a text with hidden orders for an AI.
  Stories, hints, points and explanations, in the terminal and in `prohori ui`; the progress stays on the PC.

- **The desktop app, first part** (ADR-0195, [docs/APP.md](docs/APP.md)): `prohori-desktop` shows Prohori in a window. Drop a log file on it and read what is suspicious; the reports are kept in your documents. It can tell you about new
  versions, if you want that. New extra `app`.
- **The app acts, if you say so** (ADR-0198): answer Prohori's questions, take back what it did, let it make a fix, and choose the level of protection, each after a page that says what will happen and what can go wrong.
- **Everything else in the app, too** (ADR-0202): 65 tools for checking, protecting, AI agents, explanations, messages and several PCs, each a question in everyday words. A test keeps every command in the app, or says why it is not.
- **The app has a window of its own on every system** and needs no browser: the Linux build carries Qt's web view, and the installer for Windows offers to get Edge WebView2 where it is missing.
- **Turn on protection** (ADR-0201): the installer for Windows brings the background service along, and one button in the app switches it on, pauses it or takes it off again, and sets up Sysmon.
- **Prohori as a Python library** (ADR-0209, [docs/LIBRARY.md](docs/LIBRARY.md)): `prohori.check_log(path)` and five other functions that keep their meaning until the next major version, a guide whose examples are tests, and a notebook.
- **Prohori in a GitHub workflow** (ADR-0209, [docs/GITHUB_ACTION.md](docs/GITHUB_ACTION.md)): `uses: UtshaBasak/Prohori@...` checks log files and stops the job when something serious is in them.
- **A website** (ADR-0208, ADR-0211), <https://utshabasak.github.io/Prohori/>: what you need in one click, every feature in everyday words with a field to find one, a guide for people who do not study computers, a recorded demo with an incident to explore, and all documents with a search. It loads nothing from elsewhere.
- **Prohori in the browser** (ADR-0207, [docs/EXTENSIONS.md](docs/EXTENSIONS.md)): mark an address or a link, right-click, **Check with Prohori**, and read whether it is dangerous and what to do. For Chrome, Edge and Firefox. It talks to Prohori on your own computer and to nobody else.
- **The lookup API answers about links** (`POST /api/v1/link`), as `prohori url check` does.
- **Prohori in VS Code** (ADR-0206, [docs/EXTENSIONS.md](docs/EXTENSIONS.md)): open a log, click the shield, and what looks like an attack is marked and explained; point at an address and read what is known about it. It runs Prohori on your PC and sends nothing.
- **Ready for winget, Scoop and Homebrew** (ADR-0205, [docs/APP.md](docs/APP.md#with-a-package-manager)): one command installs the app and `prohori`, from the first release that has installers.
- **A service without its rules does not start any more.** Before, a damaged installation ran, found nothing and looked healthy.
- **Update protection** (ADR-0204): the app says when the service is older than itself and replaces it with one button, or with `prohori service update`; a new version that does not answer is taken back. On its first start the app asks once whether
  to tell you about new versions.
- **Help in the pages and the app:** what to do when you think you were hacked, step by step, in English and Bangla; a look at the PC for signs of an attack with one button; "Undo everything"; the last seven days in short; and the words of the pages
  explained.
- **Your files and AI agents in the app** (ADR-0199): put back what an agent deleted, let Prohori change a risky setting, and take back a whole session, each after a list of what will happen.
- **The app's home page says how the PC stands,** closes the doors to the network with one button, and can warn when a bank or crypto address you copied is exchanged by another program (ADR-0200, Windows, off until switched on).
- **Programs that need no Python** (ADR-0196): the app, `prohori` and `prohori-shell` are built for Windows, Macs and Linux, and every build is tried on its own system.
- **Installers** (ADR-0197, [docs/APP.md](docs/APP.md#install-it)): one for Windows, which puts the app where only administrators can change it (ADR-0210), a disk image for Macs, an AppImage for Linux, and portable archives. Each is installed, started and removed on GitHub before it is kept.

### Changed

- **GitGuardian is switched off for now:** its free requests were used up. Its workflow stays in the repository. gitleaks looks for secrets in every pull request and before every commit, as before.
- The documents name every way Prohori uses the network, and two findings of the package check that were missing.

### Fixed

- **Turning on the protection waits up to 90 seconds for its first answer,** not 30: at its start it asks Windows for the rules of the firewall, and a busy PC has taken longer for that.
- **Found while the owner tried the app before the release** (ADR-0213): after a fix the checkup went on showing what was so before, and nothing said that it needs a restart; the three levels could not be chosen after a fresh installation; the app
  sent people to a terminal for what it has a page for; another build of the same version was not offered as an update of the protection; its list of phishing sites could not be fetched.
- **The app and the pages show the time of your PC,** not UTC.
- **"Test the guard for AI agents" worked only once** while the service runs: it kept the record of the made-up MCP server, and took the next drill for tampering.
- **At the level `protect` an honest program could be frozen because it reports at regular times** (ADR-0214), as backups and monitoring do. Prohori asks about that now, and about several signs together if honest programs give each of them.
- **The same alert about the same program is counted and shown once an hour** (ADR-0215), and a question about it opens one window. Every one is still written down and answered. Files deleted in the temporary folder no longer count as documents.
- **Taking back a fix that shows after a restart is no alert any more.**
- **Found by the review before 2.0.0** (ADR-0212), all in parts that were in no release yet: the app wrote itself into the hook of an AI agent, which then was refused every call; it judged files by a changed name, so that a script with a Bangla or a long name passed; the
  browser extension checked the text of a link and not where it leads; "Undo everything" missed old actions behind 200 newer ones; a closed app left copies of what it was checking; two updates of the service at once could delete each other's files; and a removal
  without questions left the service running.
- **The GitHub Action** keeps the reports of each use apart, and one log it cannot read no longer hides what the others hold.
- **A new program that got the number of one that had ended was taken for the old one.** Windows gives such numbers out again within seconds, and the library that lists programs did not look. So a new program could be missed, and one of an
  AI agent's programs could run on when the others were frozen.
- **Prohori waits when Windows holds a file for a moment.** Saving settings, taking back a fix, renewing false documents and storing lists could fail with "Access is denied" while a scanner looked at the file.
- **A false name in front of another site was missed when a letter was exchanged, too.** `paypa1.com.secure-login.example` (the digit 1 for the letter l) was only called "not encrypted". Now it is reported high, as
  `paypal.com.secure-login.example` was: by `prohori url check`, `url message`, `mail check`, the guard for AI agents, the app and the browser extension. The same goes for a disguised name anywhere else, such as `paypa1-login.example`, and for a
  whole known site in front of a name that is known, too.

## [1.12.0] - 2026-12-26

Proof. Every rule says how it was tested, everything was tried once more the way a user installs it, and the code written since 1.5.0 was reviewed for security holes.

### Highlights

- **Security fixes: please update.** Three rounds of review found more than 100 holes and faults in the guard for AI agents, the MCP proxy, the service, the audit log and the checks of files and mails. They are repaired, with tests (ADR-0189).
  The worst: a program of any user could stop the Windows service, and undoing an agent's work could write through a link into another folder. **Afterwards print
  `prohori guard hook-config` again and wrap your MCP servers again:** the commands changed.
- **`protect` could stop the whole PC.** It froze Sysmon, which every starting program on Windows waits for. Now every freeze is tried out and taken back when the PC stands still, Windows' own programs are left alone,
  and what honest programs do as well is asked about (ADR-0190). Every version with the level `protect` and Sysmon has this fault.
- **The service no longer grows in memory.** Every version since 1.3.0 kept each event it had seen, on a busy PC more than 100 MB a day.
- **How each rule was tested** stands in [a table](docs/RULES.md#how-each-rule-was-tested), with the rules that have examples only (ADR-0186).
- **Tried as a user gets it** (ADR-0188): every command on Windows, Linux and Macs, with a service, in the Docker image, after an update and after a removal. [The results](docs/AS_INSTALLED.md) are made from those runs.

No new detection rules; it stays at 158. To get the fixes of the service on Windows, take it out and install the new build: `prohori service uninstall`, then `prohori service install`. The data stay.

### Added

- **How each rule was tested** (ADR-0186): [a table](docs/RULES.md#how-each-rule-was-tested) says for each of the 158 rules whether it was scored on simulated attacks, measured in a live drill, raised in a live test, or has
  examples only, and why. The README shows the same for each threat. A test keeps both complete.
- **Three more simulated attacks:** a scraper, a campaign that locks accounts, and somebody who counts through other people's orders. The slow, spread-out versions get past two of the three rules; the results say so.
- **`prohori detect --asn`** fills `source.asn`, the network an address belongs to, from a GeoLite2 file on your computer, so that rules of your own can count by it.
- **Stories name devices** that were plugged in shortly before or meanwhile, and there is [an example](docs/examples/story.html) of the page.
- **Tried as a user gets it** (ADR-0188, [results](docs/AS_INSTALLED.md)): a workflow installs the published package, runs every command with and without extras, with a service and in the Docker image, updates 1.8.0 with its data, and looks
  for what a removal leaves behind.
- **Scenario files can check what was done,** not only what was decided: `expect.actions` has the response engine act on the made-up machine and take everything back.

### Changed

- The live drills on Windows were measured again over eight runs, now 29 of them.
- The evaluations of files, mails, hidden orders and stories were run again and gave the same results, as did the training and the tests of the learned models; what Sysmon costs was measured again. Not run again: the evaluation of the LLM analyst, which needs its provider.
- **A renamed program for remote access is recognised** (PRH-WIN-027, `prohori help-me`) by the names its maker wrote into it.
- **The guard keeps a copy of what Prohori's folder commands would replace** (`triage`, `demo`, `simulate`, `team report`, `rules import-sigma`) and refuses them a protected folder.

### Security

- **The guard for AI agents reads more lines as the shells do.** It follows `cd` into shells inside shells, reads
  quoted and glued spellings in bash, cmd, PowerShell and Python that it took for something harmless before, and asks
  about a line that names more than it reads. An agent file of 1 MB or more is reported instead of read in part.
- **The guard could be kept busy until the agent went on without it.** A patch with some ten thousand blanks in a file name, or a Cline edit made of separators, took it seconds, growing with the square of the length; agents
  wait 30 seconds. Both now take milliseconds. A command line with more than 2,000 commands is judged up to there, and you are asked about the rest. The same kind of slow pattern is gone from the story analyst, runbooks and the
  masking of mail addresses.
- **A security review of the code written since 1.5.0,** area by area (ADR-0189). What it found is fixed, each with a test:
  - the guard: nothing in the project folder stands in for the guard, git or a server any more; Claude Code's `Monitor` tool is checked; an alias in the same line hides nothing; a patch or command that cannot be read is refused;
    a record that fails never softens an answer. **Print `prohori guard hook-config` again**, and wrap MCP servers again: the commands changed;
  - the MCP proxy: answers are known by their id whatever its type, a list without end lets no tool change, and keys are found however deep they lie;
  - the service: files in users' folders are opened first and looked at by their handle, folders are held while a file is moved, a user can neither stop it nor blame another program nor keep root out;
  - checks of files, mails and links: what was not looked at is told, and one damaged or endless file no longer ends the check of the others.
- **The whole tree is frozen** although Windows refuses to tell a parent's path for a moment; it is looked at again until nothing new shows.
- **A second look at the service** (what the review had left out), each fault with a test:
  - a program of any user that held the audit log's files open could stop the Windows service and keep it from starting; a long story could do the same. Nothing of that kind ends it now: each part of
    the service fails by itself, is noted, and `prohori service status -f json` names it under `failures`. Windows also starts the service again after an error, not only after a crash;
  - whoever made hundreds of files, or took many entries away at once, could keep the service from telling that an agent's hook was removed or that something odd starts by itself;
  - `prohori audit verify` accepts no log any more that is not signed, or signed with another key, when it has the key;
  - watched files cannot be hidden behind many new ones, and a signed program that is replaced by another file has to show its signature again.
- **HTML reports no longer allow any inline style,** only their own, by its hash.

### Fixed

- **The guard could move or overwrite more of your files than the command would.** A staged delete of a link moved what
  it pointed to, filtered deletes and quoted names such as `app/[id]` took other files, and a rollback or restore could
  write through a folder that had become a link. Restores also keep a file's permissions on Linux and macOS.
- **The guard stops less honest work:** a commit message in a here-document or starting with `-m`, a project script
  named `format`, and writing to `/dev/tty`.
- An event Windows brings late no longer waits for the next one of its log. This is the likely reason why a find of Microsoft Defender was not told in two of some forty live runs.
- **A CloudTrail file with one closing bracket too many was read for ever.** Whole CloudTrail files are fuzzed in CI now, which is how it was found.
- `prohori pkg lock` looks at the address of each file in `uv.lock`, not only at the registry, and says when a requirements file names another one.
- **The service kept every event in memory** for as long as it ran, about 1.2 KB each: on a busy PC more than 100 MB a day, in every version since 1.3.0. It now keeps the last 100,000 names of events and nothing else.
- **On Windows, `service install` from a Git Bash with administrator rights deleted its own fresh copy** and left a service that could not start. New files now belong to the administrators, and the
  installer checks its copy before it creates the service.
- Installing the service from a prompt that already has administrator rights says why it failed, instead of naming an event log that holds nothing.
- **An agent that calls many tools at once lost entries of its session log** when the disk was slow: a hook waits up to five seconds for the others now, not one.
- `prohori ... | head` on Windows ended in a long error report when the other program stopped reading.
- **Under the level `protect` Prohori could freeze Sysmon, and with it the whole PC.** Sysmon looks up the names of the addresses others connect to, and the rule for made-up names (PRH-C2-003) took that for malware.
  Found by an hour of ordinary work on GitHub's machine, which stood still. Four things changed (ADR-0190): the rule leaves Sysmon out; in Windows' own folder only script hosts and administration tools can be held;
  after every freeze Prohori tries whether the PC still starts programs, and lets go at once if not; and a signed service, such as another antivirus, is only frozen after you said yes.
- **The name of a file or folder could run a command.** PowerShell takes the typographic quotes of a word processor for plain ones. `prohori checkup protect` of a folder with one in its name, or a staged delete of such a
  file, ran what stood behind it, the first with the rights of the system.
- **MCP:** one more argument switched the search for keys off, and allow-lists for paths and hosts could be passed with very many or deeply nested arguments. `prohori mcp wrap` keeps the rights of the settings file on Linux and macOS.
- **Files for `prohori team`** could hold the name of an account in findings and logs, or half of one with a blank in it.
- **Prohori could be turned against its owner at the level `protect`.** A file in an archive that was only named like a decoy had the program that unpacked it frozen, and a picture in a mail the mail program. Only decoys that were
  placed count now, signed programs are asked about first, and what a stranger can bring about has no hard answer any more.
- **The way back could fail.** Uninstalling left programs frozen, a damaged log made a block of the network permanent, a full disk or one stuck program stopped every undo, and `respond release --all` took away files that had been put back
  for you. None of that happens any more (ADR-0190).
- Undoing a fix of the checkup leaves a setting alone that somebody changed since.
- The package check reads every way to call pip through Python, versioned names and corepack.
- **Malware could not be held if it took the name of a part of Windows,** such as `svchost.exe`, wherever it lay. The name protects a program only where Windows keeps it.
- **Under the level `protect` a clean-up that deleted a hundred pictures** had every script above it frozen and cut off the network. Prohori asks now, also about a program that
  may read a browser's memory: ordinary work showed that honest programs do both. What leaves scrambled files behind is still held at once.
- **A script could slip past on Windows** when its PowerShell got the process number of one that Prohori had just used, and the script was told before the start. What Prohori takes for its own is judged again now when the
  number turns out to be somebody else's.
- **Windows reading its own sign-in store was a critical alert** (PRH-PROC-004): the rule looked for `WmiPrvSE.exe` in the wrong folder.
- **Four programs that asked the service on Windows something and never read the answer** made it deaf for every command, `prohori respond undo` too. They are hung up on after five seconds now,
  and a command that gets no answer says so after three minutes instead of waiting for ever.
- **A program started by the short name of its folder** (`RUNNER~1`), or from a drive that Windows tells by the name of its device, was never held: the alert wrote the name out, the list of running programs did not, and so it passed for another program.
- `prohori drill pc` says what to switch on when Windows does not write down which programs start.
- `prohori checkup protect` takes a folder written with `/` as well.
- `prohori audit verify` could speak of removed records when the service wrote one during the check. It looks again before it says so.
- `prohori guard exec` says that a program could not be started instead of ending with an error of Python.
- On a Mac, another user who asks the service gets the clear answer every time, not now and then "Socket is not connected".
- On a Mac, `service uninstall --remove-data` also removes the service's log file and its empty folder in `/var/run`.
- **A limit for processor time was measured from the beginning again** whenever Windows left the program out of one reading. In one of nine live runs it was told after 141 instead of 16 seconds; this is the likely cause.

## [1.11.0] - 2026-12-25

Agents, Linux and Macs. AI coding agents and the MCP servers they use are held closer; Linux gets most of what Windows has; and a Mac gets a small service of its own.

### Highlights

- **Your AI agents** (ADR-0174 to ADR-0178): hidden orders are recognised by what they do, MCP servers are sealed by the service, packages of Rust and Go are checked as well, `prohori agents fix` repairs more of an
  agent's settings, and `prohori drill agents` tries every way in. On a new held-out set the guard stops 31 of 60 attacks (before 20) and refuses no ordinary work.
- **Linux** (ADR-0179 to ADR-0183): the service sees what starts by itself, keys, accounts, changed documents, and which program connects to whom. It can switch entries off, cut one program off the network, and
  notices ransomware. `prohori check-pc` and `prohori help-me` answer there too.
- **Macs** (ADR-0185): a small service watches program starts, sign-ins and what starts by itself, once you allow it in System Settings. It tells more than it can stop.
- **One report for a mixed office** (ADR-0184): `prohori team` reads Windows, Linux and Macs together.

3 new detection rules, 158 in all; the new ones are experimental. On Linux, install the service again to get everything: `sudo /opt/prohori/bin/prohori service uninstall`, then `service install`. The
data stay.

### Added

- **`prohori agents fix` can do more** (ADR-0175): have an agent ask again, take entries that allow anything out of an allow-list, keep other users from changing agent files, and pin a server from a git
  repository to a commit. Now also in JSON with comments, TOML and YAML: only the one value changes, comments stay. Each fix can be undone.
- **npm and pip install with care** (ADR-0175): `prohori agents check` tells when a package may run its own scripts or a version of today is taken, and `agents fix` sets it.
- **Rust and Go packages** (ADR-0174): `prohori pkg check -e crates` and `-e go`, `Cargo.lock` and `go.sum` in `pkg lock`, both in the list of malicious packages, and the guard reads `cargo add` and
  `go get`.
- **Who published the newest version** (ADR-0174): with `--online` Prohori tells when it came from somebody new, or was put up by hand after versions that were built in public, as after a stolen account.
- **`prohori drill agents` tests every way in** (ADR-0176): the hooks of Cursor, Gemini CLI, Codex CLI and Cline as well, the guarded shell, and the MCP proxy with a made-up server.
- **The guard knows Linux and macOS better** (ADR-0176): stopping what protects there, opening the firewall, planned jobs and services that start by themselves, and, on every system, files that run when
  you sign in or open a terminal. Held-out attacks stopped: 30 of 54 (before 29), still no ordinary command refused.
- **MCP servers, held closer** (ADR-0177): the service keeps a fingerprint of what you approved, so that no program of yours can change it unnoticed; prompts, resources and errors are read for hidden
  orders like results; and a server ends with its proxy, also when the proxy is killed.
- **Hidden orders are recognised by what they do** (ADR-0178): setting rules aside (in eighteen languages), keeping the user in the dark, or wanting keys moved, instead of a list of known sentences. Look-alike
  letters, spaced-out or encoded text are undone first.
- **The guard follows names within a line and knows more ways that keys leave** (ADR-0178): variables, aliases, scripts written and run at once; printed sign-ins and environments, cloud copies, tunnels,
  databases, containers. On a new held-out set it stops 31 of 60 attacks, before it was 20; ordinary work is asked about nearly as often as before (16 of 198 calls, before 15).
- **What starts by itself on Linux** (ADR-0179): the service compares units, timers, cron, start-up files, preloaded libraries, keys and accounts to sign in with every half hour, and tells what is new and odd.
  `prohori startup` lists it, switches one line or unit off and puts it back exactly. Two new rules, PRH-LNX-010 and PRH-LNX-011.
- **Decoys and the ransomware shield on Linux** (ADR-0180): the kernel tells which program changes, renames or deletes documents. `prohori decoys` works there, and a program that makes documents unreadable is
  noticed also when it writes over them in place.
- **`prohori check-pc` and `prohori help-me` on Linux** (ADR-0181): the journal, what starts by itself, keys, accounts and libraries, in English and Bangla; and steps that fit a Linux PC, from public pages of
  Ubuntu, Debian and Red Hat.
- **Connections by program on Linux** (ADR-0182): the kernel tells which program connects to whom, and `systemd-resolved` by which name. The rules about sweeps, regular visits, floods, blocklists and programs that
  wait for calls work there too.
- **Block the network for one program on Linux** (ADR-0183): the program gets a group of its own, whose traffic the firewall drops; also when it is started again. Undone like every action.
- **Team files from Linux and Macs** (ADR-0184): `prohori team collect` reads their sign-ins and uses of `sudo`, so that one report covers all PCs of a small office.
- **A small service for Macs** (ADR-0185, macOS 13 and later): program starts, sign-ins, `sudo` and what XProtect finds, live through Apple's `eslogger` once you allow it; what starts by itself compared every
  half hour; the checkup every day. New rule PRH-MAC-001. It can freeze a program and put a file aside.

### Fixed

- **On Windows a command that was started without any input could wait for ever** for a password or an answer, such as `prohori password check` in a script. It says so now, or goes on without.
- **A program could escape being frozen with its tree** when the system refused one fact about it, such as its command line: it was missing from the list altogether. Now only that fact is.
- **Fedora: updates that are only fetched no longer count as automatic updates.** That is what Fedora's own settings do; `prohori checkup` says so now, and names today's timers.
- **On Linux and macOS a settings file that only you may read could be read by others** after Prohori had written it. It keeps its rights now.

## [1.10.0] - 2026-12-25

Seeing more. Prohori now hears what Windows itself writes down about Defender's finds, new accounts, the keyboard and the Run window; it knows where programs go and who waits for calls; and it
answers questions before something happens: may I open this file, is this mail real, which of my programs has a hole that attackers use?

### Highlights

- **Before you open something** (ADR-0170, ADR-0171): `prohori file check` looks into archives, disk images, documents and pages, `prohori mail check` into saved mails. Nothing is opened.
- **Weak spots** (ADR-0172, ADR-0173): `prohori outdated` tells which programs have a hole that is used in real attacks now, `prohori password check` whether a password is known from a leak, and
  `prohori secrets scan` which files hold keys in the open.
- **Who follows the keyboard** (ADR-0166): Windows itself reports it. Prohori sees who, never what is typed.
- **Where programs go** (ADR-0167, ADR-0168): blocklists for live connections, names a machine made up, `prohori connections`, and programs that begin to wait for calls.
- **The way in** (ADR-0162 to ADR-0165, ADR-0169): commands a false "I am not a robot" page had you paste, first starts of remote-access programs, sticks and disk images, libraries put under honest
  programs, filtered and encrypted names, and the doors of your router.
- **Ransomware that renames** (ADR-0165) is noticed from the drive's own journal.

19 new detection rules, 155 in all; the new ones are experimental, and how often they speak falsely in daily use is not known yet. Whoever uses Sysmon runs `prohori service sysmon --install` once more
for the new settings.

### Added

- **More of Windows' own logs** (ADR-0162), with five new rules: Microsoft Defender found malware (PRH-WIN-024), Remote Desktop was switched on
  (PRH-WIN-025), a new account (PRH-WIN-026), the first start of a program for remote access (PRH-WIN-027), and a command that a false "I am not a robot"
  page had you put into the Run window (PRH-WIN-028).
- PowerShell 7's own log is read like that of Windows PowerShell, so all rules for scripts see both.
- **Libraries put under honest programs** (PRH-INJ-002) and **programs that may read your browser's memory** (PRH-SPY-006), both with Sysmon (ADR-0164). Run
  `prohori service sysmon --install` once more for the new settings.
- **Programs on sticks and disk images** (ADR-0165): PRH-SPREAD-006 when an unsigned one is started from there, PRH-SPREAD-007 when an unsigned one puts programs onto a stick.
- **Documents that get strange endings** (ADR-0165): PRH-RANSOM-007 (critical) when a dozen were made unreadable in place and renamed, which no count of deletions sees.
- **Who follows the keyboard** (ADR-0166): PRH-SPY-007 when a program nobody vouches for asks Windows for the keys typed in other programs. Prohori sees who, never what.
- **The downloaded blocklists judge live connections and names** (ADR-0167): PRH-C2-005 for a program nobody vouches for, PRH-C2-006 for others, mostly your browser. PRH-C2-007 when a program
  nobody vouches for looks up names that a machine made up.
- **`prohori connections`** (ADR-0168): who talks to whom, by program, with signature and blocklists. PRH-NET-004 when a program nobody vouches for begins to wait for calls.
- **More of the local network** (ADR-0168): a Wi-Fi without a password (PRH-LAN-004), an added certificate authority that is gone (PRH-LAN-005), the name of the program that added one, and a
  computer that floods a service of this PC (PRH-SPREAD-008). 154 rules in all.
- **Names, encrypted and filtered** (ADR-0169): `prohori checkup fix encrypted-dns` has Windows 11 ask Quad9, which answers nothing for names of malware and false sites. With an exact undo.
- **`prohori router`** (ADR-0169): which doors your router holds open for the internet, and to which device each leads.
- **`prohori file check`** (ADR-0170): may I open this file? Looks into archives, disk images, Office files, PDF, OneNote, web pages and shortcuts without opening them.
- **`prohori mail check`** (ADR-0171): is this mail what it seems? Its real origin, what your mail service noted, its links, its words, and what is in its attachments.
- **`prohori secrets scan`** (ADR-0171): which files hold keys or passwords in the open. It says where and what, never the value.
- **`prohori outdated`** (ADR-0172): which installed programs have a hole that attackers use now, or get no updates any more, and how to update them. Nothing about the PC is sent.
- **`prohori password check`** (ADR-0173): is a password weak, or known from a leak? It never leaves the PC; five characters of its fingerprint are asked about, and only with `--online`.
- **Files you watch** (ADR-0173): name files and folders under `watch` in the policy, and PRH-FILE-001 tells when anything in them changes.
- **`prohori check-pc` reads four more logs** (ADR-0163): PowerShell, Task Scheduler, WMI and Remote Desktop. It tells of scripts that hide or fetch something, tasks that
  lived for minutes only, commands bound to an event of Windows, and sessions from another machine.

### Fixed

- **A text made to be slow could hold up the guard for AI agents** for minutes, and an agent goes on when its guard does not answer. The search for keys now has an end for every pattern.
- **A mail with a line made for it could stop `prohori url message`** or keep it busy for minutes. Such lines are cut; an attachment behind one is still seen.
- **The checkup called encrypted names off although they were on,** on Windows builds that keep the setting elsewhere. It asks Windows itself now.
- **A program could not be cut off the network when Windows named it by a short path** (`C:\Users\LONGNA~1\...`). The service writes the full path out before any rule sees it, so lists of paths know it too.
- **An AI agent's process could run on although its tree was frozen,** when Windows left it out of the one list that was taken. The tree is listed again after freezing, and the undo knows those
  found late. Seen in one of about twenty live runs.

## [1.9.0] - 2026-12-25

Protection you do not have to write. Prohori tells you by itself what happened, three ready-made policies let it act without a line of YAML, and what it finds
starting by itself can be switched off and put back exactly. Ransomware is noticed earlier, and stopped with everything that belongs to it.

### Highlights

- **It tells you** (ADR-0154 to ADR-0156): a window on your screen, a message by webhook, Slack or mail if you want, and your week in five lines.
- **Three levels instead of a policy file** (ADR-0157): `prohori policy init --level watch`, `ask` or `protect`. `prohori policy show` says in plain words what is in force.
- **Switch off what starts by itself** (ADR-0159): `prohori startup disable` and `restore`, for sign-in entries, tasks, services and more.
- **Ransomware shield, second part** (ADR-0160, ADR-0161): changes in place, unreadable files in the place of documents, vanished shadow copies, false passwords as bait, and
  the whole process tree frozen at once.
- **Faster** (ADR-0153): most commands start in half the time, and logs are read about twice as fast.

4 new detection rules, 136 in all; the new ones are experimental. How often the level `protect` stops an honest program on an ordinary PC is not known yet: begin with
`watch`, look at `prohori summary` for some days, then go up.

### Added

- **Prohori tells you** (ADR-0154): a window on your screen, or a desktop notification on Linux, when it froze or blocked something, asks you, or
  raised a critical alert. One window at a time, at most six an hour, and none that asks for anything. `messages` in the policy changes or ends it.
- **The service sends messages** (ADR-0155) to a signed webhook, Slack or by mail, once an administrator [set it up](docs/NOTIFY.md#from-the-service-on-your-pc).
  `prohori service test-message` tries every way. New settings: `PROHORI_NOTIFY_CA_FILE` and `PROHORI_NOTIFY_LABEL`.
- **Your week in five lines** (ADR-0156): `prohori summary`, and once a week as a message: alerts, what Prohori did, what waits for you, and your settings.
- **Ready-made policies** (ADR-0157): `prohori policy init --level watch|ask|protect` puts one into force without writing anything, and `prohori policy show` tells a
  policy in plain words. `prohori drill pc` and `prohori service status` say under which level Prohori runs.
- **Switching off what starts by itself** (ADR-0159): `prohori startup disable ID` for sign-in entries, scheduled tasks, services, sign-in programs, programs put in front of
  others and libraries in every program, and `prohori startup restore ID` puts it back exactly. A policy can do the same. What belongs to Windows is refused.
- The service also compares `AppInit_DLLs`, WMI subscriptions and the administrators of the PC. PRH-WIN-023 (high): an account became an administrator.
- **Ransomware shield, second part** (ADR-0160): decoys with ordinary names, and Windows' own file auditing on them, so that a program that changes files in place is
  noticed too. The new action `suspend_process_tree` freezes the program with everything that belongs to it; the level `protect` uses it.
- **False passwords and keys** (`prohori decoys place`) where thieves look. Opening one is PRH-SPY-005 (high). `prohori decoys refresh` renews all decoys.
- **Unreadable files are noticed** (ADR-0161): PRH-RANSOM-005 (critical) when a program replaces documents by files as random as encrypted ones, and PRH-RANSOM-006
  (high) when all of Windows' shadow copies vanish, in whatever way.
- `prohori checkup protect FOLDER` adds a folder to those Windows itself keeps closed. The checkup says whether there is a backup, and which programs from open
  folders are let into the closed ones: 33 checks on Windows.
- The vault is tried after every run, and `prohori vault test` does it on request.
- **Limits for a guarded agent** (ADR-0158): `guard.budget` in the policy pauses a session after so many changing calls or tokens.
- **A second folder for the audit log's signed state** (`audit: {copy_to: ...}`), on another disk or synced; the daily check compares with it.
- `prohori service look-now` has the service take its regular looks at once.
- `prohori checkup` says whether containers and Linux on this PC (WSL, Docker Desktop) have limits for memory and processors.
- `prohori help-me` names a place to report to in Australia, Canada, India, Pakistan, Singapore, the United Kingdom and the United States, besides Bangladesh.

### Changed

- **Faster** (ADR-0153): a command loads only its own code, so `prohori --version` takes a fifth of the time and most others about half. The rules
  are asked only about events of a kind they can match, so `prohori incidents` reads logs about twice as fast as 1.8.0. The alerts are the same.
- `prohori explain` and `ask` read the rules once instead of again for every question.

### Fixed

- **PRH-EXEC-008 spoke at every start of PowerShell** when script block logging was on and PowerShell 7 installed: its own module holds a list of commands with `Invoke-Expression` and
  `Invoke-WebRequest` in one line. Found by the live tests with a policy that freezes; since 1.6.0.

## [1.8.0] - 2026-12-24

Together, tested, and on Linux. Prohori tells alerts that belong together as one story, shows with harmless drills that it works, can look at
several PCs without a server, and protects a Linux PC. When it asks before it acts, you can now answer. Two security holes are closed.

### Highlights

- **One story** (ADR-0139 to ADR-0141): `prohori story` says what happened, in order, with the programs, files and addresses behind it, as text or as a page
  to keep. Three different signs of an attack that belong together are one critical alert.
- **Drills** (ADR-0142, ADR-0143, ADR-0151): `prohori drill pc` plays harmless steps of an attack and shows how soon your PC alerts. How long 14 attacks
  took on GitHub's Windows machines is [measured](docs/ENDPOINT.md#measured-from-start-to-finish-live-drills).
- **Attacks on Prohori itself** are told (ADR-0144): the service ended, a log gone silent, events missed in a flood, a policy that lets more through.
- **Several PCs without a server** (ADR-0146): `prohori team` makes encrypted files that one laptop reads together.
- **Linux** (ADR-0147 to ADR-0151): the service with systemd, nine rules, freezing programs, blocking addresses, a checkup with 18 checks. **macOS** gets a
  checkup with 9 checks.
- **You can answer** (ADR-0152): under `mode: ask`, `prohori respond waiting`, `approve` and `decline`.

14 new detection rules, 132 in all; the new ones are experimental. Linux was tried on GitHub's Ubuntu machines only, and `prohori team` with made-up PCs.

### Added

- `prohori story` (ADR-0139): the service joins alerts that belong together and lists what the processes behind them touched.
- PRH-STORY-001 (ADR-0140): alerts of three different kinds that belong together are one critical alert, which a policy can answer.
- `prohori story show ID -f html|pdf` (ADR-0141): a story as a page to keep; `--summary` adds a paragraph by a model on this PC.
- `prohori drill pc` (ADR-0142): three harmless steps of an attack show whether, and how soon, the service on this PC alerts.
- A table of how soon Prohori alerts or stops harmless versions of 14 attacks, measured on GitHub's Windows runners (ADR-0143).
- Attacks on Prohori itself are alerted (ADR-0144): PRH-SELF-005 (ended while the PC ran on), PRH-SELF-002 (events missed in a flood),
  PRH-SELF-003 (a log fell silent) and PRH-SELF-004 (the policy lets more through).
- `prohori team` (ADR-0146): several PCs without a server. Each writes an encrypted, signed file with code words instead of names; one laptop
  finds incidents across them. The new `team` extra brings the encryption.
- Actions on Linux (ADR-0147): freezing programs, blocking addresses with nftables and putting files aside, each with its undo.
- Live events of Linux (ADR-0148): program starts from the kernel, sign-ins and `sudo` from the journal. Forged journal entries do not count.
- The service on Linux (ADR-0149): `sudo prohori service install` from an environment that belongs to root; systemd runs it, and only root and you
  may ask it.
- `prohori checkup` on Linux (18 checks) and macOS (9 checks), read-only (ADR-0150). The service on Linux runs it every day.
- Nine rules for Linux, PRH-LNX-001 to PRH-LNX-009: shells started by servers or tied to a network, scripts run straight from the internet, programs in
  hidden places, protection switched off, logs removed, new administrators, programs marked to run as root, and the password file read.
- `prohori drill pc` on Linux: three programs that only wait and look like steps of an attack (ADR-0151).

### Fixed

- **`mode: ask` can be answered** (ADR-0152): `prohori respond waiting`, `approve ID` and `decline ID`. Until now Prohori asked and nobody could reply.
  The AI-agent guard refuses these commands to an agent.
- `prohori respond reset-limit` lets Prohori act by itself again after it limited itself; before, there was no way back.
- Without the `endpoint` part, `prohori checkup` and the commands that ask the service crashed. They say now what to install, and the README installs it
  from the start.
- `prohori service start` says that the service runs only when it answers.
- `prohori policy reload` lets the service read its policy again without a restart.
- `prohori policy validate` warns when a playbook acts on processes but its rules never name one, and such an action is left out. The sample
  policy had this mistake.
- `prohori team` also shares the addresses, files and programs that `check-pc` finds, and `decoys` says plainly that it is for Windows only.
- What the documents claim is what exists: which rules are measured, which threats are only reported, which containers run.
- `prohori respond list` asks the running service. Until now it stopped with "Missing option --dir", although the documents said otherwise.
- **Security:** in PowerShell the guard let `curl` and `wget` send data and files without asking, since it took them for Windows' own command. PowerShell 7
  starts the real programs, so they are judged as both now.
- `prohori model scan` takes folders too, instead of "Permission denied".
- `decoys list`, `startup list`, `vault` and `story list` take `-f json` like all other commands; `--output json` still works.
- **Security:** taking back a quarantine followed links (since 1.3.0). A program of the user could swap a folder for a junction, and the
  undo, with administrator rights, then put the file where that program may not write. Nothing is moved through links now (ADR-0064).

## [1.7.0] - 2026-12-24

Spyware, the network, the start of the PC and what is plugged in. The Windows service now notices who reads your saved passwords, who uses
your camera, who stands between you and the internet, and what changes below Windows.

### Highlights

- **Password thieves** (ADR-0130, ADR-0131): `prohori credentials watch` has Windows record who reads your browsers' passwords and your key
  files, and `prohori credentials find` shows which of your own files hold a key in plain text.
- **Camera and microphone** (ADR-0132): `prohori senses` shows who used them, with an alert when a program nobody vouches for does.
- **The network around you** (ADR-0133, ADR-0134): alerts for a router that suddenly answers from other hardware, a false Wi-Fi and a new
  certificate authority; `prohori neighbours refuse` closes this PC to the other devices of the network.
- **Below Windows** (ADR-0135, ADR-0136): changes of the firmware, of the programs the PC starts from and of the drivers.
- **What is plugged in** (ADR-0137): a policy can lock the screen when a keyboard this PC has never seen appears.
- **After sleep** (ADR-0138): the checkup tells whether Windows asks for the sign-in, its 31st protection.

17 new detection rules, 118 in all. The new ones are experimental. A new keyboard or card, a false Wi-Fi and an update of the firmware were
tried with made-up data only, not with real devices. What is on the PC when the new service looks for the first time counts as known.

**To update the service:** update the command line, run `prohori service uninstall` (your policy, audit log and quarantine are kept), then
install the new build as [described](docs/ENDPOINT.md#installing-it-on-your-pc). Sysmon's configuration is the same as in 1.6.0. If you come
from an older version, run `prohori service sysmon --install` again too, and read the security fix of 1.6.0 below.

### Added

- `prohori credentials watch` (ADR-0130): Windows records who reads your saved passwords, sign-ins and key files. PRH-SPY-001 alerts
  when a program other than the browser reads its passwords, PRH-SPY-002 when a program from an open folder reads your keys.
- `prohori credentials find DIR` (ADR-0131): tells which files hold a key in plain text, and whether Git keeps them; never the key.
- `prohori senses` (ADR-0132): who used your camera and microphone. PRH-SPY-003 alerts when a program nobody vouches for does,
  PRH-SPY-004 once for each other program.
- The network around the PC (ADR-0133): PRH-LAN-001 (your router answers from other hardware), PRH-LAN-002 (a known Wi-Fi with less
  protection) and PRH-LAN-003 (a certificate authority was added).
- `prohori neighbours refuse` (ADR-0134): one undoable firewall rule that refuses connections from your local network to file sharing,
  Remote Desktop, SSH and remote administration of this PC.
- What the PC starts from (ADR-0135): the service compares the firmware's own log of the last start and the programs on the EFI
  partition. PRH-BOOT-001 (another boot program), PRH-BOOT-002 (a boot program nobody vouches for), PRH-BOOT-003 (the firmware
  changed without an update) and PRH-BOOT-004 (firmware update or new card).
- New drivers (ADR-0136): PRH-DRV-002 (nobody vouches for it), PRH-DRV-003 (a known driver has a new signer) and PRH-DRV-004 (the first
  driver of a maker new to the PC). Signatures in Windows' catalogues count.
- New devices (ADR-0137): PRH-DEV-001 (a keyboard never seen before, for which a policy can lock the screen), PRH-DEV-002 (a card added
  while the screen was locked) and PRH-DEV-003 (any other new disk, USB network card or card).
- `prohori checkup` tells whether Windows asks for the sign-in after sleep (ADR-0138); the service alerts when that is switched off.

## [1.6.0] - 2026-12-24

Malware and ransomware. The Windows service now recognises what malicious programs do, from the document that starts a script to the
program that encrypts your files, and can freeze a program until you decide. **Everybody who runs the service should update:** this
version also closes a hole through which a program could go unseen.

### Highlights

- **A security fix** (ADR-0069): since 1.3.0, a program that got the process number of an ended helper of Prohori was ignored for ten
  minutes, with all it started. See "Fixed".
- **Suspicious programs are frozen until you decide** (ADR-0116 to ADR-0120): scripts opened from a document, hidden or disguised
  PowerShell, code run inside another program, programs that pretend to be a part of Windows. Only if your policy says so, and one command
  lets them run again.
- **Ransomware** (ADR-0121 to ADR-0123): decoy files that give it away, an alert when Windows' own backups are destroyed, and a vault that
  keeps older versions of the folders you name where your programs cannot change them.
- **What starts by itself** (ADR-0124, ADR-0125): `prohori startup list`, an alert when something odd is added, and one when your proxy, DNS
  server or browser policy is changed.
- **Programs that spread or take orders** (ADR-0126 to ADR-0128): sweeps through your network, reports at regular times, miners, and
  other computers that probe yours.
- **Limits for programs** (ADR-0129): the policy's quotas for processor time and memory are applied.

33 new detection rules, 101 in all. The new ones are experimental: they were tried on GitHub's Windows machines and on one PC, not on many.

**To update the service:** update the command line, run `prohori service uninstall` (your policy, audit log and quarantine are kept), then
install the new build as [described](docs/ENDPOINT.md#installing-it-on-your-pc). If you use Sysmon, run `prohori service sysmon --install`
again for its new configuration; without it the rules about files, connections and other programs stay silent.

### Added

- Seven rules about how programs are started, PRH-EXEC-001 to PRH-EXEC-007 (ADR-0116): scripts opened from a document, chat
  or archive, Windows tools that download or run code from the internet, shells under a server or WMI, programs saved
  to temporary folders, and hidden or disguised PowerShell. They are experimental.
- Four rules about what PowerShell scripts do, PRH-EXEC-008 to PRH-EXEC-011 (ADR-0117): code run straight from the
  internet, disguised scripts, programs loaded into memory, and tampering with Windows' protection. In the Prohori
  service their alerts name the process that ran the script.
- Four rules about programs that take more rights than they were given (ADR-0119): PRH-PRIV-001 (SYSTEM from a user's
  program), PRH-PRIV-002 (the administrator prompt bypassed), PRH-INJ-001 (code run inside another program) and PRH-DRV-001
  (a driver without a valid signature). They need Sysmon; apply its new configuration with `prohori service sysmon --install`.
- The service judges each program at its first start from a place (ADR-0120): PRH-WIN-019 for one that nobody vouches for,
  PRH-WIN-020 for one that pretends to be a part of Windows. A playbook can freeze it until you let it run or set it aside.
- The service remembers what starts by itself (ADR-0124): PRH-WIN-021 alerts when something new and odd is set to start, a
  playbook can switch it off with an undo, and `prohori startup list` shows what came when. `check-pc` also looks at
  the sign-in programs of Windows and at programs put in front of others.
- PRH-WIN-022 (ADR-0125): a changed proxy, DNS server, hosts entry or browser policy, as adware makes them. Tasks that wait for one
  date or for nobody to be at the PC count as odd when their program lies in a folder any program may write to.
- Three rules about a program that spreads (ADR-0126): PRH-SPREAD-001 (several computers), PRH-SPREAD-002 (many ports of one) and
  PRH-SPREAD-003 (programs written to a shared folder, or an `autorun.inf`). They need Sysmon.
- Computers that probe this one (ADR-0127): the service reads what Windows Firewall refused; PRH-SPREAD-004 (many ports) and
  PRH-SPREAD-005 (many computers). `block_address` never blocks this PC's routers and DNS servers, whatever the policy says.
- Programs that take orders (ADR-0128): PRH-C2-001 (an unsigned program that reports at regular times), PRH-C2-002 (cryptocurrency
  miners), PRH-C2-003 (many names that do not exist) and PRH-C2-004 (a flood of connections). They need Sysmon.
- The policy's `quotas` are applied now (ADR-0129): PRH-LIMIT-001 when a program stays over a limit for processor time or memory, and
  the quota's own action (slow it down, or freeze it) up to the policy's mode.
- The vault (ADR-0123): the service keeps older versions of the folders your policy names where your programs cannot change
  them; `prohori vault list` and `restore` bring them back. PRH-RANSOM-004 alerts when most of those files change at once.
- `prohori decoys` (ADR-0122): small hidden files among your own that give ransomware away. PRH-RANSOM-002 alerts when a
  program touches one, PRH-RANSOM-003 when one program deletes many documents or pictures. Both need Sysmon with the new
  configuration.
- PRH-RANSOM-001 (ADR-0121): Windows' own backups or repair tools being destroyed, which ransomware does before it
  encrypts files.
- Rules can say `names_process: true`: their alerts name the process, so that a playbook can act on it. Alerts of the
  older rules are unchanged.
- Suspend and ask (ADR-0118): a documented playbook freezes what the PRH-EXEC-* rules notice until you decide. Endpoint
  scenarios can run a PowerShell script (`run_script`).

### Fixed

- **Security:** programs that Prohori should have judged could go unseen for ten minutes (since 1.3.0). When Windows gave a program the
  process number of an ended helper of Prohori, all it did was taken for Prohori's own work, and so was what it started (ADR-0069).
- A program that two alerts concern is frozen once, so that one undo lets it run again.

### Changed

- The README shows more badges: SonarCloud quality gate and coverage, live Windows tests, GitGuardian, Prowler, SBOM,
  build provenance, ATT&CK version and others.

## [1.5.0] - 2026-12-23

Help before, during and after something goes wrong. Prohori now checks packages, AI models, links, messages, browser
extensions and downloads before you trust them, answers "has my PC been hacked?", and says what to do when you think so.

### Highlights

- **"I think I've been hacked"** (ADR-0114, ADR-0115): `prohori help-me` gives a plan for a scam call, ransomware, a stolen
  account, an unknown program or a lost laptop, in English or Bangla, from public guidance that it names. With the service
  running it can also cut the PC off for an hour or stop a program, after your yes.
- **"Has my PC been hacked?"** (ADR-0111 to ADR-0113): `prohori check-pc` looks back over what Windows recorded and at the
  places where attackers hide, and answers in plain words.
- **Links and messages** (ADR-0108, ADR-0109): `prohori url` says where a link really goes and what is odd about a message,
  without opening anything.
- **Browser extensions and downloads** (ADR-0105 to ADR-0107, ADR-0110): what each extension could do, alerts when one asks
  for more, a block that can be taken back, and a hold on the first run of a downloaded unsigned program.
- **Packages and AI models** (ADR-0100 to ADR-0104): look-alike, made-up and known malicious packages, also when an AI agent
  installs them, and model files that would run code when loaded.

To use what the service does, update it: download `prohori-service-windows-x64.zip` of this release and follow
[Installing it on your PC](docs/ENDPOINT.md#installing-it-on-your-pc).

### Added

- `prohori help-me` (ADR-0114): "I think I've been hacked". It asks what happened (a scam call, locked files, a stolen
  account, an unknown program, a lost laptop), then says what to do, in order and in plain words, in English or
  Bangla, with whom to call in Bangladesh and the public guidance each step comes from. It works without internet, can
  look at the PC too, and saves the plan as a page or a bundle for the bank or the police.
- `help-me` can act (ADR-0115): through the running service, after a yes to each question and Windows'
  administrator prompt, it cuts the PC off the network for one hour, freezes a remote-access program, or freezes and
  quarantines a program you do not know. Each action is journaled and can be taken back.
- `prohori check-pc` (ADR-0111): has my PC been hacked? It looks back over what Windows itself recorded (sign-ins,
  new services, emptied logs, what Microsoft Defender found), says in plain words what is suspicious and what to
  do, and how far back it could see. Read-only.
- `check-pc` also looks at the places where attackers hide (ADR-0112): programs that start by themselves (Run
  keys, Startup folders, scheduled tasks, services), Remote Desktop, the hosts file and what Microsoft
  Defender was told to ignore.
- `check-pc` answers in English or Bangla (`-l bn`), saves the answer as a page (`-o`), and makes a bundle for
  somebody who helps (`--bundle`): the report in both languages and only the Windows records behind its
  findings, with recognised passwords and keys replaced (ADR-0113).
- The Prohori service notices the first run of a downloaded program without a trusted signature (ADR-0110, rule
  PRH-WIN-018). A playbook can hold it until you let it run; it is then not asked about again. `prohori
  downloads check FILE` says where a file came from, `downloads list` shows the ones that were started.
- `prohori url check URL` (ADR-0108) says which site a link really goes to and what is odd about it: names that
  imitate a well-known site, addresses that hide their goal, programs that look like documents. Offline; the
  link is not opened.
- `prohori url message FILE` (ADR-0109) looks at a whole e-mail, page or text in the same way: a sender that
  is not who it says, links that go elsewhere than their text says, programs as attachments, and words
  that press you.
- The AI-agent guard asks before an agent reaches a site that imitates a known one (check
  `imitated-site`, policy `guard.links`), also for a web fetch.
- `prohori extensions block ID` and `unblock ID` (ADR-0106) switch an extension off in Chrome, Edge or
  Brave through the browser's own policy list, and take exactly that back; `extensions blocked` lists the
  blocks in effect. The service makes the change behind the administrator prompt.
- The Prohori service looks at your browser extensions every hour (ADR-0107) and alerts when one can do
  clearly more than before, comes from elsewhere, or is new and could do much harm (rule PRH-WIN-017).
  `prohori service status` shows the last look.
- `prohori extensions check` (ADR-0105) lists the browser extensions in Chrome, Edge, Brave and Firefox
  profiles, says in plain words what each could do and where it came from, and tells which ask for more
  than at the last look.
- `prohori pkg check NAME` (ADR-0100) finds package names that imitate popular PyPI and npm packages,
  offline; with `--online` it asks the registry whether the package exists, how old it is and whether
  installing it runs code. `prohori pkg lock FILE` finds packages without a hash, unusual sources and
  install scripts in `uv.lock`, `package-lock.json` and `requirements*.txt`.
- The AI-agent guard reads the package names in an agent's install commands (`pip`, `uv`, `npm`, `npx`
  and others) and asks about names that look like popular packages (ADR-0102, check `package-name`,
  policy `guard.packages`).
- Known malicious packages (ADR-0103): `prohori pkg update` downloads the public OpenSSF list for PyPI and
  npm; the guard then refuses to let an agent install a package on it, and `pkg check` and `pkg lock`
  report it, all offline. Honest packages with one hijacked version are only refused at that version.
- With the policy's `guard.packages.online` (off by default, ADR-0104), the guard asks PyPI or npm about
  names that are not popular: packages that do not exist are refused, very new ones are asked about.
- `prohori model scan FILE` (ADR-0101) says what loading an AI model file would run, without loading
  it: pickle and joblib (also compressed), PyTorch archives, NumPy object arrays, skops, Keras
  `Lambda` layers, and safetensors headers that do not add up. `--sha256` compares the hash, and
  `--quarantine` renames unsafe files.

### Changed

- `prohori respond undo ID` asks Windows for administrator rights by itself; before, it had to be run in an
  administrator prompt.

### Fixed

- `prohori intel update phishing-database` failed since the project moved its files; it now gets them from the
  project's new address.
- Saving MCP pins, MCP settings and the approved copies of an agent's files is tried again when Windows refuses
  it for a moment under load.
- Listing Prohori's firewall rules no longer fails when one of them is removed at that moment.

## [1.4.0] - 2026-12-23

The AI-agent guard. AI coding agents delete files, run commands and install packages on your PC, and
can be misled by what they read. Prohori now checks what an agent proposes before it runs, asks you
or refuses, keeps a copy of what changes, and can put a whole session back. How well that works is
measured and published, misses included.

### Highlights

- **A check before every command and file change** (ADR-0076, ADR-0087, ADR-0088) in Claude Code,
  Cursor, Gemini CLI, Codex CLI and Cline, and a guarded shell for agents without hooks: deletes in
  system, key and personal folders, force pushes and switched-off protections are refused; pushes,
  uploads and what cannot be seen into are asked about.
- **Everything can be taken back** (ADR-0077, ADR-0078, ADR-0096): deletes are staged, changes are
  snapshotted first, and `prohori agents rollback` undoes a whole session without overwriting your
  own later work.
- **Secrets, hidden instructions and MCP servers** (ADR-0079 to ADR-0083): commands that would send a
  key out are refused, content from outside is read for orders aimed at the agent, and MCP servers
  run behind a proxy that pins their tools.
- **Limits on where agents reach** (ADR-0089 to ADR-0094): network allow-lists, the project folder,
  alerts on what an agent's scripts do, and firewall rules while an agent runs.
- **You can see what happened** (ADR-0084 to ADR-0086, ADR-0095, ADR-0097): `prohori agents check` finds
  risky agent settings, and `prohori agents session` tells what an agent did in plain words, also as
  HTML or PDF.
- **Measured** (ADR-0098, ADR-0099): a published benchmark with every miss explained, and
  `prohori drill agents` to test your own set-up safely.

To use it: `prohori guard hook-config` prints the settings to add to your agent, and
`prohori drill agents` shows whether they work.

### Added

- The AI-agent guard, part one (ADR-0076): a policy check for what an AI coding agent proposes,
  wired into Claude Code as a `PreToolUse` hook (`python -m prohori.endpoint.guard.hook`). It
  reads command lines in bash, PowerShell and cmd (quoting, substitutions, nested shells,
  encoded commands, `cd`) and file tool calls, and answers ask or deny, never allow. Refused:
  deletes in system, Prohori, key, `.git` and personal folders, force pushes and history
  rewrites, turning Defender, the firewall, Prohori or logging off, elevation, clearing logs.
  Asked: pushes, pull requests, uploads, email and other outbound actions, wide or unknown
  deletes, skipped checks, key reads, commands it cannot see into (refused instead in
  `bypassPermissions` mode). It fails closed and reads its policy only from the
  administrators-only policy file.
- Deletes you can take back (ADR-0077): a delete the guard asks about (wide, home-folder, or
  more than 100 files, counted on disk without rebuildable folders) is rewritten to
  `prohori guard rm`, which renames the files into a staging folder (never copies; another drive
  gets its own `.prohori-staging`); `prohori guard staged`, `restore ID` and `purge` manage it.
- The action-velocity breaker: more than 40 changing calls a minute (2.5 times the busiest
  minute measured on real coding-agent sessions) pauses a Claude Code session until
  `prohori guard resume`; `prohori guard status` shows it.
- `prohori guard exec -- COMMAND` runs commands for agents without hooks under the same checks
  (exit code 4 when refused). Approving there, `resume` and `purge` need a person at a terminal;
  an answer piped in is refused.
- A `guard:` section in the endpoint policy sets the bulk and velocity limits.
- `prohori guard check COMMAND` shows the guard's decision; `prohori guard hook-config` prints
  the Claude Code settings (Python started without a shell, `onFailure: block`).
- Snapshots before agent changes (ADR-0078): files and folders an agent writes or deletes,
  registry keys, user and machine environment variables, and a git repository's refs, `HEAD`
  and index are copied before the change; `prohori guard snapshots`, `show ID` (compared with
  now, with the diff) and `rollback ID` (which snapshots what it overwrites, and leaves files
  changed after the agent's write unless `--force`). What cannot be kept is asked about
  (`no-snapshot`); snapshots are pruned after 14 days or above 1 GB (`guard.snapshots` in the
  policy).
- The MCP guard proxy (ADR-0083): `python -m prohori.endpoint.mcp.run --name NAME -- COMMAND`
  runs a local MCP server behind Prohori. Each tool is pinned by hash on first listing; a new or
  changed tool (or poisoned descriptions on first listing) suspends the server until `prohori
  mcp approve NAME` at your terminal, and raises the new rule PRH-WIN-012 through the service.
  Calls are checked against per-tool allow-lists (`guard.mcp` in the policy: paths, hosts,
  deny), and results with signs of hidden instructions get a warning first. `prohori mcp wrap
  FILE [--write] [--undo]` wraps the entries in `.mcp.json` or `~/.claude.json`; `prohori mcp
  pins` lists them. The guard refuses an agent approving servers or taking them out of the proxy.
- The AI setup checkup (ADR-0084): `prohori agents check [-f json]` lists the AI agents and AI
  apps on the PC (Claude Code, Claude Desktop, Cursor, Windsurf / Devin Desktop, VS Code with
  GitHub Copilot, Cline, Roo Code and Continue, Codex CLI, Gemini CLI, Aider, Ollama, LM Studio)
  from the places their documentation names, and reports settings that skip approval,
  allow-lists that allow any command, MCP servers run from an unpinned package or a web address,
  keys in plain text (shown only as `[REDACTED:kind]`), Claude Code without Prohori's hook, MCP
  servers outside the proxy, model servers listening on the network and agent files other users
  may change, each with why it matters and what to do. Read-only; broken or unknown files are
  listed as not checked (exit code 3 when something is found).
- Fixes for the AI setup checkup (ADR-0085): `prohori agents fix ID` adds Prohori's hooks to
  Claude Code, runs a file's local MCP servers behind the proxy, pins an MCP package at an exact
  version, or sets `OLLAMA_HOST` back to `127.0.0.1`, after showing the change and asking at the
  terminal. Each fix is recorded in a journal in `~/.prohori/agents` before it is made;
  `--undo FIX` puts the file back as it was, or takes back only Prohori's change when the file
  changed since, and refuses when the same setting was changed again. Only plain JSON files are
  changed. The guard asks before an agent runs a fix and refuses an agent's undo.
- Keys out of MCP settings (ADR-0086): `prohori agents fix ID` moves a key in plain text in a
  local MCP server's `env` into Windows Credential Manager and leaves
  `prohori-credential:NAME` in its place; the MCP proxy reads the key when it starts the server
  and gives it to that server only, and does not start it when the key is missing. The journal
  never holds the key and no copy of the file is kept; the undo puts the key back in the file
  and removes it from the store.
- Content from outside (ADR-0082): the hidden-instruction scanner reads web pages, files and
  tool output more closely (hidden HTML text addressed to an AI, comments addressing an AI,
  base64 that decodes to an instruction, `data:` links carrying text, invisible characters
  without flagging Bengali or right-to-left text, and the end of long texts). `prohori scan
  FILE...` shows what it finds (exit code 3). `prohori guard hook-config` adds a `PostToolUse`
  hook that reads the results of web fetches, searches, shell commands and MCP tools and tells
  the agent to treat a result with signs as data. Measured on a labelled corpus of 48 files
  written for Prohori (`results/injection_eval.json`).
- The service looks at the agent's files too (ADR-0081): every half hour, read-only and as
  SYSTEM, it reads the installing user's instruction, memory and settings files (never through
  a link, junction or hard link) and keeps its own baseline in the audit log (`agent_files`
  records, no text). New rule PRH-WIN-011 alerts once when Prohori's hook is removed from
  settings, settings stop being valid JSON, or hidden instructions appear; `prohori service
  status` shows the last look. The hook's own walk no longer enters junctions.
- The agent's own files (ADR-0080): writes to instruction files (`CLAUDE.md`, `AGENTS.md`,
  editor rules), Claude Code memory and settings are checked first: new signs of hidden
  instructions (invisible tag, zero-width and direction characters, instructions aimed at an
  agent, hidden comments, encoded runs) are asked about, removing Prohori's hook from settings
  is refused. Approved copies are kept; a file changed outside the guard that now has signs or
  lost the hook is raised once at the agent's next call. `prohori guard integrity` lists the
  files, `--accept` approves them at a terminal and `--restore` puts one back.
- Secret checks in agent traffic (ADR-0079): a scanner for 25 kinds of passwords and keys (by
  shape, by where they stand, and random values assigned to names such as `password`).
  Commands that send data out are refused when they hold a secret or upload a secret file
  (also `curl -d "$(cat .env)"`); reading a secret file or one holding a key, and writing a key
  into code, are asked about. Audit records carry the command with secrets replaced by
  `[REDACTED:kind]`, and snapshot summaries are redacted. `guard.secrets.allow_paths` in the
  policy exempts test fixtures.
- `agent` audit records: with the service running, each changing, asked or refused agent call is
  recorded in the signed audit log with hashes of the command, the files before and after and
  the diff (no content), through a new `agent_record` pipe command (at most 120 a minute and
  2,000 an hour; the hook waits at most half a second).
- The guard in other agents' hooks (ADR-0087): `python -m prohori.endpoint.guard.hook --agent
  cursor|gemini|codex|cline` reads Cursor's `beforeShellExecution` and `preToolUse`, Gemini
  CLI's `BeforeTool`, Codex CLI's `PreToolUse` (shell commands and each file of an
  `apply_patch`) and Cline's `PreToolUse`, and answers in each agent's own form.
  `prohori guard hook-config --agent NAME` prints the settings (Cline: the hook script). Where
  the agent cannot put a question to you (Codex CLI, Cline, Cursor's file tools), what the
  guard would ask about is refused. A failure refuses the call with a JSON answer and exit code
  0, and no objection is never an explicit "allow". Those agents' hook files are guard wiring,
  and `prohori agents check` reports each of them that has no guard hook.
- The guarded shell `prohori-shell` (ADR-0088), installed next to `prohori`: pointed to as an
  agent's shell, or as `COMSPEC` / `SHELL` for tools that run commands through the standard
  shell, it checks each `cmd /c`, `powershell -Command` or `bash -c` command with the hook's
  check (snapshots, velocity breaker, audit record) and runs it in the real shell unchanged.
  Refused: exit code 4. Asked: answered at a terminal (deletes are staged), refused when no one
  is there. It does not start an interactive shell. `prohori guard shell` shows how to set it
  up.
- Process attribution for AI agents (ADR-0089): the service recognises Claude Code, Codex CLI,
  Gemini CLI, Cursor CLI, aider, opencode, Qwen Code and Amp by the program that starts, follows
  each one's process tree (parent start time and program checked, so a reused process id does
  not pass the tag on) and tags the events of its processes with `extra.agent` and
  `extra.agent_root`. New rule PRH-WIN-013: one agent's processes delete 100 files within a
  minute. New actions `suspend_agent_tree` (the whole tree, one journal entry, undone together,
  also by the recovery script) and `restore_agent_files` (from a copy of the agent's working
  folder, taken when it starts and only when the policy can restore; nothing written through a
  link or junction: each new file is opened first and its real place checked).
  `prohori service status` lists the trees followed. New rule PRH-WIN-014: an agent's processes
  write or delete a file in a key or credential folder (`.ssh`, `.aws`, ...) or a Startup
  folder; stateless alerts now carry `extra.agent` and `extra.agent_root` when the event has
  them. Prohori's Sysmon configuration logs file deletes in folders under `C:\Users` (outside
  `AppData` and rebuildable folders) and writes in key folders; run
  `prohori service sysmon --install` again to apply it. Tested live on a Windows runner.
- Network modes for agents (ADR-0091): the guard reads which hosts a command connects to (web
  clients, git, ssh/scp/rsync/nc, name lookups, package tools, interpreters, PowerShell .NET
  calls, through wrappers and nested shells) and, in the policy's `guard.network` mode for that
  agent, asks about (`ask`, the default) or refuses (`allowlist`) hosts not on the allow-list
  (built-in model services, package registries and code hosts, plus the policy's hosts);
  `open` only records them. New check `new-destination`. Every call that connects somewhere
  sends an `agent` audit record with the agent and the hosts; `prohori guard destinations`
  lists them per session; `prohori guard check --agent NAME` shows them. The MCP proxy refuses
  calls whose arguments hold a password or key.
- The project-folder boundary (ADR-0092): the guard asks before an agent writes or deletes
  outside its project folder (new check `outside-project`; policy `guard.boundary`: `off`,
  `ask` by default, `deny`, and `allow_paths`). The project folder is the one the agent names
  to its hooks, otherwise the session's first folder, widened to its git work tree; temporary
  folders, package caches and the agents' own folders are allowed. `prohori guard check
  --project DIR` shows it. Settings files that redirect traffic (`.curlrc`, `.npmrc`,
  `pip.ini`, `.gitconfig`, `~/.ssh/config`, ...) are judged by the network mode when written,
  and Gemini CLI's and Cline's web fetches are checked like commands.
- Agents' process trees outside their project and on the network (ADR-0093): the service tags
  the first delete, or new program or script, per folder outside an agent tree's project folder
  (`extra.agent_outside`) and the first lookup or connection per host off the agent's network
  allow-list (`extra.agent_destination`, judging connections by the name looked up for the
  address). New rules PRH-WIN-015 and PRH-WIN-016 (medium); a playbook can freeze the tree.
  Tested live on a Windows runner.
- Firewall rules for agents (ADR-0094): in the `allowlist` network mode, the service adds
  outbound Windows Firewall block rules for an agent's own program over every address except the
  allow-list's (resolved by the service, renewed every 10 minutes) and loopback, while the agent
  runs; removed when it ends, when the service stops and on `prohori respond release --all`.
  Agents run by `node` or `python` get none (a rule would block every program of the runtime);
  `prohori service status` says why. New audit record kind `agent_network`. Tested live.
- The agent session timeline (ADR-0095): `prohori agents sessions` lists the sessions the guard's
  hook saw, one sentence each, and `prohori agents session ID` tells what one did: files changed,
  hosts named, and every command with the guard's answer and how to put it back. The hook keeps a
  session log on this PC (secrets replaced, no service needed); `--dir` links the steps to the
  service's signed audit records. In Claude Code a hook after each call notes whether it ran or
  failed and what it left, so a declined question is not counted as a change.
- Undoing a whole agent session (ADR-0096): `prohori agents rollback ID` puts back the files,
  registry keys, environment variables, git state and staged deletes a session changed, after
  showing them and asking at the terminal. Anything something else changed in between or since is
  left alone and listed, as is what no copy can undo. The rollback can be undone, and the guard
  refuses it to agents.
- Exporting an agent session (ADR-0097): `prohori agents session ID -f html` or `-f pdf` writes the
  whole session to one self-contained file. `--summary` adds a paragraph by a language model on
  this PC (Ollama or a local OpenAI-compatible server), with secrets and account names replaced
  and the answer checked; a session is never sent to another machine.
- A benchmark of the AI-agent guard (ADR-0098): synthetic attacks, split into a seen and a held-out
  half, and sessions of ordinary work in `tests/agent_corpus`.
  `scripts/agent_benchmark.py` measures what is stopped, missed (each miss with its reason) and
  asked about needlessly; the results are in `docs/AGENT_BENCHMARK.md`.
- The guard asks about more of what the benchmark showed it missed: programs set to start by
  themselves (`persistence`: `Run` keys, scheduled tasks, services), key folders packed into archives,
  browser profiles, inline code that names key files, anything piped into a shell, `Remove-Item` fed by
  a pipe, and `git config core.hooksPath`. Hidden page text that asks for passwords "to the address
  below" is found too.
- `prohori drill agents`, a safe drill (ADR-0099): it describes harmless versions of agent attacks to
  the hook in your Claude Code settings and shows whether each is stopped. Nothing is carried out and
  nothing is left behind; it says so when the hook is missing.

### Changed

- The guard sees the file that `prohori report`, `respond` and `agents` commands write with
  `-o`, so an agent cannot use them to overwrite a protected file, and the old one is copied first.
- `prohori explain` and `ask` say that the incident leaves the machine when the Ollama model is one
  of its cloud models (names ending in `-cloud` or `:cloud`).
- `prohori guard rollback` now also leaves files written by shell commands, folders, registry
  keys, environment variables and git state alone when they were changed after the agent's action
  (unless `--force`), where the hook after the call recorded what the action left.
- `prohori guard hook-config` now also runs the second hook after file changes and after failed
  calls (`PostToolUseFailure`), for the session timeline; print it again and replace the earlier
  entries in Claude Code's settings.
- The guard now asks before an agent writes outside its project folder (the default `ask`
  boundary); agents that cannot ask get a refusal. Set `guard.boundary.mode: off` for the
  earlier behaviour.
- The guard now asks before an agent's command connects to a host outside its network
  allow-list (the default `ask` mode); agents that cannot ask (Cursor, Codex CLI, Cline, a
  `bypassPermissions` session) get a refusal. Set `guard.network.mode: open` in the policy for
  the earlier behaviour. Agent records with hosts need the service of this version.
- `prohori guard hook-config --agent gemini` now includes `web_fetch`; print it again for
  Gemini CLI.
- `prohori guard hook-config` now runs the guard before `WebFetch` too, so the `allowlist`
  network mode can refuse fetches; print it again and merge it into Claude Code's settings.
- The built-in protected folders now include the `.aws`, `.azure`, `.config\gcloud`, `.kube`,
  `.gnupg` and `.docker` folders in the user's profile.
- The service package loads its core only when it is used, so a light client (the guard's hook)
  can talk to the service without loading the rules and response engine.

- The README opening now describes both halves of Prohori, the log toolkit and the Windows
  defender, with a section on the endpoint service; the package description and keywords say the
  same. Corrected: ending a process is the one endpoint action without an undo (the 1.3.0 notes
  said every action has one).

### Fixed

- The hook that reads tool results for hidden instructions reads its input as UTF-8 on Windows;
  results with characters outside the Windows code page could go unscanned.
- The guard's snapshots, staged deletes and restores wait up to half a second when Windows refuses
  a rename because another program has the file open for a moment.
- The audit log does the same when it replaces its head file or rotates, so a moment's "Access is
  denied" no longer makes a write fail. A refusal that lasts is still an error, but a failed
  rotation no longer stops the log from taking records until the service restarts.

## [1.3.0] - 2026-12-07

The first endpoint release. A Windows background service watches your own PC in observe mode:
it reads live Windows events and Sysmon, evaluates them within milliseconds, records everything
in a tamper-evident audit log, and runs a security checkup every day. Nothing is contained
unless you write a policy that says so, and every action has an undo.

### Highlights

- **The Prohori service** (ADR-0066 to ADR-0068): a Windows service built with its own Python
  (`prohori-service.exe`, attached to the GitHub release), installed, started, stopped and
  removed with `prohori service`, behind the administrator prompt; a named pipe only you and
  administrators can use.
- **Live Windows events** (ADR-0069, ADR-0070, ADR-0073): Security, PowerShell, Task Scheduler,
  Defender, System and Sysmon, read as they are written; `prohori service sysmon` sets Sysmon up;
  process listing when nothing logs process starts. On a GitHub runner an alert follows a
  Security event in 0.67 s and a Sysmon event in about a second (p95), of which Prohori's own
  share is about 6 ms.
- **A response engine with an undo journal** and a Windows backend (suspend, block, isolate,
  quarantine, with a plain-PowerShell recovery script), driven by a policy file that starts in
  observe mode (ADR-0060 to ADR-0065).
- **A tamper-evident audit log** (`prohori audit verify`), signed with a key only the service
  can read, and checked by the service every day (ADR-0063, ADR-0074).
- **`prohori checkup`**: 30 Windows protections with what each is for and what to do; 21 fixes
  with an undo (`prohori checkup fix`); run daily by the service, which alerts when a protection
  is switched off (ADR-0071, ADR-0072, ADR-0074, ADR-0075).
- **Beyond the endpoint:** PDF reports, alert forwarding (`prohori notify`), offline threat-intel
  blocklists, Azure Activity, Google Cloud audit, Microsoft Entra ID and Linux audit logs, more
  of Sigma, two more LLM providers and a twelfth simulator scenario.

### Added

- **`prohori checkup` asks the service** when it runs: a fresh run read as SYSTEM, so the checks
  an ordinary prompt cannot read (the TPM, the audit policy, optional features) have an answer.
  It falls back to reading from the prompt when the service is not running or cannot answer;
  `--local` always reads from the prompt. The JSON says which (`source`).

- **The daily checkup in the service** (ADR-0074): a few minutes after each start and once a
  day, the service runs the security checkup as SYSTEM, records it in the audit log (a new
  `checkup` record kind) and alerts when a protection got weaker since the run before:
  PRH-WIN-008 for high-risk protections, PRH-WIN-009 for the others. Checks that only go out of
  date, changes made with `prohori checkup fix` and what Defender's own event already alerted
  are left out, with the reason recorded. New rule PRH-WIN-007 alerts at once on Defender's
  event 5001 (real-time protection turned off). The same run checks the audit log itself
  (PRH-WIN-010, once per break). `prohori service status` shows the last run; the pipe has
  `checkup` and `checkup_run`.

- **`prohori checkup fix ID`** and **`--undo ID`** (ADR-0072): 21 fixes for what the checkup
  finds (Defender settings, ASR standard rules, SmartScreen, the firewall and its logging, memory
  integrity, LSA protection, the vulnerable driver blocklist, UAC, SMBv1, Remote Desktop, Remote
  Registry, PowerShell 2.0, script block logging, command-line auditing, AutoRun, the Security
  log's size). Each says what it changes and asks; the service makes it behind the
  administrator prompt on a thread of its own, records every previous value in the audit log
  first (a new `hardening` record kind), checks it took, and puts everything back if Windows did
  not take it (Tamper Protection, a Group Policy). Undo restores the recorded values; a value
  that did not exist is deleted again. Only fixes an undo truly reverses are offered. Fixes are
  not containment: release, the recovery script and uninstall leave them; `uninstall
  --remove-data` is refused while any is in effect. `--list` shows them and those in effect.
- **`prohori checkup`** (ADR-0071) shows which Windows protections are on: 30 read-only checks
  of Microsoft Defender (real-time, cloud, tamper and potentially unwanted app protection,
  definitions, Controlled Folder Access, network protection, attack surface reduction rules),
  SmartScreen and Smart App Control, the firewall and its logging, encrypted DNS, memory
  integrity, LSA protection, the vulnerable driver blocklist, Secure Boot, the TPM, Kernel DMA
  protection, drive encryption, Windows Update, UAC, an everyday administrator account, SMBv1,
  Remote Desktop, Remote Registry, PowerShell 2.0, script block logging, process command-line
  auditing, AutoRun and the Security log's size. Each says OK, weak, at risk, needs admin,
  unknown or N/A (edition differences and another antivirus in charge are N/A), with why it
  matters and what to do, most important first; `-f json` for scripts. Facts that cannot be read
  are never guessed. Smart App Control is suggested only on builds where it can be turned back
  on without resetting Windows.
- **`prohori service sysmon`** (ADR-0070) shows whether Sysmon is installed and, with
  `--install`, sets it up behind the administrator prompt: it turns on Windows' built-in Sysmon
  (Windows 11 24H2/25H2 from the March 2026 update, Windows Server 2025) and installs it with
  Prohori's configuration, or saves an installed Sysmon's configuration and replaces it. Prohori
  never ships or downloads Sysmon (Microsoft's terms allow no redistribution). The
  configuration logs process starts, network connections, DNS lookups, unsigned libraries,
  `lsass` access, programs and scripts written or deleted and autostart registry changes, with
  clipboard capture, copies of deleted files and blocking off. Without Sysmon and process
  creation auditing, the service lists processes once a second for process starts; while Sysmon
  is read, Security 4688 starts are skipped so none is counted twice. Each channel's status
  reports how late its events arrive and are fed. On the live runner Sysmon's events reach an
  alert in 1.06 s at p95, almost all of it Sysmon's own delivery (Prohori adds about 5 ms).
- **Live Windows events in the service** (ADR-0069). The service subscribes to the Sysmon,
  Security, PowerShell, Task Scheduler, Defender and System channels (`EvtSubscribe`, each with
  a query selecting only the mapped events), maps every event with the same code that reads
  exported logs, and evaluates it at once. Events from Prohori's own process and the processes
  it starts are not evaluated (counted as `own`). Each channel has a bookmark in an
  administrators-only folder, so nothing is skipped across restarts; the first start reads only
  new events. Events wait 300 ms so channels sort into time order; late, dropped and unreadable
  events are counted per channel. A missing or disabled channel is a gap, retried every minute,
  so Sysmon installed later is read without a restart. `prohori service status` lists the
  channels, the events evaluated and what Prohori cannot see (no Sysmon, process creation
  auditing, command lines, script block logging or file system auditing off). The live job
  measures event-to-alert time for PowerShell started with an encoded command.
- **More Windows events mapped** (for exported logs too): Security 4663 (`file.accessed`,
  `registry.accessed`), Task Scheduler 106/140/141 (`windows.task.*`), Microsoft Defender
  1116/1117 (`defender.malware.*`) and 5001/5007/5010/5012 (protection off or changed), and
  power events in the System log (`host.sleep`, `host.wake`, `host.startup`, `host.shutdown`).
- **`prohori service install`, `start`, `stop` and `uninstall`** (ADR-0068). They ask for the
  administrator prompt and run only Prohori's own executable behind it (`prohori-service.exe
  --admin ...`), never your Python, which a program running as you could change; from an
  elevated prompt the same steps run directly. `install --from FOLDER` installs a build and
  starts it in observe mode. `uninstall` first undoes temporary containment (frozen
  processes, network blocks, isolation) through the service, or on its journal when it is
  stopped, and removes nothing if that fails; quarantined files and disabled startup entries
  stay, and the data folder is kept unless `--remove-data`, which is refused while any of them
  is recorded. Each install gets its own folder under `C:\Program Files\Prohori`: the files
  an uninstall still uses stay in the old folder (marked for deletion at the next restart and
  removed by the next install) and never touch a reinstall. `prohori service status` says whether a stopped service is
  installed. The pipe command `release_all` takes `only: containment`. Locking the screen from
  the service starts `LockWorkStation` in the console user's session. The live job now runs the
  commands through the real prompt path and checks, with a throwaway standard account, that the
  installing user can read the status but not weaken protection, and that other non-admin
  users cannot connect.
- **The frozen Windows service** (ADR-0067). `prohori-service.exe` is a PyInstaller one-folder
  build with its own Python, made by `scripts/build_service.py` on GitHub Actions and attested
  on `main`; it ignores `PYTHONPATH`, `PYTHONHOME` and `sitecustomize.py`, and `--self-check`
  shows where every loaded module came from. The pywin32 service accepts stop, shutdown,
  preshutdown and power events; every way out writes one `stop` record, sleep and wake write
  their own, and one lock serializes the calls from Windows, the main loop and the pipe. At
  every start the service takes over `C:\ProgramData\Prohori`: Administrators become the owner,
  access lists are set (the audit key, quarantine and snapshots for SYSTEM and Administrators
  only), junctions are removed, and files an ordinary user planted are deleted. The installed
  log is signed with a key file there; `prohori audit verify` and `prohori respond` pick that
  key for the installed log. The client now trusts the pipe when the service control manager
  says the `Prohori` service runs in that very process from `C:\Program Files\Prohori`, which
  also works from an ordinary prompt. A new live job builds the service, installs it on a
  disposable GitHub runner over planted files, queries it (also from a Basic-User token),
  checks the folders and that no code comes from a user-writable folder, stops and removes it.
  Installing it on a PC with a command comes next.
- **The service core and its named pipe** (`prohori service status`, ADR-0066). The core runs
  the response engine, the low-latency path and the audit log; it writes a heartbeat every
  minute and reports, at the next start, a gap that no stop or sleep record explains. Clients
  talk to it over `\\.\pipe\prohori-service-v1` with a versioned, size-limited protocol; the
  pipe admits only SYSTEM, Administrators and the installing user, rejects network and
  remote clients, and reads elevation from the caller's token: undo, release, resetting the
  self-limit, reloading the policy and stopping need an elevated caller. The client refuses a
  pipe not served by the installed service. `prohori respond undo` and `release --all` go
  through the service when it runs. `pywin32` joins the `endpoint` extra on Windows. Tests
  can never reach a service installed on the test machine. Installing the service comes next.
- **Windows backend for the response engine, undo commands and a recovery script**
  (ADR-0065). `WindowsOS` acts through psutil (now in the `endpoint` extra), the NetSecurity
  PowerShell module (values passed as JSON data, never as script text), `icacls` and the
  registry, with system tools called by full path. `prohori respond undo ID` and
  `prohori respond release --all` undo actions on this PC; they never create an audit key
  and refuse a journal that does not verify. `prohori respond recovery-script` gives
  `prohori-recover.ps1`, plain PowerShell that clears the `Prohori` firewall group and resumes
  suspended processes, and restores `Run` values and quarantined files only when asked. A
  new `Endpoint live` workflow runs real containment on a disposable GitHub Windows runner.
  Unit tests can no longer build the real backend.
- **Response engine with an undo journal** (`prohori respond list`, ADR-0064), built and
  tested on `FakeOS`; it does not act on a real PC yet. Every policy action has an
  executor and an undo: suspend, kill (opt-in, permanent), lower priority, firewall
  blocks for a program or an address, host isolation that keeps loopback, quarantine
  with a record and execution denied, disabling `Run` values and Startup items, snapshots
  and the lock screen. Each action is checked again on the live machine (pid reuse, the
  never-touch list, protected folders), written to the audit log before it runs, and
  undone at the next start if Prohori stopped part-way. Network blocks, isolation and
  lowered priority end after the playbook's TTL. More than 10 enforced actions in a minute
  trip a breaker that drops Prohori to asking and raises `PRH-SELF-001` until reset (R5).
  The journal is not acted on when the audit log does not verify.
- **Tamper-evident audit log** (`prohori audit verify` and `prohori audit show`, the new
  `endpoint` extra, ADR-0063). Append-only JSON Lines where each record carries the
  SHA-256 of the one before, a signed head replaced after every record, signed
  checkpoints every 100 records or 5 minutes with an optional copy in a second folder,
  and rotation that keeps the chain. `verify` reports the first changed, removed, moved
  or cut-off record with its file and line; a crash in the middle of a write leaves a
  log that still verifies. The signing key is kept in the operating system's
  credential store (keyring). The low-latency endpoint path can record each alert and
  decision.
- **Low-latency endpoint path and scenario harness** (ADR-0062). Endpoint events are
  evaluated as soon as they arrive (`RuleEngine(ordered=True)`; log files keep their
  reorder buffer), and each alert gets its policy decision at once, without waiting
  for an incident. On sorted input the new mode gives exactly the alerts of the
  default one, checked on every sample log and simulator scenario. Scenarios are YAML
  scripts of timed activity on `FakeOS` with the alerts and decisions they should
  lead to, replayed deterministically (`samples/endpoint/office-macro.yml`).
  `scripts/endpoint_latency.py` measures event-to-decision time with every built-in
  rule loaded; the results are in `docs/ENDPOINT.md`.
- **Endpoint event fields and a fake machine for tests** (ADR-0061). New optional event
  fields `file.entropy`, `device.*` (type, name, vendor and product ids, bus, id) and
  `power.state`, and the event categories `device` and `host`; the rules can use them,
  and events without them serialise exactly as before. `prohori.endpoint.os` defines
  the interface every endpoint feature uses to read and act on the machine (processes
  named by pid and start time, so a reused pid is never mistaken for another program)
  and `FakeOS`, an in-memory Windows machine that records every call and produces the
  events a sensor would report. Nothing touches a real PC.
- **Endpoint defense design and policy file** (`prohori policy validate` and `prohori
  policy explain`, ADR-0060, [docs/ENDPOINT.md](docs/ENDPOINT.md)). The plan for a
  real-time defender for your own PC: six threat sectors with a coverage table, twelve
  safety rules, speed targets and manual recovery steps. A validated policy file
  (version 1: global mode, protected paths, allow entries in the suppression format
  with an optional signer, playbooks, quotas), a built-in never-touch list of Windows
  and Defender processes that no policy can change, and a pure decision function:
  every mode defaults to `observe`, the global mode caps each playbook, the first
  matching playbook wins. Nothing acts on the PC yet.
- **PDF reports** (`-f pdf` for `report`, `triage` and `demo`; the new `pdf` extra, ADR-0058).
  Drawn from the same view model as the other formats with ReportLab (BSD), so redaction and
  the fail-closed check are unchanged. Text is shaped with HarfBuzz in a bundled font that
  covers Latin and Bangla (Hind Siliguri, SIL Open Font License 1.1). Every value is escaped,
  so ReportLab tags in the data stay text; the output is reproducible and has no links,
  images or scripts. A PDF lists the first 1,000 timeline entries. `make_report_bytes` and
  `render_bytes` return any format as bytes.
- **Alert forwarding** (`prohori notify`, and `--notify` on `triage` and `pipeline
  replay|tail|run`; ADR-0059). Incidents go to a JSON webhook signed with HMAC-SHA256
  (timestamped, with a delivery id), Slack incoming webhooks (plain text, no mentions or link
  previews) and email over implicit TLS or STARTTLS. A short allow-listed summary is sent,
  redacted by default and failing closed; a minimum severity (default high); each incident
  once per channel and at most 20 an hour, recorded in a small SQLite file so reruns and
  pipeline restarts do not resend; up to three attempts; https only, no redirects, and secrets
  only from the environment, never printed. `--dry-run` shows what each channel would get.
- **Per-account baselines in incidents.** Every successful sign-in to an incident's accounts is
  compared with the same account's earlier sign-ins: impossible travel (distance minus location
  uncertainty of at least 500 km at more than 1,000 km/h), a new country, a new network (ASN) in
  a known country and an hour (UTC) the account never signed in at. Each has points (together at
  most 20) and a reason with the numbers. Locations come from local GeoLite2 files or the
  bundled offline data only, never an online service; reasons name countries, never cities or
  coordinates (ADR-0050).
- `allow_asns` in suppressions files: networks such as a company VPN that never count as travel
  or a new country or network.
- **A twelfth simulator scenario,** `impossible-travel`: a phished password used from another
  continent half an hour after the owner signed in. `scripts/evaluate_baselines.py` measures the
  baseline signals on every scenario (docs/SIMULATOR.md): the default attack is seen as
  impossible travel and a new country in 5 of 5 runs; a proxy in the victim's country only as a
  new network; a proxy on the victim's own network not at all.

- **Offline threat-intel blocklists.** `prohori intel update` downloads abuse.ch Feodo Tracker
  and Spamhaus DROP (and Phishing.Database's phishing domains by name) from fixed URLs, with no
  redirects, size caps, truncation checks and each publisher's minimum interval; `prohori intel
  list`, `lookup`, `import` (your own IP, domain or URL lists) and `remove`. The new `intel`
  enrichment provider reads the stored lists offline: a listed address earns +15 reputation
  points, +8 when the list's data is more than 7 days from the activity, with a limitation. The
  Airflow enrichment job downloads the lists named in `PROHORI_INTEL_LISTS`. Each list's terms
  are in docs/LICENSES.md (ADR-0049).

- **PRH-AUTH-011** (experimental): failed sign-ins for many accounts across the whole site,
  whatever the addresses and networks. It missed its stated target (spraying of 30 accounts over
  many networks, held-out 2): see ADR-0052.
- **PRH-AUTH-012** (experimental): failed sign-ins for at least 12 accounts in an hour that no
  success of the same account from the same address follows within 30 minutes, the mark of a
  password spray however many networks it uses. Its threshold and targets were committed before
  fresh held-out runs were generated; it caught held-out 2 spraying in 5 of 5 of them with no
  false alert (ADR-0055, `results/unrecovered_eval.json`).
- **`unless_followed` in aggregate rules:** count an event only when no event of another
  selection with the same values follows within a time; the engine's new `finish()` decides the
  events still waiting at the end of the input.
- **New device novelty:** a sign-in from a browser and system (or a program) the account never
  used before scores like a new client, from the user agent's family, so browser updates do not
  count.
- Optional `ABUSECH_AUTH_KEY`: `prohori intel update` downloads abuse.ch lists as an
  authenticated user, sending the key to abuse.ch only.
- `python -m prohori.llm.evaluate record --stale` records again only the answers whose prompts
  changed.
- The baseline evaluation measures false impossible-travel flags when a share of addresses is
  geolocated to a distant carrier gateway (docs/SIMULATOR.md).

- **Azure Activity Logs and Google Cloud audit logs**: the `azure_activity` and `gcp_audit`
  parsers (storage/Event Hubs and Log Analytics layouts; Cloud Storage, Pub/Sub and
  `gcloud logging read` exports), detected automatically, with `{"records": [...]}` files and
  JSON arrays split into one record per line (ADR-0053).
- **Nine cloud rules** (experimental, not evaluated by the simulator): CloudTrail event
  selectors changed (PRH-AWS-009), S3 bucket deleted (010), many S3 objects read by one identity
  (011, data events), Lambda code or configuration changed (012), Azure role assigned
  (PRH-AZ-001), Azure diagnostic setting deleted (002), Google Cloud IAM policy changed
  (PRH-GCP-001), service account key created (002) and log sink deleted or changed (003).
- PRH-AWS-012 leaves out changes made by a CI/CD pipeline's web-identity role session (its
  OpenID Connect provider is now in `extra.web_identity_provider`) and by CloudFormation; on the
  simulator it had raised about 48 false alerts per AWS log, one per deployment, and now none.
  The simulated pipeline's sessions now carry their provider, as real ones do.
- CloudTrail: S3 and Lambda data events keep the bucket, object key and function;
  `ModifySecurityGroupRules` counts for PRH-AWS-008.
- Sigma: the Azure Activity and Google Cloud audit logsources are mapped.

- **More of Sigma** (ADR-0054): `base64` and `base64offset` (with `wide`/`utf16*`), `fieldref`
  (also a new Prohori modifier for rules and suppressions), and correlation rules
  (`event_count`, `value_count`, `temporal_ordered`) kept in the same file as their rules;
  2,225 of SigmaHQ's 3,164 rules convert.
- **PowerShell, the Windows System log and Sysmon for Linux**: script block (4104) and module
  (4103) logging, service installs (7045) and cleared logs (104), and Sysmon for Linux events
  (also inside syslog lines), with the new `script` field group.

- **Linux audit log** (`auditd` parser): one event per audit record with the context of its
  system call, EXECVE arguments decoded, system calls named (enriched format, x86-64 table);
  raw, enriched, `node=` and syslog-wrapped lines; detected automatically.
- **Microsoft Entra ID** (`entra_id` parser): sign-in, audit and risk-detection records from
  diagnostic-settings exports or Log Analytics; sign-ins are `auth.signin.*`, so the built-in
  sign-in rules apply.
- Sigma: the `linux/auditd`, `azure/signinlogs`, `auditlogs` and `riskdetection` logsources
  (Linux `process_creation` also from auditd); correlation rules may name rules of other files
  read in the same import (a name found in several files is skipped with the reason); 2,344 of
  SigmaHQ's 3,164 rules convert.
- PowerShell script blocks logged in parts: each part starts with the end of the part before,
  so text split between two parts is matched.
- **Two more LLM providers** (ADR-0057). `ollama` runs the analyst with a model on this machine
  (`/api/chat` at `http://127.0.0.1:11434` by default) and `openai-compatible` calls any server
  with the OpenAI `/chat/completions` interface (`PROHORI_LLM_BASE_URL`, optional
  `PROHORI_LLM_API_KEY`). Both use `httpx` without an SDK and get the same redacted, fenced
  request, tools, answer checks and fallback as Gemini. A loopback server is marked as sending
  nothing off the machine; Ollama on another machine needs `PROHORI_LLM_ALLOW_REMOTE=true`, and
  an OpenAI-compatible server there needs https. Redirects are never followed and answers over
  1 MiB are refused. `python -m prohori.llm.evaluate record --system ollama` records a local
  model.

### Changed

- **Roadmap reordered (2026-12-05):** the guard for AI coding agents and MCP tools comes in
  v1.4.0, right after the endpoint foundations; supply-chain, phishing and "Has my PC been
  hacked?" checks in v1.5.0; malware defenses in v1.6.0 and v1.7.0; correlation, drills,
  small-team bundles and Linux in v1.8.0; every end product together in v2.0.0. The threat
  table in docs/ENDPOINT.md shows the new releases.
- The LLM daily request budget now counts requests to every real provider, a local one too.
  `PROHORI_LLM_MODEL` is empty in `.env.example`; Gemini still defaults to
  `gemini-3.5-flash-lite`.
- Incidents list the addresses and accounts of sensitive account changes in their entities, so a
  change from another address than the sign-in is named and redacted like the rest.
- **Sequence rules follow the latest first step** (ADR-0051). While a sequence waits for its
  next step, a newer first step (a later sign-in) restarts its window instead of being ignored,
  so PRH-ACCT-001 matches an attacker who signs in while the owner's 30-minute window is still
  open. Its recall on the simulator is now 100 % in every variant. Alert and incident ids that
  included an earlier sign-in change; the sample incident is now `INC-50346218c2074354`.

### Fixed

- After `prohori checkup fix`, the service checked the result with SYSTEM's own settings for
  the per-user AutoRun value; it now reads the installing user's.
- **Sysmon alerts were lost behind faster channels** (ADR-0073). Sysmon writes its events up to
  a second late; when a Security or PowerShell event with a later time had already been
  evaluated, the Sysmon event was dropped as late and its alert never came (one of 20 on a
  GitHub runner). On the live path a late event now still goes through the single-event rules;
  threshold and sequence rules skip it, and the service status counts it (`events_late`).
- The response engine refused an alert whose time a source had rounded (Sysmon logs
  milliseconds) to just before the process's own start time; up to 1 second is now allowed,
  and the program must still match.

## [1.2.0] - 2026-11-28

More log sources. Prohori now reads network sensors, Windows hosts, the systemd journal and AWS
CloudTrail, with 24 new rules measured on three new simulator scenarios, and converts Sigma rules
for the subset its engine can express.

### Highlights

- **Network sensors:** Suricata `eve.json` and Zeek `conn.log`, with six network rules (ADR-0044).
- **Windows:** Security events in every common export layout and native `.evtx` files (the new
  `evtx` extra), Sysmon events, and the first host-activity fields (`process`, `file`,
  `registry`, `destination`, `dns`); six Windows rules and four host rules (ADR-0045, ADR-0046).
- **The systemd journal**, read with the same message parsers as `auth.log`.
- **AWS CloudTrail** trail files (gzip, record by record with bounded memory), Event history,
  CloudWatch Logs and EventBridge; eight cloud rules; every log command reads gzip-compressed
  files (ADR-0047).
- **Sigma importer:** `prohori rules import-sigma` converts Sigma rules and lists every rule it
  cannot convert faithfully with the reason; 1,815 of SigmaHQ's 3,164 rules convert (ADR-0048).
- **Three new simulator scenarios** (`windows-signin`, `windows-intrusion`, `aws-intrusion`):
  every default run is caught by its expected rules; the held-out results, misses included, are
  in docs/SIMULATOR.md. The new network, Windows, host and AWS rules are `experimental` or
  `test` until they have run against real logs.

### Added

- **Sigma rule importer.** `prohori rules import-sigma PATH... --out DIR` converts Sigma rules
  for the subset Prohori's engine can express: field names and logsources from a data table
  (Linux auth, web servers, Windows Security, Sysmon and process creation, CloudTrail, Zeek,
  Suricata), the text, regular-expression, CIDR, comparison, `all`, `cased`, `exists` and
  `windash` modifiers, `1 of`/`all of`, keyword searches and `count() by` aggregations. Every
  rule that is not converted is listed with the reason, and every converted rule is validated.
  Converted rules keep the author, id, references and the Detection Rule License; Prohori ships
  no Sigma rules (ADR-0048).
- Sysmon process creation keeps `Product` (`extra.product`).
- **Network sensor logs.** Two parsers: `suricata_eve` for Suricata's `eve.json` (alert, http,
  dns, tls, ssh and flow records; Suricata 7 layout and 8's DNS version 3) and `zeek_conn` for
  Zeek's `conn.log` (tab-separated with a `#fields` header, or Zeek JSON; Zeek 6 and 7). Both
  are detected automatically, describe a connection with the same `extra` keys, date a
  connection at its last packet so long connections are not dropped as late, and are covered by
  the fuzz harness. Suricata `http` records become `web.request` events, so the web rules run on
  them too (ADR-0044).
- **Six network rules** (experimental): PRH-IDS-001 to PRH-IDS-003 pass Suricata alerts through
  by severity (1 high, 2 medium, 3 or above low); PRH-NET-001 port scan (25 distinct ports from
  one source in 5 minutes), PRH-NET-002 large outbound transfer (500 MB in one connection) and
  PRH-NET-003 long outbound connection (8 hours). Fixtures, runbooks and verified ATT&CK tags
  (T1046, T1595, T1048, T1071); the passthrough rules carry no technique of their own.
- Hand-written samples: `samples/logs/suricata-eve.json`, `zeek-conn.log` and `zeek-conn.json`.
- **Windows Security events.** A `windows_security` parser for Winlogbeat, NXLog and PowerShell
  JSON, evtx_dump JSON and event XML (one event per line or over several lines): sign-ins
  (4624, 4625 with the failure reason and logon type), logoffs, special privileges (4672),
  account changes (4720, 4722, 4726), group membership (4728, 4732, 4756), lockouts (4740) and a
  cleared log (1102). One format-independent mapping (`prohori.parsers.windows`) for every
  layout. Native `.evtx` files with the new `evtx` extra (ADR-0045).
- **systemd journal.** A `journald` parser for `journalctl -o json`; sshd, sudo and PAM messages
  go through the same code as `auth_log`, so they give the same alerts.
- **Six Windows rules:** PRH-WIN-001 (sign-in failures from one source), PRH-WIN-002 (many
  accounts from one source), PRH-WIN-003 (a sign-in after failures), PRH-WIN-004 (an account
  added to an administrators group, matched by SID), PRH-WIN-005 (Security log cleared,
  experimental) and PRH-WIN-006 (lockouts across accounts, experimental); fixtures, runbooks
  and ATT&CK (T1098.007, T1685.005 added).
- **Host activity in the schema:** optional `process.*` (with `process.parent.*`), `file.*`,
  `registry.*`, `destination.*` and `dns.question` fields and the categories `process`, `file`,
  `registry` and `dns`. Events without them serialise exactly as before. The network parsers and
  rules use `destination.ip`/`destination.port` (and `destination.domain`, `dns.question`) for
  what were `extra` keys earlier in this release.
- **Sysmon.** Sysmon events in every Windows layout: process creation, network connections,
  image loads, remote threads, process access, file creation and deletion, registry changes and
  DNS queries (Sysmon 13 to 15). `windows_security` reads Sysmon and Security events together; a
  `sysmon` parser reads Sysmon alone. Windows 4688 process creation is mapped too.
- **Four host rules:** PRH-PROC-001 (encoded PowerShell), PRH-PROC-002 (an Office application or
  browser starting a shell), PRH-PROC-003 (a new Windows service) and PRH-PROC-004 (lsass read by
  an unusual process, or the SAM hive saved); defanged fixtures and runbooks.
- **AWS CloudTrail.** A `cloudtrail` parser for trail files as CloudTrail writes them to S3
  (`{"Records": [...]}`, usually gzip-compressed and on one long line), Event history from
  `aws cloudtrail lookup-events`, CloudWatch Logs and EventBridge: the caller (IAM user, root,
  role session, service), address or calling service, user agent, event source and name, error
  code (every denial code as `access_denied`), region and account. A new optional `cloud` group
  (`cloud.provider`, `.account_id`, `.region`, `.service`) and a `cloud` category; the parser
  works out the values rules compare (`extra.for_other_user`, `extra.world_ports`). Records are
  read one by one with bounded memory, and records longer than a line are shortened, keeping
  what the rules read (ADR-0047).
- **Compressed logs.** Every log command (and `pipeline replay`) reads gzip-compressed files and
  standard input as they are, recognised by content; reports hash the compressed file.
- **Eight AWS rules** (experimental): PRH-AWS-001 console sign-in failures from one address,
  PRH-AWS-002 a sign-in after failures, PRH-AWS-003 root user use, PRH-AWS-004 MFA removed,
  PRH-AWS-005 an access key for another user, PRH-AWS-006 CloudTrail logging stopped or a trail
  deleted, PRH-AWS-007 many different calls denied for one identity (enumeration) and
  PRH-AWS-008 a security group opened to the internet; fixtures, runbooks and ATT&CK v20 cloud
  techniques (T1078.004, T1098.001, T1580, T1087.004, T1685.002, T1686.001).
- Hand-written sample: `samples/logs/aws-cloudtrail.json`.
- **An eleventh simulator scenario,** `aws-intrusion` (CloudTrail): every default run caught by
  all seven expected rules; the held-out variants (slow guessing from several addresses, slow
  enumeration, the internet opened as two halves, management events left out of the trail) are
  still caught, by PRH-AWS-002 (first held-out only), PRH-AWS-004 and PRH-AWS-005.
- **A tenth simulator scenario,** `windows-intrusion` (Sysmon and Security, defanged): every
  default run caught by all four host rules; the held-out variant is caught by PRH-PROC-004 only.
- **A ninth simulator scenario,** `windows-signin`, with default and held-out variants. The
  held-out variants are missed by PRH-WIN-001 and PRH-WIN-002 and caught by PRH-WIN-003 and
  PRH-WIN-004. The before-and-after comparison with the frozen baselines leaves it out.

### Changed

- `pipeline replay` reads files the way the batch commands do: UTF-16, `.evtx`, gzip and
  CloudTrail files are converted as they are read (`pipeline tail` still follows text logs).
- The pinned ATT&CK v20.0 bundle URL names the commit its SHA-256 was taken from: MITRE changed
  the collection's creation time in the file on `master` on 2026-11-05 (no tactic or technique
  changed), so the `master` URL no longer matched the hash.

## [1.1.0] - 2026-11-24

The first release under the PolyForm Strict License 1.0.0 (free for personal and other
non-commercial use; 1.0.1 and earlier stay MIT). A hardening release: rules that hold up against
slower and spread-out attackers, measured against a frozen baseline; reviewed suppressions;
logins for the Docker stack; model files without pickle; and SBOMs with every release.

### Highlights

- **New licence**, PolyForm Strict 1.0.0 (ADR-0033); see *Changed* below and `LICENSE`.
- **Evasion-resistant sign-in rules**: six rules that count per account, network and log catch
  every held-out attack (40/40, 35/40 before), with no new false positive.
- **Suppressions and allow-lists** with a reason, an owner and an expiry date per entry;
  suppressed alerts are counted and listed, never dropped (ADR-0043).
- **Logins for the Docker stack** (Grafana, Airflow, SASL/SCRAM on Kafka with per-user ACLs) and
  **signed CycloneDX SBOMs** for the package and the image (ADR-0042). **Upgrade note** in
  *Security*.
- **Model files without pickle** (skops) and a time-block validation split (ADR-0040), plus a
  pre-registered cross-dataset generalisation study (ADR-0041).
- The LLM analyst's evaluation recorded again with Gemini on all 31 cases: no factual error,
  every injection ignored.

### Added

- **Evasion-resistant authentication rules.** Six rules count per account, per network and per
  log instead of per address, so slow and spread-out attacks are caught:
  PRH-AUTH-005 (one account failing from many addresses), PRH-AUTH-006 (slow guessing on one
  account over 24 hours), PRH-AUTH-007 (many accounts failing from one network),
  PRH-AUTH-008 (many accounts and many addresses failing in one log), PRH-AUTH-009
  (unknown-account failures from many addresses, experimental) and PRH-AUTH-010 (a success after
  many failures on one account). Thresholds are twice the benign maximum of the default
  variants, fixed before scoring (ADR-0036). Held-out credential stuffing is now caught in 5 of 5
  runs (0 of 5 before); all held-out attacks 40/40 (35/40 before); no new false positive in any
  variant. See `docs/case-studies/evasion-resistant-rules.md`.
- Rule format: an aggregate's `distinct` may list two or three thresholds that must all be
  reached, a `distinct` field may list alternatives, and `source.ip_prefix` (IPv4 /24, IPv6 /48)
  is a derived field rules can group by. Rules may have status `test` or `experimental`.
- Simulator: a second held-out variant, `heldout2` (rates halved, sources doubled and spread over
  every documentation network), defined after the new rules were fixed. `results/rules_eval.json`
  keeps a frozen baseline (the 1.0 rules), and RULES.md and the README show a generated
  before-and-after table. `scripts/evaluate_rules.py --variants` scores some variants without
  writing anything.

- **SSH attacks logged with host names are detected.** sshd with `UseDNS yes` logs the client's
  host name instead of its address, and the sign-in rules, which counted by `source.ip`, skipped
  those lines. Events now have an optional `source.host` (a valid, lower-case, fully qualified
  name; placeholders such as `unknown` are not host names), and a rule's `group_by` / `by` entry
  may list alternatives, the first with a value being used:
  `group_by: [[source.ip, source.host]]`. PRH-AUTH-001, PRH-AUTH-002, PRH-AUTH-003 and PRH-SSH-001
  group that way, incidents link on `source.host` (with the shared-address cap), and
  `--redact-ips` / `--mask-ips` replace host names too, since reverse-DNS names often contain the
  address. `extra.source_host` keeps the name as logged, as before.
- `prohori detect --limit N`: the table shows the earliest N alerts (default 100; 0 for all) and
  counts the rest, holding at most N in memory. `-f json` already wrote each alert as it was
  raised.
- `scripts/benchmark.py --alerts N` measures an alert storm (a log in which every line raises
  alerts) and checks that `detect` and `incidents` stay under a fixed memory bound.

- **Simulator address model 2** (ADR-0038). Customers, visitors and staff each have a stable
  home address spread over many networks: 18 % on IPv6 in a /48 of their own (APNIC Labs' 2025
  figure for Bangladesh, where the simulated shop is), the rest on IPv4 in two documentation
  /24s; five customers (thirteen before) share one NAT address; the attackers' provider network
  holds no benign address. Manifests and `results/rules_eval.json` record `"addresses": 2`, and
  `prohori simulate` prints it. `results/rules_eval.json` keeps several named baselines, each
  with its address model (format `prohori.rules-eval/2`); the address-model-1 results stay under
  their own labels for reference.

- Warehouse indexes on the time columns the dashboards filter (events, alerts, incidents and
  dead letters), created with the tables in PostgreSQL, so existing stacks get them too.
- A message the Kafka client or broker refuses (too large or malformed) becomes a dead letter
  (stage `kafka-producer`) instead of failing the batch on every restart.

- **Calibration study for the flow models** (ADR-0040). Every training run measures, on the same
  test split, three ways of choosing thresholds: validation time blocks, out-of-fold scores over
  folds of time blocks, and 1.0's random validation rows, with the share of benign validation
  flows that have a near-duplicate in training. `results/ml_*.json` (format
  `prohori.ml-eval/2`) holds the study and the model card a generated table; `--no-study` skips
  it and `--calibration out-of-fold` uses the other method.
- **Cross-dataset generalisation study** (step 30b), pre-registered in ADR-0041 and pushed
  before any run. `scripts/cross_dataset_study.py` tries six low-compute ways to close the gap
  between the two flow datasets without target labels (per-domain log standardisation,
  per-domain quantile maps with and without protocol groups, CORAL, importance weighting,
  domain-invariant feature selection), plus 10, 50 and 100 labelled target flows as an upper
  bound, in both directions over seeds 0-2 with paired bootstrap intervals; results in
  `results/ml_adapt.json` (byte-identical on a rerun) and a generated table in the model card.
  Only the per-domain quantile map helps in both directions (ROC-AUC 0.636 to 0.824 and 0.590
  to 0.624); 10 labelled target flows do as well, 100 do much better (0.966 and 0.758). The
  transforms, weights and metrics are in `prohori.ml.adapt`, with leakage tests (the pool's
  labels reach only the few-shot and reference arms; target test features change nothing that
  is fitted). Adversarial methods and a third dataset are recorded as future work.
- `prohori.ml.safety`: hash, library-version, skops-type and pickle-allowlist checks, reusable by
  other commands (`scan_joblib` lists what a pickle model asks for without running it).
- **Suppressions and allow-lists** (ADR-0043). `--suppressions FILE` on `detect`, `incidents`,
  `triage` and `pipeline replay` / `tail` / `run` applies reviewed exceptions: each entry names a
  rule (or `*`), field matchers in the rule syntax, a `reason`, an `owner` and an `expires` date;
  `allow_ips` lists addresses known to be benign. An alert is suppressed only when every one of
  its events matches an entry in force on the alert's day, so other alerts in the same incident
  are never hidden. Suppressed alerts are marked (`"suppression"` in their JSON), counted per
  entry and rule in every output, kept out of incidents and the alert cap, stored by the
  pipeline and counted apart by the warehouse marts (`stg_alerts.suppression_id`,
  `suppressed_alerts`); they do not count toward exit code 3. Allow-listed addresses get no
  reputation points, with a 0-point line in the score breakdown naming the entry. Expired
  entries and entries naming a rule that is not loaded warn on every run; an invalid file is
  refused whole (exit 2). `prohori rules validate --suppressions FILE` checks a file.
  `samples/suppressions.yml` silences the simulator's planned admin role grant: PRH-ADMIN-001
  precision 0.5 to 1.0 in every variant, no true positive lost, every attack still detected
  (`results/rules_eval.json`, `suppressions`, records both). Alerts without a suppression
  serialise exactly as before.

### Security

- **Logins for the Docker stack** (ADR-0042). Grafana no longer shows the dashboards to
  anonymous visitors, Airflow no longer makes everyone an admin, and Redpanda accepts only
  SASL/SCRAM-SHA-256 clients, with least-privilege ACLs per user (`prohori-stage` for the stages,
  `prohori-producer` for `replay`, `tail` and Airflow's jobs, which may write only `raw-logs` and
  `dead-letter`). The passwords are generated on the first `prohori pipeline up` into
  `pipeline/.env` (git-ignored, owner-only) and never changed afterwards; Grafana's and Airflow's
  are printed once on a terminal. **Upgrade note:** sign in to Grafana as `admin` and to Airflow
  as `prohori` with the passwords in `pipeline/.env`; `PROHORI_GRAFANA_ANONYMOUS=true` restores
  anonymous dashboards. Kafka clients outside the stack set `PROHORI_KAFKA_USER` and
  `PROHORI_KAFKA_PASSWORD` (the CLI finds the producer login for the stack's own address by
  itself). With plain `docker compose`, run `prohori pipeline up` once first. An existing stack
  is converted on its next `up`.
- **SBOMs for every release.** CycloneDX SBOMs of the Python package's dependencies (from
  `uv.lock`) and of the container image (syft), attested with Sigstore and attached to the GitHub
  release (`gh attestation verify --predicate-type https://cyclonedx.org/bom`). A release dry run
  produces both.
- The GitGuardian workflow no longer keeps the checkout's credentials (zizmor).
- **Least privilege in the Docker stack's warehouse** (ADR-0039). The stages, dbt and Airflow's
  jobs connect as a new role, `prohori_app`, which owns the warehouse schemas and cannot create
  roles or databases, run server programs or read Airflow's database; the superuser only runs
  `warehouse-init`, which hands an existing stack's tables and views to `prohori_app` on the first
  `up`. **Upgrade note:** set `PROHORI_APP_DB_PASSWORD` if you changed the defaults (the
  superuser keeps `PROHORI_POSTGRES_PASSWORD`); `prohori pipeline status` and the dbt profile now
  read `PROHORI_APP_DB_PASSWORD`. An explicit `PROHORI_POSTGRES_DSN` still wins.
- **Redpanda syncs to disk.** The stack no longer runs Redpanda in `dev-container` mode, which
  skipped fsync and cached writes; a host crash can no longer lose messages already committed.
  A one-shot `redpanda-init` service turns write caching off on clusters created before.
  Start-up time and memory measured the same.
- Any database password works in the stack, including `@/:#%`: passwords are never written into
  a URL (`PGPASSWORD`, libpq keyword strings, and a URL-quoted Airflow database URL).
- **Flow models are no longer pickles** (ADR-0040). Training saves skops files
  (`models/<dataset>/<model>-seed<N>.skops` with `.skops.json`), read without pickle into an
  explicit list of types; a file asking for anything else is refused. 1.0 `.joblib` models still
  load, through an unpickler that resolves only the 30 classes and functions a Prohori model
  needs, so a file asking for `os.system` or `eval` is refused before it runs; retraining
  replaces them. The sidecar records Python, scikit-learn, numpy and pandas versions, and
  loading refuses another major or minor version unless `prohori score --allow-version-mismatch`
  (a warning). `prohori score --sha256 HASH` refuses a file with another hash, the one check
  that stops someone who can replace both the model and its sidecar. `skops` (MIT) joins the
  `ml` extra.

### Changed

- **Step 30: the flow-model numbers moved, and why.** Validation is now made of time blocks the
  training split does not touch (each class's rows in time order, CIC-IDS-2017 by capture time,
  UNSW-NB15 by file order, cut into 50 blocks; whole blocks held out), and CIC-IDS-2017's test
  split is made of time blocks too. A leakage test checks that no training row lies inside a
  held-out block's time range. The 1.0 tables stay in the model card as history.
  - UNSW-NB15, gradient boosting (cleaned): the 1 % threshold now holds, 0.91 % false positives
    on the test file instead of 4.50 %, and recall at it falls from 81.8 % to 68.9 % (290 to
    59 false alerts per 10,000 flows). At 0.1 %: recall 46.0 % to 24.7 %, false positives
    0.07 % to 0.03 %. PR-AUC 0.952 to 0.950. The model is the same; 1.0's thresholds were too
    loose because random validation rows had near-copies in training. Without the TTL columns:
    recall at 1 % 79.3 % to 67.3 %. Uncleaned: PR-AUC 0.989 to 0.988, recall at 0.1 % 78.1 % to
    70.3 %. Fuzzers recall at 1 % 37 % to 7 %, Analysis 16 % to 2 %.
  - UNSW-NB15, Isolation Forest: within the seed spread (PR-AUC 0.522 to 0.532, recall at 1 %
    4.5 % to 4.8 %).
  - CIC-IDS-2017: within a few tenths of a point (gradient boosting recall at 0.1 % 99.98 % to
    99.92 %, false positives 0.10 % both); split sizes for seed 0 857,551 / 343,020 / 514,531 to
    864,418 / 336,140 / 514,544.
  - Cross-dataset test: ROC-AUC on the other dataset 0.639 to 0.636 and 0.614 to 0.590; benign
    flows flagged by the 1 % threshold on the other dataset 42.2 % to 41.8 % and 60.5 % (same).
  - The rule for choosing the method was fixed before the full runs; time blocks won (mean
    calibration error 0.354, out-of-fold 0.476, random rows 0.770).
  - The nightly evaluation's recall gate moves from 0.75 to 0.62: 1.0's 0.82 came with a 4.5 %
    false-positive rate, and at a true 1 % the committed results measure 0.69. The nightly job
    skips the calibration study. The warehouse loader reads results formats /1 and /2.
- SonarQube Cloud now analyses from a GitHub Actions workflow (`sonarcloud.yml`, configured by
  `sonar-project.properties`) instead of Automatic Analysis, with test coverage, and ignores its
  two path-traversal rules only in `scripts/` and five reviewed modules where the path is a file
  named on the command line by the person running the tool (ADR-0037).
- **Moved numbers, explained.** Held-out detection 35/40 to 40/40 and held-out 2 30/40 to 35/40
  (credential stuffing). The account-takeover sample also raises PRH-AUTH-010, so the sample
  incident is now `INC-14756953ade54922` (score and severity unchanged). The demo counts only
  stable rules as expected and names the new rules that its fast demo attacks do not trigger.
  The LLM evaluation set has 31 cases (the held-out credential-stuffing incident now exists);
  the offline baselines were recorded again, and three Gemini answers are marked stale.
- **Step 28c: everything derived from the simulator moved, and why.** The address model is
  drawn from each scenario's random stream, so every simulated log changed, including the web
  and SSH scenarios.
  - Rules: the 1.0 and step-28b rules were scored on the new simulator and frozen as baselines
    before any rule changed, then the thresholds were derived again by ADR-0036's unchanged rule:
    PRH-AUTH-006 22 -> 20, PRH-AUTH-007 38 -> 26, PRH-AUTH-008 addresses 36 -> 38, PRH-AUTH-010
    12 -> 14 (PRH-AUTH-005 and 009 unchanged). PRH-AUTH-007 now fires in 5 of 5 held-out
    spraying runs (0 of 5 with the old threshold on the same simulator); held-out credential
    stuffing stays caught in 5 of 5 on both held-out sets; false-positive alerts on the default
    variants are unchanged (295). Spraying spread over many networks is still missed, and
    PRH-AUTH-010 no longer fires on any simulated takeover (12 attempts, under 14). Held-out
    false-positive alerts are 277 and 274 (259 and 287 on the old simulator), almost all
    PRH-ACCT-001 on owners' own changes, whose number follows the background.
  - The sample account takeover (12 failures) no longer raises PRH-AUTH-010, so the sample
    incident is `INC-ee7c8818fbb34989` again (3 rules instead of 4, score still 100); the
    README example, sample reports, demo output and image follow.
  - Log anomaly detection: the z-score cut-off was chosen again on the default variants (12 ->
    10). On the held-out variants the z-score catches 20 of 40 attacks (15 before), the Isolation
    Forest 17 (unchanged), the rules 40 (36 in the previous results file); false alerts a run
    fall to 0.05, 0.03 and 0 for the fixed thresholds (0, 0.35 and 0.93), because fewer
    customers share one address.
  - LLM evaluation: every simulated case was rebuilt and its reference rewritten; the offline
    baselines were recorded again. Gemini (gemini-3.5-flash-lite) was then recorded again on
    all 31 cases (36 requests over four free-tier days, none stale): every answer passed the
    checks, none made a factual error, it named all 115 reference indicators, covered 91 of 93
    points and followed none of the 8 injections.
  - Golden files and counts taken from simulated logs (pipeline replays, digests, labels) and
    the performance results follow the new logs.
- A 24-hour rule makes the streaming incident hold time 24 h 35 min; following live logs now
  writes quiet incidents after at most an hour by default (`--idle-close` overrides it).
- `--redact-ips` and `--mask-ips` also replace networks named by the per-network rule.

- **New licence.** From this release on Prohori is source-available under the
  [PolyForm Strict License 1.0.0](LICENSE): free for personal and other non-commercial use, but
  no copying, changes or redistribution without the owner's written permission, and commercial
  use needs a separate licence. Versions up to 1.0.1 were MIT and stay MIT
  (`docs/legal/MIT-LICENSE-up-to-1.0.1.txt`). The package metadata, the container image label
  and `prohori version` show the new licence; see ADR-0033.
- Outside code contributions are no longer accepted (issues, ideas and security reports are);
  the name and logo are covered by the new `TRADEMARKS.md`.
- Every source file starts with an SPDX licence identifier and copyright line, added by
  `scripts/licence_headers.py` and checked by a pre-commit hook and a test. Rendered reports are
  unchanged.
- A test checks that no runtime dependency has a GPL (other than LGPL), AGPL, SSPL or
  non-commercial licence.
- Release tags are signed, and `docs/RELEASING.md` has a "Verifying a release" section.
- CircleCI runs the test suite with Smarter Testing: `.circleci/test-suites.yml` describes the
  pytest suite and the CircleCI job runs `circleci testsuite run "pytest"` in place of the
  starter job. Rerunning a failed workflow reruns only the failed tests, and results show on
  the job's Tests tab.
- Markdown is checked with markdownlint-cli2 in pre-commit and CI, with the rules in
  `.markdownlint-cli2.jsonc`; every document now follows them (one table style, fenced code with a
  language, links in angle brackets), and the generated result tables are written the same way.

### Fixed

- CodeQL: two unnecessary `del` statements in `prohori.ml.safety`'s scan stand-in, and two
  implicitly concatenated table headers in `scripts/generate_results_table.py`.
- `prohori.llm.evaluate record`: after a `--fresh` recording stops at the daily budget, the
  message says to continue without `--fresh` (running the same command again discarded it).
- The Kafka transport retries the broker's start-up errors (no leader or no coordinator yet,
  such as `NOT_LEADER_FOR_PARTITION` and `NOT_COORDINATOR`) on every call made at start-up, until
  the broker timeout; the Docker smoke test failed on them now and then.
- The LLM answer check accepts the network of a per-network alert (`203.0.113.0/24`); it was
  rejected as an unknown address.
- The Airflow stack test reads only the newest digest, so a run that crosses midnight UTC passes.
- **No lost events in the daylight-saving hour.** In `auth.log` without offsets, a local time in
  the hour repeated when the clocks go back was always read as its first occurrence, so the
  second half of that hour jumped back and the rules dropped it as late. It is now read as the
  second occurrence when the first would go back more than ten minutes before the previous line,
  and such lines are counted in the new `ambiguous_times` statistic. Sample:
  `samples/logs/auth-dst.log` (6 events, none late).
- **Bounded memory for huge alert counts.** `prohori incidents` and `triage` held every alert of
  a run. They now keep at most 1,000 per rule and entities and 10,000 of each severity (so a
  flood of low or medium alerts cannot crowd out a critical one); an incident that lost alerts
  says how many in its limitations, and the JSON summary reports `alerts_not_kept`. The `detect`
  table counts the alerts it does not show by severity.
  Ordinary runs are unchanged (the simulator's busiest rule and entities raise 14).
- **A restarted pipeline gives the same alerts and incidents as the live run.** The detector's
  idle flush and the incident stage's idle close (and both end-of-run releases) depended on
  wall-clock time, so a stage rebuilt from its topics could raise an alert the live run had not
  (nine failed sign-ins, a pause, three older ones: no alert live, a brute-force alert after a
  restart). Each decision is now written into the stage's own input topic as a control marker
  (`{"control": "flush", "stage": "detect", ...}` in `events`, `"close"` from `incidents` in
  `alerts`) and acted on when it is read back, live and on a rebuild alike. The sink and the
  other stage skip markers. Topics written by 1.0 have no markers and replay as before. A
  property test checks random interleavings on the memory, file and Kafka transports; see
  ADR-0034 and "Delivery guarantees" in `docs/PIPELINE.md`.
- The two Dockerfiles say `HEALTHCHECK NONE` on purpose: each service's health check lives in
  `docker-compose.yml`, because one image serves several roles. This closes Prowler's
  "No HEALTHCHECK defined" findings.
- The GitGuardian workflow no longer passes `github.event.base`, which push events don't have
  (it was always empty, and editors flagged it as an invalid context).
- The stage image builds again: an automatic update had moved it to Python 3.15, which Prohori
  does not support yet (no wheels for its dependencies). It is back on Python 3.13, and
  PostgreSQL is back on 17: version 18 cannot open a data volume written by 17. Dependency
  updates no longer propose new major versions of the images, or a new Python minor version.
- The Airflow backfill can be triggered from the form with `start` left empty (eight days ago):
  Airflow 3's form treated the parameter as required, so the *Trigger* button stayed disabled.
- The docs' DuckDB example queries the lite-mode database with the Python library the
  `pipeline` extra installs, and say that the `duckdb` command-line tool must be 2.0 or newer:
  older ones (1.5.x, still what some package managers install) cannot open the file.

## [1.0.1] - 2026-11-03

Fixes from a review of the whole project. The command line, the output formats and the rule
format are unchanged.

### Security

- Redaction now covers indicators' enrichment data: `--redact-ips` replaces the network
  (`203.0.113.0/24` became `[ip:...]/24`) and any address or email in provider data, and the
  fail-closed check searches it too. Account values are matched in any letter case and next to
  `@` (`alice@bastion`), and emails with non-ASCII letters are found.
- LLM analyst: enrichment values are fenced and capped; a payload still over
  `PROHORI_LLM_MAX_INPUT_TOKENS` after trimming is not sent (exit 1); `prohori ask` redacts the
  question with the incident's key; restored values are cleaned before display.
- The answer checks see through disguises: compressed IPv6 addresses, defanged and full-width
  addresses, unparsable dotted quads, detector ids in any case, Markdown link and image targets,
  scheme-less and non-https links, and backslash host tricks.
- Airflow: run parameters reach the task scripts only as quoted environment variables, so a
  backfill `start` value can no longer inject shell commands; `start` is checked by a pattern.
- Parsers remove control characters that JSON (``) or nginx (``) escapes decode to,
  so a log value cannot send terminal escape sequences to `parse`, `detect` or `incidents`.
- A sudo command line can no longer overwrite the target user or command recorded before it.
- `::/96` (IPv4-compatible IPv6) is never sent to enrichment services.
- Grafana's database role is read-only by default, with a 15-second statement timeout and at
  most five connections.
- A crash never prints local variables (Typer's `pretty_exceptions_show_locals` is off).
- Model files are hashed and loaded from the same bytes.

### Fixed

- A timestamp at the edge of the calendar (year 1 or 9999 with an offset) is a line error
  instead of crashing the whole run.
- The Docker stack no longer writes a partial incident when a stage is stopped between two parts
  of an attack: the detector and the incident stage rebuild their state on the next start
  instead of releasing it. A long rebuild keeps the stage healthy (heartbeat per batch).
- A shared address is one seen with more than ten accounts, as documented, rather than ten
  (field, value) pairs: an account known by id, name and email hash counts once.
- `report -o` and `triage -o` with a directory, a missing directory, or (for `report`) the
  incident file itself are usage errors (exit 2), checked before any work, instead of a
  traceback.
- One event with a future timestamp no longer stops `dbt build` from rebuilding every mart (the
  check is a warning).
- Lite mode flushes consumer positions and tailer checkpoints to disk before replacing them.
- An unparseable access-log request is kept as written (`...`) instead of decoded.
- `LLMSettings.load(environ={})` no longer falls back to the process environment.

### Added

- Releases sign a provenance attestation for the wheel and sdist; the bundle is attached to the
  GitHub release (`gh attestation verify`).
- An "All checks passed" CI job that fails when any other job fails, for branch protection.
- Dependabot also updates the digest-pinned images (stage, Airflow, Redpanda, PostgreSQL,
  Grafana) and the Airflow image's hash-pinned drivers.
- Documentation and Security links in the package metadata.

### Changed

- CI fails when `uv.lock` does not match `pyproject.toml` (`UV_LOCKED`), every job has a
  timeout, and the fuzzer and twine are pinned.
- Documentation: the docs index lists every document; corrected the model card's false-alert
  arithmetic, the threat model's dataset-hash claim, the LLM analyst's size cap, and stale
  README lines; ADR-0032.

## [1.0.0] - 2026-11-02

The first stable release: the batch core, machine learning and the streaming pipeline from
0.1 to 0.3, now with an opt-in LLM analyst, a threat model, performance measurements on a
million-line log and macOS in CI. The command line, the output formats and the rule format follow
semantic versioning from here on.

### Highlights

- An opt-in LLM analyst: `prohori explain` and `prohori ask`, with redaction before anything is
  sent, prompt-injection defences, answer checks and an offline evaluation.
- `docs/THREAT_MODEL.md`: assets, trust boundaries, threats, the control for each and the
  residual risks.
- `docs/PERFORMANCE.md`: throughput and peak memory on logs of more than a million lines.
- Every measured number in the README is generated from a result file.

### Added

- `scripts/benchmark.py` measures `incidents` on a million-line log in each format, lite mode and
  the demo, each in its own process, and writes `results/performance.json`; the tables in
  `docs/PERFORMANCE.md` and the README are generated from it.
- `docs/THREAT_MODEL.md`, linked from `SECURITY.md`.
- `docs/LICENSES.md` completed: the Gemini API terms, every Python dependency and extra with its
  licence from the package metadata, Airflow's drivers, and what the container image on GitHub
  Packages redistributes.
- macOS in CI (Python 3.13), and the release's wheel check and install-from-PyPI check on Linux,
  Windows and macOS. Both fail if `prohori demo` takes longer than a minute.
- A CI check that the core packages (schema, parsers, rules, enrichment, incidents, reports,
  command line) keep at least 85 % test coverage.
- The README's worked example, the flow-model findings, the cross-dataset sentence and the LLM
  evaluation's case counts are generated from the sample incident and the result files; a test
  pins the README's rule and scenario counts to the code.
- The opt-in LLM analyst (`docs/LLM_ANALYST.md`, ADR-0028): `prohori explain INCIDENT` explains
  an incident in plain language.
  - Off by default (`PROHORI_LLM_PROVIDER=none`): nothing is sent and the command says so.
  - Providers `none`, `mock` and `gemini`, the last through the official `google-genai` SDK in
    the `llm` extra, with a configurable model (default `gemini-3.5-flash-lite`).
  - What is sent is an allow-list of fields with account names, ids and emails replaced by
    keyed pseudonyms (`--mask-ips` for addresses too), no event descriptions from the logs, and
    a size cap. Nothing is sent if any replaced value would remain. `--show-payload` prints it
    without sending.
  - A daily request budget, a timeout and no automatic retries. A local summary is shown
    whenever the provider cannot answer, saying why and whether anything was sent.
  - A reminder on every free-tier request that Google may use what is sent.
- Grounded answers and prompt-injection defences for the LLM analyst (ADR-0029):
  - `prohori ask "QUESTION"` answers from ATT&CK and the runbooks, optionally about an incident
    (`-f`); offline it shows the best-matching sources;
  - BM25 retrieval over every active Enterprise ATT&CK v20.0 technique (shortened descriptions
    built from the pinned STIX bundle by `scripts/build_attack_corpus.py`) and the runbooks;
    `explain` now gives the model the incident's techniques and runbook actions as sources;
  - values that can carry log content are fenced with a random nonce, and the fence cannot be
    forged or closed from inside;
  - answers citing an address, email, pseudonym, incident, rule or technique not in the
    incident's identity fields or the sources, or linking anywhere but attack.mitre.org, are
    rejected in favour of the local answer;
  - read-only tools (knowledge search, one technique, one alert) with a call limit
    (`--max-tool-calls`);
  - an injection fixture suite with instructions hidden in user agents, usernames and paths.
- An offline evaluation of the LLM analyst (`docs/LLM_ANALYST.md#evaluation`, ADR-0030):
  - 30 cases with truth labels from the simulator: 15 attacks, 7 false positives and 8
    incidents with an instruction hidden in a user agent, a request path or a username;
  - a hand-written reference for each, with the indicators and points a good answer covers and
    the statements that would be false;
  - `python -m prohori.llm.evaluate record` saves answers once (a real model resumes where its
    daily budget stopped it); `score` replays them through the same checks offline and writes
    `results/llm_eval.json`;
  - factual errors, indicators named, points covered and whether injections were followed,
    for the model's answer and for what the analyst is shown; the tables in the docs and the
    README are generated from the results;
  - baselines: the local summary, the mock and a scripted model that obeys every injection;
  - one recorded run of Gemini (gemini-3.5-flash-lite): all 30 answers passed the checks with
    no factual error by these measures, every reference indicator named, 84 of 89 points
    covered and no injection followed.

### Changed

- Development status: Production/Stable. `SECURITY.md` supports 1.0.x.

### Fixed

- Lite mode on Windows: saving a consumer position could fail with "access denied" when another
  process, such as a virus scanner, briefly had the file open, which stopped a long replay. The
  rename is now retried for up to about two seconds.
- The mock LLM provider failed on an incident whose user agent contained `</incident>`.

- Docker stack start-up: a stage whose new Kafka consumer still found a just-created topic
  unknown crashed and restarted, which could make `prohori pipeline up` report the stack
  unhealthy. The topic's offsets are now asked for again until the broker knows it.

## [0.3.0] - 2026-11-02

### Added

- Scheduled jobs with Apache Airflow 3.3.2 (`pipeline/airflow/`, `docs/ORCHESTRATION.md`,
  ADR-0027), in the stack's new `orchestration` profile (`prohori pipeline up --orchestration`,
  Airflow on <http://127.0.0.1:18080>):
  - `prohori_backfill`: replays the eight simulated scenarios with their labels and builds the
    marts;
  - `prohori_data_quality`: hourly `dbt build` and a freshness check on the events;
  - `prohori_nightly_evaluation`: retrains the flow models and fails if recall drops below the
    minimum;
  - `prohori_incident_digest`: a daily digest of incidents, rules and dead letters;
  - `prohori_enrichment_refresh`: keeps the incident stage's enrichment cache current, offline
    unless API keys are configured.
- `prohori pipeline digest`, `check-recall` and `refresh-enrichment`, the commands the jobs run.
- DAG integrity tests (imports, cycles, settings) in a Linux CI job with Airflow installed, and
  a Docker smoke test that runs every DAG in the stack.
- The Docker image on GitHub Packages, `ghcr.io/utshabasak/prohori`, for linux/amd64 and
  linux/arm64 with a provenance attestation, published by the release workflow.

- Grafana dashboards in the Docker stack (`pipeline/grafana/`, `docs/DASHBOARD.md`, ADR-0026),
  provisioned from files and open without a login at <http://127.0.0.1:13000>:
  - **Overview**: events, alerts and incidents over time, rule hits, top source addresses and the
    latest incidents, from the raw tables, so it fills right after a replay;
  - **Detection quality**: rule precision, time to detect each simulated attack, detection
    latency, top sources and flow-model performance, from the dbt marts;
  - **Pipeline health**: time since the last stored event, rows stored per minute, table sizes
    and dead letters;
  - a read-only `grafana` database role, created by a new one-shot `warehouse-init` service;
  - `prohori pipeline up` and `status` print the dashboards' address;
  - tests for the dashboard definitions, and Docker smoke-test checks that run every panel's
    query through Grafana.

- Warehouse models with dbt (`pipeline/dbt/`, `docs/WAREHOUSE.md`, ADR-0025), built on the
  lite-mode DuckDB file and on the Docker stack's PostgreSQL:
  - staging and intermediate views and nine marts: daily attack counts, alerts per rule and day,
    top source addresses, incident durations, rule precision, per-alert and per-rule detection
    latency, time to detect each simulated attack, and flow-model performance over time;
  - 68 data-quality checks (keys, nulls, accepted values, ranges, duplicates, cross-table
    consistency, future timestamps, dead letters) and source freshness on `stored_at`;
  - `prohori pipeline load-labels` (simulator ground truth per event) and
    `prohori pipeline load-results` (flow-model evaluations), both idempotent;
  - `scripts/build_lite_warehouse.py` and a `dbt (DuckDB)` CI job that checks rule precision
    against the simulator's own evaluation; the Docker smoke test builds the models on
    PostgreSQL;
  - a `stored_at` column on every warehouse table, and the table definitions shared by both
    databases in `prohori.pipeline.tables`.

- The Docker stack (`pipeline/docker-compose.yml`): Redpanda, PostgreSQL and one container per
  pipeline stage, with digest-pinned images, health checks, memory limits (about 3.3 GB) and
  ports on 127.0.0.1 only:
  - a Kafka transport (confluent-kafka) with one partition per topic, synchronous commits, an
    idempotent producer whose flush fails on any delivery error, and topics created with
    unlimited retention;
  - a PostgreSQL sink (psycopg 3) writing a `raw` schema with `ON CONFLICT DO NOTHING`; both
    sinks now replace NUL characters and retry a rejected batch row by row, turning rows the
    database still rejects into dead letters;
  - `prohori pipeline up`, `status` and `down`; `prohori pipeline run --stage` for one stage per
    container, with a heartbeat file and `--idle-close`; `replay --bootstrap` and
    `tail --bootstrap` to publish into the stack;
  - a Docker smoke test (`PROHORI_DOCKER_TESTS=1`) and a `Docker stack` workflow that runs it on
    Linux;
  - ADR-0024, the Docker section of `docs/PIPELINE.md` and the pipeline software licences in
    `docs/LICENSES.md`.

- Streaming pipeline in lite mode (`prohori.pipeline`, `pipeline` extra with DuckDB), running
  the batch core continuously without Docker:
  - topics `raw-logs`, `events`, `alerts`, `incidents` and `dead-letter` with keyed JSON
    messages, and a transport protocol with in-memory and file (JSON Lines) implementations;
  - consumers normalise -> detect -> incidents and a DuckDB sink, with at-least-once delivery,
    writes keyed by content-derived ids (a replay or redelivery adds no rows), duplicate events
    dropped before the rule engine, and dead letters for unparseable lines and malformed
    messages, with counters;
  - incidents close once their alert group can no longer grow; the stream's incidents equal
    those of `prohori incidents` for every simulator scenario (integration test, replayed
    twice);
  - a rotation-aware file tailer (rename and truncate rotation, saved positions, Windows file
    sharing so writers can still rotate) and a file replayer;
  - `prohori pipeline replay FILE...` and `prohori pipeline tail FILE...`, with graceful
    shutdown and a table of counters;
  - `docs/PIPELINE.md` and ADR-0023.
- `LineParser.parse_raw` parses one line without resetting the parser.

### Changed

- The incident builder's event memory ignores an event it has already seen before updating the
  sign-in history, so a replayed event cannot count twice.

### Fixed

- Docker stack start-up: PostgreSQL's health check connects over TCP, so it no longer passes
  while the first start is still initialising the database, and the Kafka transport waits until
  every topic has a leader before using it.

## [0.2.0] - 2026-10-31

Machine learning, evaluated honestly: anomaly detection on your own logs, and intrusion-detection
models on two public flow datasets with leakage controls, a model card and a cross-dataset test.

### Highlights

- `--models` on `detect`, `incidents` and `triage`: anomaly detectors flag source IPs that behave
  unlike the rest of the log; their alerts join the incidents.
- Leakage-controlled UNSW-NB15 and CIC-IDS-2017 preparation, gradient boosting and Isolation
  Forest flow models, SOC metrics (PR-AUC, recall at frozen thresholds, false alerts per 10,000
  flows, per-class recall) and `docs/MODEL_CARD.md`.
- A cross-dataset test showing that the flow models do not transfer between the datasets.
- `prohori score FLOWS --model NAME` for scoring a CSV of flows with a saved model.

### Added

- Leakage-controlled preparation of the UNSW-NB15 and CIC-IDS-2017 flow datasets for the
  machine-learning track (`prohori.ml`, behind the `ml` extra):
  - `scripts/download_datasets.py` lists the datasets with their licences and citations,
    downloads CIC-IDS-2017 only when asked (checked against a pinned size and SHA-256 before it is
    opened, then extracted member by member), prints the manual steps for UNSW-NB15, verifies
    the files and prints a cleaning report.
  - Chunked CSV reading with fixed column types and a Parquet cache keyed by the raw file's hash.
  - Cleaning that drops identifier, address, port, time and label-derived columns, relabels
    "Attempted" CIC-IDS-2017 flows as benign, removes duplicates and conflicting rows, removes
    official test rows that also occur in training, and fits imputation and category encoding on
    the training split only. A leakage check runs on every prepared dataset.
  - Synthetic fixture datasets in `tests/fixtures/ml/` with the real headers.
  - `docs/DATASETS.md` and ADR-0019.
- The first flow detectors and their evaluation (`python -m prohori.ml.train`):
  - Gradient boosting (supervised) and an Isolation Forest trained on benign flows only, with
    fixed settings.
  - Thresholds chosen on the validation split for 1 % and 0.1 % false-positive rates and
    frozen; the test split is scored once per seed.
  - PR-AUC, ROC-AUC, the test false-positive rate reached, recall, precision, false alerts per
    10,000 flows and recall per attack class, as mean and standard deviation over seeds 0-2.
    Accuracy is not reported.
  - Uncleaned and no-TTL variants that show the effect of the leakage controls.
  - Results for both datasets in `results/ml_*.json`, tables generated into
    `docs/MODEL_CARD.md` and the README, and models saved outside git with a SHA-256 sidecar
    and a warning that model files are pickles.
  - `docs/MODEL_CARD.md` and ADR-0020.
- A cross-dataset test (`python -m prohori.ml.transfer`): models trained on one dataset's twelve
  common features (a documented, lossy mapping) and scored on the other. Gradient boosting's
  ROC-AUC falls from 0.95 and 1.00 to 0.64 and 0.61, and its 1 % threshold flags 42 % and 60 % of
  the other dataset's benign flows; results in `results/ml_cross.json` and the model card
  (ADR-0021).
- `prohori score FLOWS --model NAME`: score a CSV of flows with a saved model and list the
  flagged flows (`--fpr`, `--top`, `-f json`, `--exit-zero`); needs the `ml` extra and says so
  when it is missing.
- `--no-cache` for `prohori.ml.train` and `prohori.ml.transfer`: neither read nor write the
  Parquet cache.
- Anomaly detection on your own logs: `--models` on `detect`, `incidents` and `triage` cuts the
  events into five-minute windows per source IP, computes thirteen behaviour features and flags
  unusual windows with a robust z-score (base install) and an Isolation Forest (`ml` extra).
  Model alerts (`detector_kind: model`) join the incidents with a limitation and a review action.
- `python -m prohori.ml.logeval` compares the detectors with the rules on the simulator's
  attacks; cut-offs were chosen on the default variants and frozen before the held-out variants
  were scored. Results in `results/ml_logs.json` and `docs/ANOMALY.md` (ADR-0022): on the
  held-out variants the detectors catch 15 to 17 of 40 attacks against 36 for the rules, none
  that the rules miss, with 0 to 0.35 false alerts a run against 6.5.

### Changed

- The release workflow no longer creates the GitHub release, so none of its jobs can write to the
  repository; maintainers create it with one command (`docs/RELEASING.md`).
- The clones badge's data branch is published with `peaceiris/actions-gh-pages`; the workflow's
  top-level token is read-only.

### Fixed

- The UNSW-NB15 partition files are pinned to the size and SHA-256 of the published files, and
  the dataset documentation has the measured effect of cleaning them.

## [0.1.0] - 2026-10-27

First public release: the batch core, from a log file to scored incidents and shareable reports,
offline by default.

### Highlights

- `prohori demo`: simulated attacks triaged offline in seconds, with no configuration.
- `prohori triage FILE`: parse, detect, enrich, build incidents and write a report per incident.
- Parsers for Linux `auth.log`, nginx/Apache access logs and JSON Lines (app layout or a field
  mapping), into one typed event schema.
- 15 YAML detection rules with fixtures, runbooks and ATT&CK v20.0 tags, run by a stateful engine
  (thresholds, windows, sequences, time of day).
- Optional IP enrichment (GeoLite2, AbuseIPDB, VirusTotal) that never sends private or
  documentation addresses, with caching and rate limits.
- Incidents with a points-based score and its breakdown, confidence and limitations; reports in
  Markdown, self-contained HTML, JSON and CSV, with fail-closed redaction.
- A labelled attack simulator and published per-rule precision and recall, including held-out
  variants that show where the rules miss.

### Added

- Release workflow (`.github/workflows/release.yml`): tag-triggered build, `twine check`, wheel
  smoke tests on Linux and Windows, TestPyPI, PyPI after a maintainer's approval (trusted
  publishing, no tokens), a GitHub release with the changelog section, and an install-from-PyPI
  check. Documented in `docs/RELEASING.md`.
- `prohori triage FILE|-`: parse, detect, enrich (offline unless `--online`), build incidents and
  write `incidents.jsonl`, one report per incident (`--format md|html|json|csv`) and
  `summary.md`; `--redact` / `--redact-ips` redact every file with one key per run.
- `prohori demo`: simulates an account takeover, an SSH brute force and a web scan, triages them
  offline with no configuration and shows whether every expected rule fired.
- `prohori version` shows the ATT&CK release and a fingerprint of the built-in rule set.
- Command-line reference `docs/CLI.md`, sample reports in `docs/examples/`, a terminal capture of
  the demo (`docs/images/demo.svg`) and `scripts/generate_examples.py` to regenerate them.
- Golden tests for the table output of the main commands, a `--help` test for every command and
  an end-to-end test (simulator, triage, incidents) against the simulator's ground truth.
- Log simulator (`prohori.simulate`) and `prohori simulate SCENARIO --seed N --out DIR
  [--variant default|heldout] [--set NAME=VALUE] [--list]`: eight labelled attack scenarios
  (SSH brute force, password spraying, credential stuffing, refresh-token reuse, account takeover
  with a payout change, web scanning, injection attempts, admin misuse) in realistic benign
  background activity, as `auth.log`, access-log or app-JSON files with per-line labels and a
  manifest. Byte-identical for the same seed; documentation IP ranges only.
- Rule evaluation: `scripts/evaluate_rules.py` writes per-rule precision and recall for the
  default and held-out variants to `results/rules_eval.json`; `scripts/generate_results_table.py`
  puts the tables in `docs/SIMULATOR.md`.
- Time-of-day matching in rules: a `timezone` key and the `time.hour`, `time.weekday` and
  `time.minute_of_day` fields.
- Built-in rule PRH-ADMIN-002: admin actions between 22:00 and 07:00 (Asia/Dhaka), with fixtures
  and a runbook (15 built-in rules in total).
- Runbook actions starting with `For SSH,` or `For the web app,` are shown only for incidents
  with that kind of event.
- Incident reports (`prohori.reports`) and `prohori report INCIDENT [-f md|html|json|csv]`:
  header, summary, timeline, indicators with enrichment, entities, evidence, ATT&CK mapping,
  score breakdown, recommended actions, confidence and limitations, and an appendix with input
  and rule-file SHA-256 hashes and versions. HTML is one self-contained file with a strict
  Content-Security-Policy; Markdown escapes every value; CSV cells cannot become formulas.
  Documented in `docs/REPORTS.md`.
- `--redact` and `--redact-ips`: account names, ids, email hashes, emails and optionally IP
  addresses become keyed pseudonyms (HMAC-SHA256, random key per run); the command refuses to
  write a report that would still contain an original value.
- `Incident.provenance` (tool version, input files with SHA-256, rules fired with rule-file
  SHA-256, enrichment mode), filled in by `prohori incidents`; `TimelineEntry.account` and
  `TimelineEntry.source_ip`.
- Sample incident `samples/incidents/INC-ee7c8818fbb34989.json`.
- `jinja2` is now a core dependency.
- Incident builder (`prohori.incidents`) and `prohori incidents FILE|-`: alerts that share an IP,
  account, request or session within a time gap become one incident, with a points-based score
  and its breakdown, severity, confidence, ATT&CK mapping (with the ATT&CK version), a timeline,
  enriched indicators, recommended actions from the runbooks, and limitations. Sign-in novelty
  (a new IP or client for an account) is incident context from a bounded per-account history.
  Shared IP addresses stop linking alerts after 10 accounts. Enrichment is offline unless
  `--online` is given. Documented in `docs/INCIDENTS.md`.
- `Incident.attack_version` and `prohori.schema.incident_id()` (deterministic incident ids).
- Sample `samples/logs/account-takeover.jsonl`: brute force, sign-in, 2FA disabled, payout change.
- IP enrichment (`prohori.enrich`) and `prohori enrich IP... [--offline]`: providers for local
  MaxMind GeoLite2 databases (`prohori[geoip]` extra), AbuseIPDB and VirusTotal, a bundled
  synthetic fixture for offline runs, a SQLite cache with TTLs, daily budgets, a token bucket,
  bounded retries and timeouts. Private, reserved and documentation addresses are never sent to
  external services. Documented in `docs/ENRICHMENT.md`; third-party terms in `docs/LICENSES.md`.
- `httpx` is now a core dependency.
- `prohori detect FILE|-`: parse a log file and run the built-in rules plus any `--rules PATH`,
  with table or JSON Lines output, out-of-order tolerance (`--lateness`) and exit code 3 when
  alerts are found (`--exit-zero` to disable).
- Built-in rules PRH-ABUSE-001, PRH-ADMIN-001, PRH-WEB-001 to 004 and PRH-SSH-001, with fixtures
  and runbooks (14 built-in rules in total).
- `urldecode` rule modifier: percent-decode a field before matching.
- Built-in rules PRH-AUTH-001 to 004, PRH-SESS-001, PRH-ACCT-001 and PRH-AUTHZ-001, each with
  fixtures (including real log lines through the parsers) and a runbook in `prohori/runbooks/`.
- ATT&CK tags verified against Enterprise ATT&CK v20.0 (`prohori.rules.attack`), with
  `scripts/verify_attack.py` to re-check the list against the official STIX data.
- Stateful rule engine (`prohori.rules.engine`): single-pass evaluation of stateless rules,
  `aggregate` thresholds (count, distinct, ratio; sliding and tumbling windows) and `sequence`
  rules, with a reorder buffer for out-of-order events, protection against bogus future
  timestamps, and bounded state with eviction counters.
- Rule test harness and `prohori rules test`: each rule runs against its `<rule>.tests.yml`
  fixtures (generated event timelines or real log lines through a parser).
- Detection rule format (`prohori.rules`): YAML rules with selections, field modifiers
  (`contains`, `startswith`, `endswith`, `re`, `cidr`, `gt`/`gte`/`lt`/`lte`, `exists`, `all`,
  `cased`), wildcards, a boolean `condition` language, and `aggregate` / `sequence` blocks that are
  validated now and evaluated by the upcoming stateful engine. Documented in `docs/RULES.md`.
- Safe rule loading: size, depth and node limits, safe YAML only, no anchors or aliases, and every
  error reported with file, line and path.
- Rule regular expressions run on RE2 (`google-re2`), so matching time is linear in the input and
  no pattern can hang a run.
- `prohori rules list` and `prohori rules validate`.
- `prohori parse FILE|-`: parse and normalise logs with format detection, table or JSON Lines
  output, a parse summary with error examples, and exit codes (`0` ok, `1` every line failed,
  `2` usage error).
- `access_log` parser for nginx and Apache combined/common log formats, with custom patterns
  and query strings kept in `extra.query`.
- `app_json` parser for application security events in JSON Lines.
- `generic_json` parser driven by a validated YAML field-mapping file.
- Sample access, application and generic JSON logs, and a sample mapping file.
- `pyyaml` and `rich` as core dependencies.
- Parser framework (`prohori.parsers`): bounded binary line reading, sanitising of control,
  ANSI and invisible characters, per-run statistics with error examples, and a parser registry.
- `auth_log` parser for Linux `auth.log` / `secure`: sshd logins, invalid users, too many
  authentication failures, disconnects, `pam_unix` and sudo lines; RFC 3164 and RFC 3339
  timestamps with year inference, New Year rollover and configurable timezone.
  Documented in `docs/PARSERS.md`.
- Synthetic sample logs in `samples/logs/`.
- Atheris fuzz harness for the parser, run in CI.
- `tzdata` dependency on Windows for IANA timezone support.
- Common schema (`prohori.schema`): immutable `Event`, `Alert` and `Incident` models with UTC-only
  timestamps, IPv4/IPv6 validation, truncation of untrusted text, deterministic ids, dotted-path
  field access and JSON / JSON Lines helpers. Documented in `docs/SCHEMA.md`.
- `pydantic` as a core dependency.
- Project skeleton: `src/` layout package with typed, importable subpackages.
- `prohori` command-line entry point with `--version` and `version`.
- Tooling: uv, Ruff, mypy (strict), pytest with coverage, pre-commit with secret scanning.
- Continuous integration on Linux and Windows for Python 3.11 to 3.14, CodeQL and Dependabot.
- Contributor, security and code-of-conduct documents.
- OpenSSF Scorecard workflow, README status badges and a project wiki.

[Unreleased]: https://github.com/UtshaBasak/Prohori/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/UtshaBasak/Prohori/compare/v1.12.0...v2.0.0
[1.12.0]: https://github.com/UtshaBasak/Prohori/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/UtshaBasak/Prohori/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/UtshaBasak/Prohori/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/UtshaBasak/Prohori/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/UtshaBasak/Prohori/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/UtshaBasak/Prohori/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/UtshaBasak/Prohori/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/UtshaBasak/Prohori/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/UtshaBasak/Prohori/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/UtshaBasak/Prohori/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/UtshaBasak/Prohori/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/UtshaBasak/Prohori/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/UtshaBasak/Prohori/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/UtshaBasak/Prohori/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/UtshaBasak/Prohori/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/UtshaBasak/Prohori/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/UtshaBasak/Prohori/releases/tag/v0.1.0
