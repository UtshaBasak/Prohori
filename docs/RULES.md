# Detection Rules

Prohori rules are YAML files, one rule per file. The format is **inspired by
[Sigma](https://github.com/SigmaHQ/sigma)** but is smaller and adds thresholds and sequences.
It is **not** Sigma-compatible.

```bash
prohori rules validate path/to/rules/   # every problem with file and line; exit 1 if any invalid
prohori rules list path/to/rules/       # valid rules with severity, status and ATT&CK tags
prohori rules list                      # the built-in rules
prohori rules test path/to/rules/       # run each rule against its fixtures
prohori detect samples/logs/auth.log    # run the rules over a log file
```

Both commands accept files and directories (searched recursively for `*.yml` and `*.yaml`) and
`--format json`. Exit codes: `0` all valid, `1` at least one invalid rule, `2` invalid usage.

> **Status.** Rules are loaded, validated, compiled and evaluated (stateless, `aggregate` and
> `sequence`), tested against fixtures with `prohori rules test`, and run over log files with
> `prohori detect`. 158 built-in rules ship today.

## Running rules: `prohori detect`

`prohori detect FILE` parses a log file (or `-` for standard input) and runs the rules over it.

```bash
prohori detect samples/logs/auth.log                  # built-in rules, alerts as a table
prohori detect access.log --format json > alerts.jsonl  # one alert per line, summary on stderr
prohori detect app.jsonl --rules my-rules/            # built-in rules plus your own
prohori detect app.jsonl --rules my-rules/ --no-builtin
```

| Option | Meaning |
| -------- | --------- |
| `--rules PATH` | Extra rule file or directory, run together with the built-in rules (repeatable) |
| `--no-builtin` | Run only the rules given with `--rules` |
| `--format table\|json` | Table of alerts and a summary, or JSON Lines alerts on stdout with a JSON summary on stderr |
| `--lateness 5m` | How far out of order events may arrive and still count (default `5m`; `0` for none). Later events are dropped and counted as late |
| `--exit-zero` | Exit 0 even when alerts are found |
| `--limit 100` | Table only: show at most this many alerts (the earliest) and count the rest; `0` shows all. The table keeps at most this many alerts in memory, so a log with millions of alerts stays cheap to scan. JSON output always has every alert and writes each one as it is raised |
| `--parser`, `--year`, `--timezone`, `--mapping`, `--pattern`, `--keep-query` | As for `prohori parse` |

Exit codes: `0` no alerts, `3` alerts found, `1` every non-blank line failed to parse or a rule
file is invalid (nothing is run with a partial rule set), `2` invalid usage or input.

Events dated more than one day after the current time are dropped and counted as future events,
so one bogus timestamp cannot stall detection for the rest of the file.

## Built-in rules

Run `prohori rules list` for the current set. Each rule ships with a fixture file, a runbook and
verified ATT&CK tags.

| Id | Severity | Detects | Logic |
| ---- | ---------- | --------- | ------- |
| PRH-AUTH-001 | high | Brute-force sign-ins from one IP | >= 10 app or SSH sign-in failures per `source.ip` (or `source.host`) in 5 min (sliding) |
| PRH-AUTH-002 | high | Password spraying or credential stuffing | app sign-in failures for >= 5 distinct `user.email_hash` per `source.ip` (or `source.host`) in 10 min |
| PRH-AUTH-003 | critical | Successful sign-in after many failures | >= 5 failures then a success, same `source.ip` (or `source.host`), within 15 min |
| PRH-AUTH-004 | high | Account lockouts across many accounts | `auth.lockout` for >= 3 distinct `user.id` per `log_source` in 15 min |
| PRH-AUTH-005 | high | Failed sign-ins for one account from many addresses | app or SSH failures of one existing account from >= 4 distinct addresses (or host names) in 1 h |
| PRH-AUTH-006 | high | Slow password guessing on one account | >= 20 app or SSH failures of one existing account in 24 h (sliding) |
| PRH-AUTH-007 | medium | Failed sign-ins for many accounts from one network | failures of >= 26 distinct existing accounts per `source.ip_prefix` (IPv4 /24, IPv6 /48) in 1 h |
| PRH-AUTH-008 | high | Failed sign-ins for many accounts from many addresses | failures of >= 38 distinct existing accounts **and** from >= 38 distinct addresses per `log_source` in 1 h |
| PRH-AUTH-009 | medium | Sign-ins for unknown accounts from many addresses | app failures for unknown accounts from >= 10 distinct addresses per `log_source` in 1 h (experimental) |
| PRH-AUTH-010 | critical | Successful sign-in after many failures on one account | >= 14 failures of one account from any addresses, then a success, within 1 h |
| PRH-AUTH-011 | medium | Failed sign-ins for many accounts across the site | failures of >= 38 distinct existing accounts per `log_source` in 1 h, from any addresses (experimental, from 1.3) |
| PRH-AUTH-012 | medium | Failed sign-ins never followed by a success, across the site | failures of >= 12 distinct existing accounts per `log_source` in 1 h, each with no success of the same account from the same address within 30 min (experimental, from 1.3; alerts 30 min after the failures) |
| PRH-SESS-001 | high | Refresh-token reuse (probable stolen token) | every `session.refresh.reuse_detected` event |
| PRH-ACCT-001 | high | Sensitive account change shortly after sign-in | sign-in success, then a password, payout number or two-step change, same `user.id`, within 30 min |
| PRH-AUTHZ-001 | medium | Authorisation denials across many resources | `authz.denied` for >= 5 distinct `http.path` per `source.ip` in 10 min |
| PRH-ABUSE-001 | medium | Rate-limit bursts or bot-check failures | >= 20 `ratelimit.exceeded` / `turnstile.failed` per `source.ip` in 5 min |
| PRH-ADMIN-001 | high | Admin role granted | every `admin.role.granted` event |
| PRH-ADMIN-002 | medium | Admin action at an unusual hour | any admin event from 22:00 to 06:59 in `Asia/Dhaka` (`time.hour`) |
| PRH-WEB-001 | medium | Web scanning | 403/404 responses for >= 10 distinct `http.path` per `source.ip` in 5 min |
| PRH-WEB-002 | medium | Injection patterns in request paths | >= 3 requests per `source.ip` in 10 min whose URL-decoded path or query contains SQL injection, traversal or XSS markers |
| PRH-WEB-003 | medium | Scanner or empty user agent at a high rate | >= 30 requests per `source.ip` in 1 min with a scanning-tool or empty user agent |
| PRH-WEB-004 | medium | Probes for sensitive files and admin tools | >= 3 distinct sensitive paths (`/.env`, `/.git/`, `/wp-login.php`, ...) per `source.ip` in 10 min |
| PRH-SSH-001 | high | SSH invalid-user storm | >= 5 invalid-user attempts or MaxAuthTries disconnects per `source.ip` (or `source.host`) in 10 min |
| PRH-IDS-001 | high | Suricata alert, severity 1 | every `ids.alert` event with `event.severity: high` (experimental) |
| PRH-IDS-002 | medium | Suricata alert, severity 2 | every `ids.alert` event with `event.severity: medium` (experimental) |
| PRH-IDS-003 | low | Suricata alert, severity 3 or above | every `ids.alert` event with `event.severity: low` (experimental) |
| PRH-NET-001 | medium | Port scan from one address | TCP connections that were not established to >= 25 distinct `destination.port` per `source.ip` in 5 min (experimental) |
| PRH-NET-002 | medium | Large outbound transfer | one outbound connection with `extra.bytes_out` >= 500 MB (experimental) |
| PRH-NET-003 | low | Long outbound connection | one outbound connection with `extra.duration` >= 8 h (experimental) |
| PRH-NET-004 | medium | A program nobody vouches for waits for calls from the network | `prohori.network.waits` from the service's look at the open ports every 20 seconds (experimental, from 1.10) |
| PRH-WIN-001 | high | Windows sign-in failures from one source | >= 10 `windows.logon.failure` (4625) per `source.ip` (or `source.host`, or `extra.workstation`) in 5 min |
| PRH-WIN-002 | high | Windows sign-in failures for many accounts from one source | 4625 for >= 5 distinct `user.name` per source in 10 min |
| PRH-WIN-003 | critical | Windows sign-in after many failures from one source | >= 5 failures then a success (4624), same source, within 15 min |
| PRH-WIN-004 | high | Account added to a Windows administrators group | every 4728/4732/4756 for Administrators (S-1-5-32-544), Domain, Schema or Enterprise Admins (-512, -518, -519) |
| PRH-WIN-005 | high | Windows Security log cleared | every 1102 (experimental) |
| PRH-WIN-006 | high | Windows account lockouts across many accounts | 4740 for >= 3 distinct `user.name` per `log_source` in 15 min (experimental) |
| PRH-WIN-007 | high | Defender real-time protection turned off | every Defender 5001 (`defender.realtime.disabled`) |
| PRH-WIN-008 | high | A high-risk Windows protection was switched off | `windows.protection.weakened` from the service's daily checkup with `extra.risk` high (experimental) |
| PRH-WIN-009 | medium | A Windows protection was weakened | the same with `extra.risk` medium or low (experimental) |
| PRH-WIN-010 | high | Prohori's audit log no longer verifies | `prohori.audit.broken` from the service's daily check of its own log (experimental) |
| PRH-WIN-011 | high | An AI agent's instruction or settings file was tampered with | `prohori.agent_file.tampered` from the service's half-hourly look at the agent's files (experimental) |
| PRH-WIN-012 | high | An MCP server's tools changed after approval | `prohori.mcp.server_suspended` from the MCP proxy, through the service (experimental) |
| PRH-WIN-013 | high | An AI agent's processes deleted many files | 100 `file.deleted` events within a minute from one agent's process tree (`extra.agent_root`, from the service's process attribution), rebuildable folders and the temporary folder left out (experimental) |
| PRH-WIN-014 | high | An AI agent's processes changed a key or credential folder | `file.created`, `file.modified` or `file.deleted` from an agent's process tree in `.ssh`, `.aws`, `.azure`, `.config\gcloud`, `.kube`, `.gnupg`, `.docker` or a Startup folder (experimental) |
| PRH-WIN-015 | medium | An AI agent's processes changed files outside its project folder | A file event of an agent's process tree that the service tagged `extra.agent_outside`: the first delete, or new program or script, per folder outside the project (experimental) |
| PRH-WIN-016 | medium | An AI agent's processes reached a host off its network allow-list | A `dns.query` or `network.connection` of an agent's process tree that the service tagged `extra.agent_destination`: the first per host off the agent's `guard.network` list (experimental) |
| PRH-WIN-017 | medium | A browser extension can do more than before | `prohori.extension.changed` from the service's hourly look at the browser extensions (experimental) |
| PRH-WIN-018 | medium | A downloaded program without a trusted signature was started | `process.created` that the service tagged `extra.download_first_run`: the program carries the mark of the web and no signature Windows trusts (experimental) |
| PRH-WIN-019 | low | A program nobody vouches for was started for the first time | `process.created` that the service tagged `extra.trust: untrusted`: no trusted signature, in a folder where any program may put files (experimental, from 1.6) |
| PRH-WIN-020 | high | A program pretends to be a part of Windows | `process.created` that the service tagged `extra.trust: imitation`: the name of one of Windows' own programs, elsewhere and without a trusted signature (experimental, from 1.6) |
| PRH-SPY-005 | high | A program opened a file with false passwords or keys | `file.accessed` that the service tagged `extra.decoy: read`: one of the files of `prohori decoys place` (experimental, from 1.9) |
| PRH-SPY-006 | high | A program may read the memory of your browser | `process.accessed` that the service tagged (`extra.reads_browser`): a browser opened with the right to read its memory, by a program nobody vouches for or one that runs what somebody else wrote (experimental, from 1.10, needs Sysmon) |
| PRH-SPY-007 | high | A program nobody vouches for follows your keyboard | `prohori.keyboard.followed`: Windows' own report of a keyboard hook, of raw input in the background or of asking for the keys again and again, by a program without a trusted signature or one that runs what somebody else wrote (experimental, from 1.10) |
| PRH-WIN-021 | high | Something odd was set to start by itself | `prohori.startup.added` from the service's half-hourly comparison: a new or changed entry that starts a script, a hidden command or a program nobody vouches for, or replaces one of Windows (experimental, from 1.6) |
| PRH-WIN-022 | medium | A setting that decides where your browser goes was changed | `prohori.browsing.changed` from the same comparison: a proxy, a set DNS server, a hosts entry for a known site, or a browser policy (start page, search, forced extension) is new or different (experimental, from 1.6) |
| PRH-WIN-023 | high | An account became an administrator of this PC | `prohori.administrator.added` from the same comparison of the Administrators group (experimental, from 1.9) |
| PRH-WIN-024 | high | Microsoft Defender found malware on this PC | `defender.malware.detected`, event 1116 (experimental, from 1.10) |
| PRH-WIN-025 | medium | Remote Desktop was switched on | `prohori.remote_desktop.on` from the service's half-hourly comparison (experimental, from 1.10) |
| PRH-WIN-026 | medium | A new account was made on this PC | `windows.account.created`, Security 4720 (experimental, from 1.10) |
| PRH-WIN-027 | medium | A program for remote access runs here for the first time | `prohori.remote_access.first`: a process start whose program is a known remote-access tool never seen here before (experimental, from 1.10) |
| PRH-WIN-028 | high | A command that hides or fetches something was put into the Run window | `prohori.run.pasted` from Windows' list of what was typed into the Run window and the Explorer's address bar (experimental, from 1.10) |
| PRH-PROC-001 | high | PowerShell started with an encoded command | `process.created` of PowerShell with `-EncodedCommand` (or an abbreviation) and a Base64 argument |
| PRH-PROC-002 | high | An Office application or browser started a shell | `process.created` of a shell or script host whose `process.parent.name` is Word, Excel, PowerPoint, Outlook, OneNote, Access, Publisher or a browser |
| PRH-PROC-003 | medium | New Windows service | a service `ImagePath` written (Sysmon 13), or `sc.exe create` |
| PRH-PROC-004 | critical | Credential store read by an unusual process | `lsass.exe` opened with memory-read rights by a process outside a short list of Windows ones, or `reg.exe save` of the SAM, SECURITY or SYSTEM hive |
| PRH-EXEC-001 | high | A document reader, mail or chat program started a script | `process.created` of a shell or script host under a PDF reader or mail program, or of a script host or batch file under a chat or archive program (experimental, from 1.6) |
| PRH-EXEC-002 | high | A Windows tool was used to download a file | `process.created` of `certutil`, `bitsadmin`, `certreq`, `MpCmdRun` or `desktopimgdownldr` with their download switch and a web address, also renamed (Sysmon's original file name) (experimental, from 1.6) |
| PRH-EXEC-003 | high | A Windows tool ran code from the internet or from its command line | `mshta`, `regsvr32`, `rundll32`, `wmic` or a quiet `msiexec` with a web address, a network path or a script on the command line, or `wmic` starting a program (experimental, from 1.6) |
| PRH-EXEC-004 | high | A server program or Windows management started a shell | a shell or script host whose parent is a web server, a database server, `wmiprvse.exe` or `scrcons.exe` (experimental, from 1.6) |
| PRH-EXEC-005 | medium | A command line saved a program from the internet in a temporary folder | `curl` or `wget` writing a program or script to Temp, AppData, ProgramData or the Public user (experimental, from 1.6) |
| PRH-EXEC-006 | high | PowerShell started hidden with an encoded command, or to run code from the internet | PowerShell with a hidden window and an encoded command, or fetching text and running it at once; four official installers are left out when they are the whole command (experimental, from 1.6) |
| PRH-EXEC-007 | high | PowerShell command line written to hide what it does | backticks inside words, text from tiny pieces or character numbers, shuffled format strings, reversed text, or Base64 decoded and run (experimental, from 1.6) |
| PRH-EXEC-008 | high | A PowerShell script ran code straight from the internet | a script block (4104) that fetches text and runs it in the same line; four official installers are left out when they are the whole script (experimental, from 1.6) |
| PRH-EXEC-009 | medium | A PowerShell script was written to hide what it does | a script block with backticks inside words, text from tiny pieces or character numbers, shuffled format strings, or Base64 decoded and run in one line (experimental, from 1.6) |
| PRH-EXEC-010 | high | A PowerShell script loaded a program into memory | a script block that loads an assembly from bytes, or asks for memory that can be run and starts it (experimental, from 1.6) |
| PRH-EXEC-011 | high | A PowerShell script tampered with Windows' protection | a script block that switches a part of Defender off, adds an exclusion, or touches the script-scanning or event-tracing interface (experimental, from 1.6) |
| PRH-PRIV-001 | high | A user's program started another one as SYSTEM | `process.created` at SYSTEM integrity whose parent ran under another account (Sysmon), except under Windows' own service programs (experimental, from 1.6) |
| PRH-PRIV-002 | high | Windows' administrator prompt was bypassed or prepared to be | a command written to the user's registry where auto-elevated Windows tools look, or a shell started by such a tool (experimental, from 1.6) |
| PRH-INJ-001 | high | A program ran its code inside another program | a remote thread (Sysmon 8) in a browser, Explorer or a sign-in process, or one that loads a library (experimental, from 1.6) |
| PRH-INJ-002 | high | A program loaded a library that may have been put under it | `process.image_loaded` that the service tagged (`extra.side_loaded`): an unsigned library with the name of one of Windows' own from a folder where any program may write, or one beside a copy of a program of Windows (experimental, from 1.10, needs Sysmon) |
| PRH-DRV-001 | high | Windows loaded a driver without a valid signature | `driver.loaded` (Sysmon 6) unsigned or with a withdrawn signature (experimental, from 1.6) |
| PRH-DRV-002 | high | A driver nobody vouches for was added to this PC | `prohori.driver.unsigned` from the service: a new or replaced driver with no trusted signature in the file or in a catalogue (experimental, from 1.7) |
| PRH-DRV-003 | medium | A driver you had is now signed by somebody new | `prohori.driver.signer_changed`: another signer than before, who vouches for no other driver here (experimental, from 1.7) |
| PRH-DRV-004 | low | The first driver of a maker new to this PC | `prohori.driver.new_maker`: a new driver whose signer vouches for no other driver here; once for each (experimental, from 1.7) |
| PRH-RANSOM-001 | critical | Windows' own backups or repair tools were being destroyed | a command or script that deletes Windows' copies of files or the list of backups, or switches start-up repair off (experimental, from 1.6) |
| PRH-RANSOM-002 | critical | A program changed or deleted a decoy file | a file event on one of the hidden files that `prohori decoys place` puts among your own (experimental, from 1.6) |
| PRH-RANSOM-003 | high | One program deleted many documents and pictures | >= 100 `file.deleted` of documents, pictures or films in users' folders by one process in 1 min, except Explorer and the temporary folder (experimental, from 1.6) |
| PRH-RANSOM-005 | critical | A program replaces documents by unreadable files | `prohori.files.scrambled`: one program deleted 12 documents within a minute, and most new files beside them are random (experimental, from 1.9) |
| PRH-RANSOM-006 | high | All of Windows' shadow copies vanished at once | `prohori.shadows.gone` from the service's look every 15 minutes (experimental, from 1.9) |
| PRH-RANSOM-007 | critical | Many documents were made unreadable and renamed | `prohori.files.renamed`: the drive's journal tells of 12 documents with a strange ending within a minute, and most new files there are random (experimental, from 1.10) |
| PRH-FILE-001 | medium | A file you watch was changed | `prohori.file.watched` from the service's comparison of the files the policy names under `watch` (experimental, from 1.10) |
| PRH-RANSOM-004 | high | Most of your protected files changed or vanished at once | `prohori.vault.mass_change`, which the service makes when over half of at least 50 known files of the vault's folders are gone or different (experimental, from 1.6) |
| PRH-SPREAD-001 | high | One program connected to several computers of your network | `network.connection` of one process to >= 5 distinct local addresses that answered, on ports of file sharing, remote control or administration in 5 min (experimental, from 1.6) |
| PRH-SPREAD-002 | medium | One program connected to many ports of one computer | `network.connection` of one process to >= 10 distinct ports of one other address that answered, in 1 min (experimental, from 1.6) |
| PRH-SPREAD-003 | medium | A program or script was written to another computer or as an automatic start of a drive | `file.created` of a program or script on a network path, or an `autorun.inf` at the top of a drive, except by Explorer (experimental, from 1.6) |
| PRH-SPREAD-004 | medium | Another computer tried many ports of this PC | `network.blocked` (Windows Firewall's log, read by the service) from one `source.ip` to >= 15 distinct ports in 5 min (experimental, from 1.6) |
| PRH-SPREAD-005 | medium | Many computers tried to reach this PC at once | `network.blocked` from >= 20 distinct `source.ip` in 1 min (experimental, from 1.6) |
| PRH-SPREAD-006 | medium | A program was started from a stick or a disk image | `process.created` that the service tagged (`extra.from_drive`): no trusted signature, or a script on the drive started with a program of Windows (experimental, from 1.10) |
| PRH-SPREAD-007 | high | A program puts programs onto a stick | `file.created` that the service tagged (`extra.onto_drive`): a program, script or shortcut written onto a stick by a program nobody vouches for, or by a script (experimental, from 1.10, needs Sysmon) |
| PRH-SPREAD-008 | medium | One computer opened very many connections to a service of this PC | >= 100 inbound `network.connection` from one `source.ip` to one program in 2 min (experimental, from 1.10, needs Sysmon) |
| PRH-C2-001 | high | A program nobody vouches for reports to the same address at regular times | `prohori.beacon.found`, which the service makes from `network.connection` events: >= 9 visits of an unsigned program in an open folder at nearly equal distances of 5 s to 4 h (experimental, from 1.6) |
| PRH-C2-002 | high | A program that mines cryptocurrency was started or looked up its pool | options of a mining program on the command line, or a `dns.query` for a known pool, except by a browser (experimental, from 1.6) |
| PRH-C2-003 | high | One program looked up many names that do not exist | >= 20 distinct unknown names (`extra.query_status` 9003) by one process in 5 min, except names of the local network (experimental, from 1.6) |
| PRH-C2-004 | medium | One program opened a flood of connections to one address | >= 200 `network.connection` of one process to one address outside the local network in 1 min (experimental, from 1.6) |
| PRH-C2-005 | high | A program nobody vouches for reached an address on a blocklist | `network.connection` or `dns.query` that the service found on a downloaded list (`extra.blocklisted`), by a program without a trusted signature (experimental, from 1.10, needs Sysmon and `prohori intel update`) |
| PRH-C2-006 | medium | A program reached an address on a blocklist | the same, by any other program (experimental, from 1.10, needs Sysmon and `prohori intel update`) |
| PRH-C2-007 | high | A program nobody vouches for looked up names a machine made up | >= 5 distinct `extra.generated_name` by one process in 10 min (experimental, from 1.10, needs Sysmon) |
| PRH-LIMIT-001 | medium | A program used more of the PC than your policy allows | `prohori.quota.exceeded`, which the service makes when a process stays over a quota of the policy for its whole time (experimental, from 1.6) |
| PRH-SPY-001 | high | A program that is not the browser read its saved passwords or sign-ins | `file.accessed` (Security 4663) of a browser's password or cookie file, or of Windows' saved credentials, by a program that is not an installed browser, Windows or Defender (experimental, from 1.7) |
| PRH-SPY-002 | medium | A program from an open folder read your key files | `file.accessed` (4663) in `.ssh`, `.aws`, `.azure`, `.kube`, `gcloud` or Docker's settings by a program in a folder where any program may put files (experimental, from 1.7) |
| PRH-SPY-003 | high | A program nobody vouches for used your camera or microphone | `prohori.sense.used` (from Windows' own notes, read by the service every 5 s) of a program without a trusted signature in an open folder (experimental, from 1.7) |
| PRH-SPY-004 | low | A program used your camera or microphone for the first time | the same of any other program that was never seen with that device; once for each (experimental, from 1.7) |
| PRH-LAN-001 | high | Your router suddenly answers from other hardware | `prohori.network.router_changed` from the service: the router's address belongs to other hardware than 15 s before, in the same network (experimental, from 1.7) |
| PRH-LAN-002 | high | A Wi-Fi you know is protected less than before | `prohori.network.wifi_weaker`: the Wi-Fi in use has a known name and weaker protection than ever seen (experimental, from 1.7) |
| PRH-LAN-003 | medium | A certificate authority was added to those your PC trusts | `prohori.trust.authority_added`: a new entry in the trusted authorities of the PC or the user, except those Windows brings along (experimental, from 1.7) |
| PRH-LAN-004 | low | You are in a Wi-Fi without a password | `prohori.network.wifi_open`, once for each name (experimental, from 1.10) |
| PRH-LAN-005 | low | A certificate authority your PC trusted was removed | `prohori.trust.authority_removed`: one that had been added before (experimental, from 1.10) |
| PRH-BOOT-001 | high | Another program than Windows' own started this PC | `prohori.boot.loader_unknown` from the service: the firmware's own log names a boot program that was not seen before and is none of Windows' copies (experimental, from 1.7) |
| PRH-BOOT-002 | high | A program nobody vouches for lies where the PC starts from | `prohori.boot.file_unknown`: a new or changed `.efi` file on the EFI partition that is none of Windows' copies and has no trusted signature (experimental, from 1.7) |
| PRH-BOOT-003 | high | The PC's firmware changed without an update | `prohori.boot.firmware_changed`: the measured firmware differs while its version is the same, or Secure Boot's master key (PK) differs (experimental, from 1.7) |
| PRH-BOOT-004 | low | The firmware was updated, or a new card takes part in the start | `prohori.boot.updated`: another firmware version, or a program from a card not seen before (experimental, from 1.7) |
| PRH-DEV-001 | medium | A keyboard this PC has never seen was plugged in | `prohori.device.keyboard` from the service: a new model of keyboard while the PC runs, a minute or more after its start; once for each (experimental, from 1.7) |
| PRH-DEV-002 | high | A card was added while the screen was locked | `prohori.device.card_locked`: a new device on the PCI bus, Thunderbolt included, while the screen is locked (experimental, from 1.7) |
| PRH-DEV-003 | low | A device was used with this PC for the first time | `prohori.device.new`: a new model of disk, USB network card or card, or a keyboard added while the PC was off (experimental, from 1.7) |
| PRH-STORY-001 | critical | Several different signs of an attack belong together | `prohori.story.grown` from the service: medium or higher alerts of 3 different kinds in one [story](ENDPOINT.md#one-story); once for each (experimental, from 1.8) |
| PRH-SELF-002 | high | So many events came at once that Prohori missed some | `prohori.self.flooded`: a sensor's queue ran over; at most once an hour (experimental, from 1.8) |
| PRH-SELF-003 | high | A log that Prohori reads fell silent | `prohori.self.blinded`: a log that was read before cannot be read for 30 seconds (experimental, from 1.8) |
| PRH-SELF-004 | medium | Prohori's policy lets more through than before | `prohori.self.policy_weaker` when the policy is read: a lower mode, a playbook or limit less, or a new exception (experimental, from 1.8) |
| PRH-SELF-005 | high | Prohori was ended while the PC ran on | `prohori.self.killed` at the next start of the service: no stop, shutdown or sleep was recorded, and Windows has run since before the last sign of life (experimental, from 1.8) |
| PRH-LNX-001 | high | A server program of Linux started a shell | a shell whose parent is a web server, PHP, a database or a similar program; Linux (experimental, from 1.8) |
| PRH-LNX-002 | medium | A script from the internet went straight into a Linux shell | `curl` or `wget` handed to a shell by a pipe or as an argument; Linux (experimental, from 1.8) |
| PRH-LNX-003 | high | A Linux shell was connected to another computer | a shell tied to a network device, `nc`, `socat` or a socket of an interpreter; Linux (experimental, from 1.8) |
| PRH-LNX-004 | high | A program started from memory or a hidden folder on Linux | a program in shared memory, without a file, or in a hidden folder below `/tmp` or `/var/tmp`; not AppImage; Linux (experimental, from 1.8) |
| PRH-LNX-005 | high | A protection of Linux was switched off | the firewall, AppArmor, SELinux, the audit log or Prohori stopped, or all firewall rules thrown away; Linux (experimental, from 1.8) |
| PRH-LNX-006 | high | Logs or the command history of Linux were removed | `rm`, `shred` or `truncate` on system logs or a command history; the journal cut to nothing; Linux (experimental, from 1.8) |
| PRH-LNX-007 | medium | A Linux program was made to run as its owner | `chmod` with the setuid mark, not started by a package manager; Linux (experimental, from 1.8) |
| PRH-LNX-008 | medium | A Linux account was made an administrator | an account put into `sudo`, `wheel`, `docker` and the like, or made with the number 0; Linux (experimental, from 1.8) |
| PRH-LNX-009 | high | The file with the passwords of Linux was read or copied | a tool that shows or copies files with `/etc/shadow` on its command line; Linux (experimental, from 1.8) |
| PRH-LNX-010 | medium | A new key to sign in with was added on Linux | `prohori.signin_key.added` from the service's half-hourly comparison of every `authorized_keys`; Linux (experimental, from 1.11) |
| PRH-LNX-011 | medium | A new account that can sign in was made on Linux | `prohori.account.added` from the same comparison of the accounts with a shell; Linux (experimental, from 1.11) |
| PRH-MAC-001 | high | The Mac's own malware scanner found something | `xprotect.malware.detected`, which XProtect tells through `eslogger`; macOS 13 and later (experimental, from 1.11) |
| PRH-AWS-001 | high | AWS console sign-in failures from one address | >= 5 failed `aws.signin.console_login` per `source.ip` in 10 min (experimental) |
| PRH-AWS-002 | critical | AWS console sign-in after many failures from one address | >= 3 failed console sign-ins, then a successful one, from the same `source.ip` within 30 min (experimental) |
| PRH-AWS-003 | high | AWS root user signed in or used an access key | `extra.identity_type: Root` with a successful console sign-in or a long-term access key, not invoked by an AWS service (experimental) |
| PRH-AWS-004 | high | MFA removed from an AWS IAM user | `aws.iam.deactivate_mfa_device` or `aws.iam.delete_virtual_mfa_device`, successful (experimental) |
| PRH-AWS-005 | high | AWS access key created for another user | successful `aws.iam.create_access_key` with `extra.for_other_user` (experimental) |
| PRH-AWS-006 | high | CloudTrail logging stopped or a trail deleted | `aws.cloudtrail.stop_logging` or `aws.cloudtrail.delete_trail`, successful or not (experimental) |
| PRH-AWS-007 | medium | Many different AWS calls denied for one identity | `event.reason: access_denied` for >= 8 distinct `extra.event_name` per `user.id` in 10 min (experimental) |
| PRH-AWS-008 | high | AWS security group opened to the whole internet | successful `aws.ec2.authorize_security_group_ingress` (or, from 1.3, `modify_security_group_rules`) with `extra.world_ports` other than only 80 and 443 (experimental) |
| PRH-AWS-009 | medium | CloudTrail event selectors changed | `aws.cloudtrail.put_event_selectors`, `put_advanced_event_selectors` or `put_insight_selectors` (experimental, from 1.3) |
| PRH-AWS-010 | medium | AWS S3 bucket deleted | successful `aws.s3.delete_bucket`; the trail's own bucket cannot be told apart (experimental, from 1.3) |
| PRH-AWS-011 | medium | Many S3 objects read by one identity | successful `aws.s3.get_object` data events for >= 100 distinct `extra.object_key` per `user.id` in 10 min (experimental, from 1.3) |
| PRH-AWS-012 | low | AWS Lambda function code or configuration changed | successful `aws.lambda.create_function*`, `update_function_code*` or `update_function_configuration*`, except by a role session from an OpenID Connect provider (a CI/CD pipeline) or by CloudFormation (experimental, from 1.3) |
| PRH-AZ-001 | medium | Azure role assigned | successful `azure.authorization.roleassignments.write` (experimental, from 1.3) |
| PRH-AZ-002 | high | Azure diagnostic setting or activity log alert deleted | successful `azure.insights.diagnosticsettings.delete`, `azure.insights.activitylogalerts.delete` or `azure.aadiam.diagnosticsettings.delete` (experimental, from 1.3) |
| PRH-GCP-001 | medium | Google Cloud IAM policy changed | successful `gcp.*.set_iam_policy` (experimental, from 1.3) |
| PRH-GCP-002 | medium | Google Cloud service account key created | successful `gcp.iam.create_service_account_key` (experimental, from 1.3) |
| PRH-GCP-003 | high | Google Cloud log sink deleted or changed | `gcp.logging.delete_sink` or `gcp.logging.update_sink`, successful or not (experimental, from 1.3) |

An "existing account" leaves out failures with `event.reason: unknown_user` (an SSH invalid user,
an email the app does not know): there is nothing to take over, and scanners produce them all
day. Accounts are matched by `user.id`, else `user.name`, else `user.email_hash`.

## How each rule was tested

A rule that works on its own examples may still be wrong in daily use. This table says for each one what more was done. "Simulated attacks" counts attacks caught among honest activity, "held-out" the same attack done slower or from
more places. "Live" means GitHub's machines, with a harmless imitation of the attack.

<!-- rule-proof:start -->
Generated by `scripts/proof.py` from the result files: of 158 rules 38 were scored on simulated attacks, 24 measured in a live drill, 16 raised in a live test, and 80 have examples only. Do not edit by hand.

| Rule | Proof | What it showed, or why there is no more |
| ---- | ----- | -------------------------------------- |
| PRH-ABUSE-001 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-ACCT-001 | Simulated attacks | 10 of 10 attacks (held-out: 10 of 10, 10 of 10); 1506 false alerts |
| PRH-ADMIN-001 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 15 false alerts |
| PRH-ADMIN-002 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AUTH-001 | Simulated attacks | 20 of 20 attacks (held-out: 0 of 20, 0 of 20); 0 false alerts |
| PRH-AUTH-002 | Simulated attacks | 10 of 10 attacks (held-out: 5 of 10, 0 of 10); 0 false alerts |
| PRH-AUTH-003 | Simulated attacks | 10 of 10 attacks (held-out: 5 of 10, 5 of 10); 0 false alerts |
| PRH-AUTH-004 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 4 of 5); 0 false alerts |
| PRH-AUTH-005 | Simulated attacks | 0 of 5 attacks (held-out: 0 of 5, 5 of 5); 0 false alerts |
| PRH-AUTH-006 | Simulated attacks | 0 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-AUTH-007 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 0 of 5); 0 false alerts |
| PRH-AUTH-008 | Simulated attacks | 0 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-AUTH-009 | Simulated attacks | 0 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-AUTH-010 | Simulated attacks | 0 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AUTH-011 | Simulated attacks | 0 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AUTH-012 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-AUTHZ-001 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AWS-001 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AWS-002 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 0 of 5); 0 false alerts |
| PRH-AWS-003 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-AWS-004 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 15 false alerts |
| PRH-AWS-005 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 15 false alerts |
| PRH-AWS-006 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AWS-007 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AWS-008 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-AWS-009 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-AWS-010 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-AWS-011 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-AWS-012 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-AZ-001 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-AZ-002 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-BOOT-001 | Examples only | Would change how the test machine starts, which then may not come back |
| PRH-BOOT-002 | Live drill | 8 times: median 41.1 s, slowest 41.2 s |
| PRH-BOOT-003 | Examples only | Would change how the test machine starts, which then may not come back |
| PRH-BOOT-004 | Examples only | Would change how the test machine starts, which then may not come back |
| PRH-C2-001 | Live drill | 8 times: median 51.4 s, slowest 51.8 s |
| PRH-C2-002 | Live test | `test_linux_service_live.py` |
| PRH-C2-003 | Examples only | Would flood a network or somebody's name server |
| PRH-C2-004 | Examples only | Would flood a network or somebody's name server |
| PRH-C2-005 | Live drill | 8 times: median 3.9 s, slowest 4.1 s |
| PRH-C2-006 | Examples only | Tried with a made-up service only |
| PRH-C2-007 | Live drill | 8 times: median 4.8 s, slowest 5.2 s |
| PRH-DEV-001 | Examples only | Needs a real device to be plugged in |
| PRH-DEV-002 | Examples only | Needs a real device to be plugged in |
| PRH-DEV-003 | Examples only | Needs a real device to be plugged in |
| PRH-DRV-001 | Examples only | Would change how the test machine starts, which then may not come back |
| PRH-DRV-002 | Live drill | 8 times: median 63.0 s, slowest 63.8 s |
| PRH-DRV-003 | Examples only | Would change how the test machine starts, which then may not come back |
| PRH-DRV-004 | Examples only | Would change how the test machine starts, which then may not come back |
| PRH-EXEC-001 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-002 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-003 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-004 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-005 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-006 | Live drill | 8 times: median 1.5 s, slowest 1.5 s |
| PRH-EXEC-007 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-008 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-009 | Live drill | 8 times: median 1.0 s, slowest 1.5 s |
| PRH-EXEC-010 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-EXEC-011 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-FILE-001 | Live drill | 8 times: median 60.8 s, slowest 60.8 s |
| PRH-GCP-001 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-GCP-002 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-GCP-003 | Examples only | Needs a cloud account of its own; the examples follow the provider's published log forms |
| PRH-IDS-001 | Examples only | Needs a network sensor (Suricata or Zeek) and traffic for it |
| PRH-IDS-002 | Examples only | Needs a network sensor (Suricata or Zeek) and traffic for it |
| PRH-IDS-003 | Examples only | Needs a network sensor (Suricata or Zeek) and traffic for it |
| PRH-INJ-001 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-INJ-002 | Live drill | 8 times: median 1.8 s, slowest 1.9 s |
| PRH-LAN-001 | Examples only | Needs another router or Wi-Fi than the test machine has |
| PRH-LAN-002 | Examples only | Needs another router or Wi-Fi than the test machine has |
| PRH-LAN-003 | Live drill | 8 times: median 8.5 s, slowest 15.6 s |
| PRH-LAN-004 | Examples only | Needs another router or Wi-Fi than the test machine has |
| PRH-LAN-005 | Examples only | Tried with a made-up service only |
| PRH-LIMIT-001 | Examples only | Tried with a made-up service only |
| PRH-LNX-001 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-LNX-002 | Live test | `test_linux_service_live.py` |
| PRH-LNX-003 | Live test | `test_linux_service_live.py` |
| PRH-LNX-004 | Live test | `test_linux_service_live.py` |
| PRH-LNX-005 | Examples only | Would switch off a protection of the test machine that later tests need |
| PRH-LNX-006 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-LNX-007 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-LNX-008 | Examples only | Would change accounts or rights of the test machine; not tried there yet |
| PRH-LNX-009 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-LNX-010 | Examples only | Would change accounts or rights of the test machine; not tried there yet |
| PRH-LNX-011 | Examples only | Would change accounts or rights of the test machine; not tried there yet |
| PRH-MAC-001 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-NET-001 | Examples only | Needs a network sensor (Suricata or Zeek) and traffic for it |
| PRH-NET-002 | Examples only | Needs a network sensor (Suricata or Zeek) and traffic for it |
| PRH-NET-003 | Examples only | Needs a network sensor (Suricata or Zeek) and traffic for it |
| PRH-NET-004 | Live drill | 8 times: median 6.0 s, slowest 10.7 s |
| PRH-PRIV-001 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-PRIV-002 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-PROC-001 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 30 false alerts |
| PRH-PROC-002 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-PROC-003 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 15 false alerts |
| PRH-PROC-004 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-RANSOM-001 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-RANSOM-002 | Live drill | 32 times: median 1.5 s, slowest 3.1 s |
| PRH-RANSOM-003 | Examples only | Its count was not waited for in a live test; a stricter rule speaks before it |
| PRH-RANSOM-004 | Examples only | Tried with a made-up service only |
| PRH-RANSOM-005 | Live drill | 8 times: median 2.5 s, slowest 3.0 s |
| PRH-RANSOM-006 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-RANSOM-007 | Live drill | 8 times: median 2.6 s, slowest 4.1 s |
| PRH-SELF-002 | Examples only | Tried with a made-up service only |
| PRH-SELF-003 | Examples only | Tried with a made-up service only |
| PRH-SELF-004 | Examples only | Tried with a made-up service only |
| PRH-SELF-005 | Live test | `test_linux_service_live.py` |
| PRH-SESS-001 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-SPREAD-001 | Examples only | Would flood a network or somebody's name server |
| PRH-SPREAD-002 | Live drill | 8 times: median 3.5 s, slowest 3.5 s |
| PRH-SPREAD-003 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-SPREAD-004 | Examples only | Would flood a network or somebody's name server |
| PRH-SPREAD-005 | Examples only | Would flood a network or somebody's name server |
| PRH-SPREAD-006 | Live drill | 8 times: median 0.8 s, slowest 1.4 s |
| PRH-SPREAD-007 | Examples only | Needs a real device to be plugged in |
| PRH-SPREAD-008 | Examples only | Would flood a network or somebody's name server |
| PRH-SPY-001 | Live drill | 8 times: median 1.1 s, slowest 1.2 s |
| PRH-SPY-002 | Examples only | Would have to run the attack's own command or program (safety rule R9) |
| PRH-SPY-003 | Live drill | 8 times: median 5.4 s, slowest 6.3 s |
| PRH-SPY-004 | Examples only | Tried with a made-up service only |
| PRH-SPY-005 | Live drill | 8 times: median 1.4 s, slowest 1.7 s |
| PRH-SPY-006 | Live drill | 8 times: median 1.8 s, slowest 1.8 s |
| PRH-SPY-007 | Live drill | 8 times: median 3.3 s, slowest 3.5 s |
| PRH-SSH-001 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-STORY-001 | Examples only | Tried with a made-up service only |
| PRH-WEB-001 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-WEB-002 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-WEB-003 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-WEB-004 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-WIN-001 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-WIN-002 | Simulated attacks | 5 of 5 attacks (held-out: 0 of 5, 0 of 5); 0 false alerts |
| PRH-WIN-003 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-WIN-004 | Simulated attacks | 5 of 5 attacks (held-out: 5 of 5, 5 of 5); 0 false alerts |
| PRH-WIN-005 | Examples only | Would change accounts or rights of the test machine; not tried there yet |
| PRH-WIN-006 | Examples only | Would change accounts or rights of the test machine; not tried there yet |
| PRH-WIN-007 | Examples only | Would switch off a protection of the test machine that later tests need |
| PRH-WIN-008 | Examples only | Would switch off a protection of the test machine that later tests need |
| PRH-WIN-009 | Live test | `test_checkup_service_live.py` |
| PRH-WIN-010 | Examples only | Tried with a made-up service only |
| PRH-WIN-011 | Live test | `test_checkup_service_live.py` |
| PRH-WIN-012 | Examples only | Tried with a made-up service only |
| PRH-WIN-013 | Live drill | 8 times: median 3.5 s, slowest 3.5 s |
| PRH-WIN-014 | Examples only | Tried with a made-up service only |
| PRH-WIN-015 | Live test | `test_sysmon_live.py` |
| PRH-WIN-016 | Live test | `test_sysmon_live.py` |
| PRH-WIN-017 | Live test | `test_checkup_service_live.py` |
| PRH-WIN-018 | Live drill | 8 times: median 1.5 s, slowest 1.5 s |
| PRH-WIN-019 | Live drill | 8 times: median 1.3 s, slowest 1.5 s |
| PRH-WIN-020 | Examples only | Tried with a made-up service only |
| PRH-WIN-021 | Examples only | The live test puts in such an entry and has it taken out; the alert itself was made by hand |
| PRH-WIN-022 | Examples only | Tried with a made-up service only |
| PRH-WIN-023 | Live test | `test_windows_logs_live.py` |
| PRH-WIN-024 | Live test | `test_windows_logs_live.py` |
| PRH-WIN-025 | Live test | `test_windows_logs_live.py` |
| PRH-WIN-026 | Live test | `test_windows_logs_live.py` |
| PRH-WIN-027 | Live test | `test_windows_logs_live.py` |
| PRH-WIN-028 | Live test | `test_windows_logs_live.py` |
<!-- rule-proof:end -->

No number here says how often a rule speaks falsely on your PC. Watch the alerts for some days before you let a policy act.

## Evasion-resistant rules: before and after

The 1.0 rules all count per source address, so an attacker who slows down or spreads over many
addresses stays under every threshold. PRH-AUTH-005 to PRH-AUTH-010 (1.1) count per account, per
network and per log instead. Their thresholds are **twice the most the benign background reaches
in the default variants**, chosen before any held-out variant was scored; the 1.0 rules' results
were frozen first so the comparison cannot drift, and a second held-out set (`heldout2`: rates
halved, sources doubled and spread over every network) was defined only after the rules were
fixed. The reasoning, the threshold table and what this does not show are in ADR-0036 and the
[case study](case-studies/evasion-resistant-rules.md).

Step 28c (ADR-0038) found the simulator itself unfair to the per-network rule: every customer
shared one documentation /24. **Address model 2** spreads customers over many networks; the
1.0 and step-28b rules were scored again on it and frozen as new baselines, the thresholds were
derived again with the same rule, and the rules were scored once. The table compares all three
rule sets on address model 2; the address-model-1 results stay below it for reference.

<!-- rules-compare:start -->
Generated from `results/rules_eval.json`, simulator address model 2: the frozen baselines (1.0 rules (addresses 2): 15 rules; 1.1 rules, step 28b (addresses 2): 21 rules) against today's 158 rules, 5 seeds per variant. Attacks caught by at least one of their expected rules. Do not edit by hand.

| Scenario | Held-out: 1.0 rules (addresses 2) | Held-out: 1.1 rules, step 28b (addresses 2) | Held-out: now | Held-out 2: 1.0 rules (addresses 2) | Held-out 2: 1.1 rules, step 28b (addresses 2) | Held-out 2: now |
| ---------- | -----: | -----: | -----: | -----: | -----: | -----: |
| account-takeover | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| admin-misuse | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| credential-stuffing | 0/5 | 5/5 | 5/5 | 0/5 | 5/5 | 5/5 |
| injection | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| password-spraying | 5/5 | 5/5 | 5/5 | 0/5 | 0/5 | 5/5 |
| ssh-bruteforce | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| token-reuse | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| web-scanning | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| **All attacks** | **35/40** | **40/40** | **40/40** | **30/40** | **35/40** | **40/40** |
| False-positive alerts on benign lines | 277 | 277 | 291 | 274 | 274 | 281 |

Default variants: 40/40 attacks caught with 295 false-positive alerts (1.0 rules (addresses 2)); 40/40 attacks caught with 295 false-positive alerts (1.1 rules, step 28b (addresses 2)); 40/40 attacks caught with 309 false-positive alerts (now).

Scenarios added after the baselines were frozen are left out of this comparison, so its totals stay comparable: `aws-intrusion`, `bot-abuse`, `id-probing`, `impossible-travel`, `lockout-campaign`, `windows-intrusion`, `windows-signin` (see the per-scenario results in docs/SIMULATOR.md).

For reference, the same comparison on address model 1 (frozen, not comparable with the table above: the simulator's background was different):

| Scenario | Held-out: 1.0 rules (addresses 1) | Held-out: 1.1 rules, step 28b (addresses 1) | Held-out 2: 1.0 rules (addresses 1) | Held-out 2: 1.1 rules, step 28b (addresses 1) |
| ---------- | -----: | -----: | -----: | -----: |
| account-takeover | 5/5 | 5/5 | 5/5 | 5/5 |
| admin-misuse | 5/5 | 5/5 | 5/5 | 5/5 |
| credential-stuffing | 0/5 | 5/5 | 0/5 | 5/5 |
| injection | 5/5 | 5/5 | 5/5 | 5/5 |
| password-spraying | 5/5 | 5/5 | 0/5 | 0/5 |
| ssh-bruteforce | 5/5 | 5/5 | 5/5 | 5/5 |
| token-reuse | 5/5 | 5/5 | 5/5 | 5/5 |
| web-scanning | 5/5 | 5/5 | 5/5 | 5/5 |
| **All attacks** | **35/40** | **40/40** | **30/40** | **35/40** |
| False-positive alerts on benign lines | 259 | 259 | 287 | 287 |

Default variants: 40/40 attacks caught with 295 false-positive alerts (1.0 rules (addresses 1)); 40/40 attacks caught with 295 false-positive alerts (1.1 rules, step 28b (addresses 1)).
<!-- rules-compare:end -->

Known limits, also stated in each rule's description:

- **Host names.** PRH-AUTH-001, PRH-AUTH-002, PRH-AUTH-003 and PRH-SSH-001 count a source by its
  host name when sshd logged one instead of an address (`UseDNS yes`). Whoever controls an
  address's reverse DNS chooses that name, so an attacker who changes it between attempts splits
  the count; an address and a host name of the same machine are counted separately too.

- **PRH-AUTH-002** counts accounts by `user.email_hash`, which the app security log provides.
  Failures without one (unknown-user attempts the app logs without a hash) and SSH logs are not
  counted; their volume still triggers PRH-AUTH-001.
- **PRH-ACCT-001** cannot tell whether the sign-in came from a new IP or client: rules keep no
  per-account history. It fires for every sensitive change within 30 minutes of a sign-in, so the
  analyst compares the sign-in IP and client with the account's usual ones.
- **PRH-AUTHZ-001** counts distinct paths. The app logs `http.route`; if that is a route template
  (`/api/orders/:id`), probing many ids of one route counts once.
- **PRH-WEB-002** inspects only the request line (path and query string), not bodies or headers.
  Its markers are basic signatures: obfuscated payloads are missed, and harmless URLs that contain
  the same text (a search for "union select") can match. It needs three matching requests, so a
  single manual attempt does not alert.
- **PRH-WEB-003** relies on the user agent; a scanner that sends a browser user agent is caught
  only by PRH-WEB-001, PRH-WEB-002 or PRH-WEB-004.
- **PRH-ADMIN-001** fires for every grant, planned or not.
- **PRH-ADMIN-002** uses the shop's local time (`timezone: Asia/Dhaka`) and fixed night hours.
  Other sites should copy the rule and set their own `timezone` and hours.

### Host rules (since 1.2)

Four starter rules use the host-activity fields (`process.*`, `registry.*`) from Sysmon and from
Windows 4688 process events ([PARSERS.md](PARSERS.md#sysmon-windows_security-and-sysmon)). They
are scored on the simulator's `windows-intrusion` scenario, whose fixtures and logs are
defanged: no command line runs anything, and the encoded commands decode to `Write-Output`.

- **PRH-PROC-001** matches every abbreviation PowerShell accepts for `-EncodedCommand`
  (`-e`, `-ec`, `-enc`, ... `-encodedcommand`, with `-` or `/`) followed by at least 16 Base64
  characters. A script passed in plain text (`-c "..."`) or a renamed PowerShell copy is not
  matched. Management agents that send encoded commands are its known false positive; the
  simulator's background has one every two hours.
- **PRH-PROC-002** needs the parent's name, which Sysmon event 1 and 4688 both give. A script
  started by Explorer (a `.js` file double-clicked from a zip) has no Office parent and is missed.
- **PRH-PROC-003** fires twice for one `sc.exe create` when Sysmon logs both the command and the
  registry write. Installers creating services are its known false positive (one per simulated
  day). Persistence through Run keys, scheduled tasks or WMI is not covered.
- **PRH-PROC-004** leaves out `svchost`, `wininit`, `csrss`, `lsm`, `services`, `wmiprvse`,
  `taskmgr`, `mrt`, `lsaiso` and `werfault` in `C:\Windows\System32` and Defender's `MsMpEng`;
  query-only access (`0x1000`) is not counted. Other security products need a suppression.

### Process-behaviour rules (from 1.6)

PRH-EXEC-001 to PRH-EXEC-011 look at how a program is started and at what PowerShell scripts do, not at its file, so a new file does not get past
them. The first seven read `process.created` from Sysmon (event 1) or Windows itself (4688 with command lines). They are
`experimental`: only PRH-EXEC-006 is met by a simulated attack (`windows-intrusion`), and none of them alerts on the
simulated working day.

- **They name their process** (`names_process: true`), so a playbook of the [endpoint policy](ENDPOINT.md#the-policy-file)
  can act on it. PRH-PROC-001 to PRH-PROC-004 still do not, and the new rules have a family of their own: a policy
  written for `PRH-PROC-*` does nothing new after an update (ADR-0116).
- **Renamed tools** are recognised by the original file name that Sysmon records; Windows' own event 4688 has none.
- **PRH-EXEC-004 watches a fixed list of parents.** "A shell without a person in front of it" also describes editors, Git,
  build tools and AI agents, so a general rule would alert all day.
- **PRH-EXEC-006 leaves out the official one-line installers** of uv, Claude Code, Bun and pnpm, and only when the whole
  command is that line. Other installers of this kind do alert.
- **PRH-EXEC-008 to PRH-EXEC-011 read the scripts themselves** (PowerShell's event 4104), however PowerShell was started, so
  they also see a line that somebody pasted into an open window. Without script block logging Windows records only
  scripts it finds suspicious itself; `prohori checkup` says whether it is on. The service adds the process that ran the
  script (ADR-0117); in a log file read with `prohori detect` that is not known.
- **Measured on one developer's PC:** 315 different scripts that Windows had recorded there as suspicious raised no alert.
- **What they miss:** a tool under another name when only 4688 is logged; a script past the first 8,192 characters
  of a part; a program that downloads by itself; PowerShell that saves a file first and starts it with a second command.

### Injection, privilege and driver rules (from 1.6)

PRH-PRIV-001, PRH-PRIV-002, PRH-INJ-001, PRH-INJ-002 and PRH-DRV-001 look for a program that takes more rights than it was given (ADR-0119).
They need Sysmon with Prohori's configuration; run `prohori service sysmon --install` again after an update to apply it. All
but the driver rule name their process. They are `experimental`: their false alarms on real PCs were not measured.

- **PRH-PRIV-001 compares accounts, not names,** so it works on a Windows in any language. An administrator's program after the
  prompt runs as that user and is not meant.
- **PRH-INJ-002** is about names. On one developer's PC, of 1,937 libraries beside programs in open folders 143 had the name of a library of Windows; 5 of those were
  not signed, all `vulkan-1.dll`, which is left out. A library with a name of its own beside an honest program is not told, nor one outside `C:\Users`,
  `C:\ProgramData` and the folders for temporary files, such as a mod in `D:\Games`.
- **PRH-SPY-006** leaves out signed programs, whoever started the browser itself, and Python and Node with the rights that lists of processes take, which include reading. So a script in these languages that asks for no more is
  missed. That a program could read does not prove that it did.
- **PRH-INJ-001** leaves out Windows' own programs, Defender and a program's own processes. Reading the memory of a
  browser is not logged: browsers and their helpers do it all day.
- **What they miss:** injection without a new thread, and holes that never start a program.

### Ransomware rules (from 1.6)

PRH-RANSOM-001 sees the step before the encryption (ADR-0121). It is `critical`, since the files are next. A program that
deletes the copies through Windows' own interface, without a command, is not seen. PRH-RANSOM-002 and PRH-RANSOM-003 see the
encryption itself, by a touched decoy or many deleted originals (ADR-0122); both need Sysmon with Prohori's configuration.

### AWS rules (since 1.2)

Eight rules read AWS CloudTrail ([PARSERS.md](PARSERS.md#cloudtrail)). They are experimental:
they are scored on the simulator's `aws-intrusion` scenario only, and their thresholds were set
before it was first scored (ADR-0047). They need management events, which every trail and the
free Event history record; data events (S3 objects, Lambda invocations) are not used.

- **PRH-AWS-001** and **PRH-AWS-002** count per address, because CloudTrail hides user names
  that do not exist. Guessing spread over several addresses, or slower than 5 in 10 minutes from
  one, is missed by PRH-AWS-001 (the held-out variants); PRH-AWS-002 still needs 3 failures from
  the address that then signs in.
- **PRH-AWS-003** fires on root console sign-ins and on calls made with a root access key, not on
  every call of a root console session (those use temporary keys), so one sign-in is one alert.
  The simulated attacker never has the root password, so it is not scored.
- **PRH-AWS-004** and **PRH-AWS-005** have known false positives that the simulator's background
  keeps on purpose: a developer replacing a phone, and the administrator rotating a service
  user's key. Their precision on the simulator is 50 %.
- **PRH-AWS-006** sees `StopLogging` and `DeleteTrail`. Leaving management events out with
  `PutEventSelectors`, or deleting the log bucket, is not covered (the held-out variant does the
  former and is missed).
- **PRH-AWS-007** counts distinct event names, so a misconfigured program denied the same call
  every few minutes does not add up. Enumeration slower than 8 calls in 10 minutes is missed.
- **PRH-AWS-008** reads `AuthorizeSecurityGroupIngress` only (not `ModifySecurityGroupRules`), and
  only `0.0.0.0/0` and `::/0`: the internet split into halves (`0.0.0.0/1` and `128.0.0.0/1`), as
  the held-out variant does, is missed.

### Windows rules (since 1.2)

The `windows_security` parser ([PARSERS.md](PARSERS.md#windows_security)) turns Windows Security
events into `windows.*` actions, and six rules use them. PRH-WIN-001 to PRH-WIN-004 are scored
on the simulator's `windows-signin` scenario (default and held-out); PRH-WIN-005 and PRH-WIN-006
are `experimental`, because the scenario does not exercise them. PRH-WIN-007 to PRH-WIN-028 watch
the PC itself; PRH-WIN-008 to PRH-WIN-012 and PRH-WIN-017 read events the Prohori service makes (its daily
checkup, [ENDPOINT.md](ENDPOINT.md#in-the-service); its looks at the AI agent's files and the browser extensions; the MCP
proxy's suspensions), so their fixtures give events, not log lines. PRH-WIN-013 to PRH-WIN-016
read events the service has tagged with the AI agent whose process tree made them, and (015,
016) with what the tree did outside its project or which new host it reached
([ENDPOINT.md](ENDPOINT.md#agents-process-trees)). PRH-WIN-018 reads program starts that the service
tagged as the first run of a downloaded program, and PRH-WIN-019 and PRH-WIN-020 those it judged by where the program came from.
PRH-WIN-021 to PRH-WIN-023 read the service's own events about a new start-up entry, a changed browsing setting and a new administrator,
and PRH-WIN-025, PRH-WIN-027 and PRH-WIN-028 those about Remote Desktop, the first start of a program for remote access and the Run window.

- **Thresholds** follow the sign-in rules of the web app and SSH (10 failures in 5 minutes,
  5 accounts in 10 minutes, 5 failures then a success in 15 minutes). The source is the client
  address, or the client's workstation name when Windows logged no address (local and some
  network sign-ins); the two are counted apart.
- **PRH-WIN-002 counts account names as logged**, unknown ones too; Windows compares names
  without regard to case, the rule does not.
- **PRH-WIN-004 matches groups by SID**, so renamed and translated groups (Administratoren,
  Administrateurs) are caught; the English names are matched as well, for exports without SIDs.
  Other privileged groups (Backup Operators, Account Operators, DnsAdmins, ...) are not in the
  list; copy the rule to add them.
- **PRH-ADMIN-002** (admin action at night) also matches a cleared Windows log (category
  `admin`), as it already matched sudo commands. Group membership changes are `account` events,
  as Windows audits them under Account Management, so new accounts' automatic additions to
  `Users` do not raise it.
- **The held-out variant** (slow guessing from four addresses) is missed by PRH-WIN-001 and
  PRH-WIN-002, by design of their per-source windows; PRH-WIN-003 and PRH-WIN-004 still catch
  it. The results are in [SIMULATOR.md](SIMULATOR.md#results).

### Network sensor rules (since 1.2)

The `suricata_eve` and `zeek_conn` parsers ([PARSERS.md](PARSERS.md#suricata_eve)) feed the
same engine, and Suricata's `http` records become `web.request` events, so the web rules
(PRH-WEB-001 to PRH-WEB-004) also run on what the sensor saw on the wire. Six rules are new;
all are `experimental`, because the simulator writes no network traffic to measure their false
positives on.

- **PRH-IDS-001 to PRH-IDS-003** pass Suricata alerts through, one rule per severity, so they
  join incidents with the rest. Their severity follows the signature's (1 high, 2 medium, 3 or
  above low). Every alert event raises one Prohori alert: tune noisy signatures in Suricata
  (`threshold.config`) or with a suppression. They carry **no ATT&CK tags**: the technique
  depends on the signature, and the rule set's own MITRE metadata is kept in
  `extra.mitre_technique_id` instead (ADR-0044).
- **PRH-NET-001** counts distinct destination ports per source over TCP connections that were
  not established (Zeek `conn_state` other than `SF`, `S1`-`S3`, `RSTO`, `RSTR`). Suricata flow
  records carry no state, so all of theirs count. It catches one source scanning many ports;
  a scan of one port across many hosts, or one slower than 25 ports in 5 minutes, is missed.
- **PRH-NET-002 and PRH-NET-003** use fixed thresholds (500 MB, 8 hours), not a per-host
  baseline. "Outbound" is Zeek's own direction (`local_orig` true, `local_resp` false, from
  `Site::local_nets`); when the sensor gives none (Suricata, or Zeek without local networks), a
  private source (RFC 1918 or IPv6 ULA) and a non-private destination. Copy a rule to change its
  thresholds or networks. Both alert only when the connection ends, because that is when the
  sensor writes it.
- **Use `--lateness 15m` (or more) on sensor logs.** Sensors write a connection's record only
  after its idle timeout, so it can be dated more than 5 minutes behind the records around it
  and would be dropped as late with the default `--lateness 5m`; see
  [PARSERS.md](PARSERS.md#suricata_eve).

### ATT&CK mapping

Tags are verified against **MITRE ATT&CK Enterprise v20.0**, using the official STIX bundle:

- URL: `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/20664a889568dce884a1dac0ec7b12ae3a199f51/enterprise-attack/enterprise-attack-20.0.json`
  (pinned to the commit the hash was taken from: on 2026-11-05 MITRE changed the collection's
  creation time in the file on `master`, which changes its hash but no tactic or technique)
- SHA-256: `81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352`

The verified tactics and techniques, with names and tactics, are listed in
`src/prohori/rules/attack.py`. A test fails if a built-in rule uses a tag outside that list, has
no technique or tactic, or pairs a technique with tactics it does not belong to. ATT&CK v20
has the **Stealth** and **Defense Impairment** tactics in place of Defense Evasion, so
`attack.defense_evasion` is not used. To re-check the list, or after moving to a new ATT&CK
release, run (downloads about 50 MB):

```bash
uv run python scripts/verify_attack.py
```

<!-- rules-attack:start -->
| Technique | Name | Used by |
| --------- | ---- | ------- |
| T1003 | OS Credential Dumping | PROC-004 |
| T1003.001 | OS Credential Dumping: LSASS Memory | PROC-004 |
| T1003.008 | OS Credential Dumping: /etc/passwd and /etc/shadow | LNX-009 |
| T1014 | Rootkit | DRV-001, DRV-002 |
| T1021 | Remote Services | SPREAD-001 |
| T1021.001 | Remote Services: Remote Desktop Protocol | WIN-025 |
| T1021.004 | Remote Services: SSH | LNX-010 |
| T1027.010 | Command Obfuscation | EXEC-006, EXEC-007, EXEC-009, PROC-001 |
| T1036.005 | Match Legitimate Resource Name or Location | WIN-020 |
| T1046 | Network Service Discovery | NET-001, SPREAD-001, SPREAD-002, SPREAD-004 |
| T1047 | Windows Management Instrumentation | EXEC-003, EXEC-004 |
| T1048 | Exfiltration Over Alternative Protocol | NET-002, WIN-016 |
| T1053.005 | Scheduled Task | WIN-021 |
| T1055 | Process Injection | INJ-001 |
| T1055.001 | Process Injection: Dynamic-link Library Injection | INJ-001 |
| T1056.001 | Keylogging | SPY-007 |
| T1059 | Command and Scripting Interpreter | EXEC-001, EXEC-004, PROC-002 |
| T1059.001 | Command and Scripting Interpreter: PowerShell | EXEC-006, EXEC-007, EXEC-008, EXEC-009, EXEC-010, PROC-001 |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | LNX-001, LNX-002, LNX-003 |
| T1068 | Exploitation for Privilege Escalation | PRIV-001 |
| T1070.003 | Clear Command History | LNX-006 |
| T1071 | Application Layer Protocol | C2-001, C2-005, C2-006, NET-003, WIN-016 |
| T1071.001 | Application Layer Protocol: Web Protocols | C2-001 |
| T1078 | Valid Accounts | ADMIN-002, AUTH-003, AUTH-010, AWS-003, WIN-003 |
| T1078.004 | Valid Accounts: Cloud Accounts | AWS-002, AWS-003 |
| T1080 | Taint Shared Content | SPREAD-003 |
| T1087.004 | Cloud Account | AWS-007 |
| T1091 | Replication Through Removable Media | DEV-003, SPREAD-003, SPREAD-006, SPREAD-007 |
| T1095 | Non-Application Layer Protocol | LNX-003 |
| T1098 | Account Manipulation | ACCT-001, ADMIN-001, AWS-005, AZ-001, GCP-001, GCP-002, WIN-004 |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | AWS-005, GCP-002 |
| T1098.003 | Account Manipulation: Additional Cloud Roles | AZ-001, GCP-001 |
| T1098.004 | Account Manipulation: SSH Authorized Keys | LNX-010, WIN-014 |
| T1098.007 | Account Manipulation: Additional Local or Domain Groups | LNX-008, WIN-004, WIN-023 |
| T1105 | Ingress Tool Transfer | EXEC-002, EXEC-005, EXEC-006, EXEC-008, LNX-002 |
| T1110 | Brute Force | AUTH-001, AUTH-003, AUTH-004, AUTH-005, AUTH-006, AUTH-010, AWS-001, AWS-002, SPREAD-008, SSH-001, WIN-001, WIN-003, WIN-006 |
| T1110.001 | Brute Force: Password Guessing | AUTH-001, AUTH-005, AUTH-006, AWS-001, SSH-001, WIN-001 |
| T1110.003 | Brute Force: Password Spraying | AUTH-002, AUTH-007, AUTH-011, AUTH-012, WIN-002 |
| T1110.004 | Brute Force: Credential Stuffing | AUTH-002, AUTH-008, AUTH-009 |
| T1123 | Audio Capture | SPY-003, SPY-004 |
| T1125 | Video Capture | SPY-003, SPY-004 |
| T1134.002 | Create Process with Token | PRIV-001 |
| T1136.001 | Local Account | LNX-008, LNX-011, WIN-023, WIN-026 |
| T1176.001 | Browser Extensions | WIN-017, WIN-022 |
| T1190 | Exploit Public-Facing Application | EXEC-004, WEB-002 |
| T1197 | BITS Jobs | EXEC-002 |
| T1200 | Hardware Additions | DEV-001, DEV-002, DEV-003 |
| T1204.002 | Malicious File | EXEC-001, MAC-001, PROC-002, SPREAD-006, STORY-001, WIN-018, WIN-019, WIN-024 |
| T1204.004 | Malicious Copy and Paste | WIN-028 |
| T1210 | Exploitation of Remote Services | SPREAD-001 |
| T1218 | System Binary Proxy Execution | EXEC-003 |
| T1218.005 | System Binary Proxy Execution: Mshta | EXEC-003 |
| T1218.007 | System Binary Proxy Execution: Msiexec | EXEC-003 |
| T1218.010 | System Binary Proxy Execution: Regsvr32 | EXEC-003 |
| T1218.011 | System Binary Proxy Execution: Rundll32 | EXEC-003 |
| T1219.002 | Remote Desktop Software | WIN-027 |
| T1220 | XSL Script Processing | EXEC-003 |
| T1485 | Data Destruction | AWS-010, RANSOM-003, WIN-013, WIN-015 |
| T1486 | Data Encrypted for Impact | RANSOM-002, RANSOM-003, RANSOM-004, RANSOM-005, RANSOM-007 |
| T1490 | Inhibit System Recovery | RANSOM-001, RANSOM-006 |
| T1496.001 | Compute Hijacking | C2-002, LIMIT-001 |
| T1498.001 | Direct Network Flood | C2-004 |
| T1499.002 | Service Exhaustion Flood | ABUSE-001, SPREAD-008 |
| T1505.003 | Web Shell | EXEC-004, LNX-001 |
| T1528 | Steal Application Access Token | SESS-001 |
| T1530 | Data from Cloud Storage | AWS-011 |
| T1539 | Steal Web Session Cookie | SPY-001 |
| T1542.001 | System Firmware | BOOT-003, BOOT-004 |
| T1542.002 | Component Firmware | BOOT-004 |
| T1542.003 | Bootkit | BOOT-001, BOOT-002 |
| T1543.003 | Windows Service | DRV-001, DRV-002, DRV-003, DRV-004, PROC-003, WIN-021 |
| T1547.001 | Registry Run Keys / Startup Folder | WIN-014, WIN-021 |
| T1548.001 | Setuid and Setgid | LNX-007 |
| T1548.002 | Bypass User Account Control | PRIV-002 |
| T1550.001 | Application Access Token | SESS-001 |
| T1552.001 | Credentials In Files | SPY-002, SPY-005 |
| T1552.004 | Private Keys | SPY-002, SPY-005 |
| T1553.004 | Install Root Certificate | LAN-003, LAN-005 |
| T1555.003 | Credentials from Web Browsers | SPY-001, SPY-006 |
| T1556.006 | Multi-Factor Authentication | ACCT-001, AWS-004 |
| T1557 | Adversary-in-the-Middle | LAN-001, LAN-002, LAN-004, WIN-022 |
| T1557.002 | Adversary-in-the-Middle: ARP Cache Poisoning | LAN-001 |
| T1557.004 | Adversary-in-the-Middle: Evil Twin | LAN-002 |
| T1564.001 | Hidden Files and Directories | LNX-004 |
| T1564.003 | Hidden Window | EXEC-006 |
| T1565.001 | Stored Data Manipulation | FILE-001 |
| T1566.001 | Spearphishing Attachment | EXEC-001, PROC-002 |
| T1568.002 | Domain Generation Algorithms | C2-003, C2-007 |
| T1570 | Lateral Tool Transfer | SPREAD-003 |
| T1571 | Non-Standard Port | NET-004 |
| T1574.001 | DLL | INJ-002 |
| T1580 | Cloud Infrastructure Discovery | AWS-007 |
| T1595 | Active Scanning | NET-001, SPREAD-005 |
| T1595.002 | Active Scanning: Vulnerability Scanning | WEB-003 |
| T1595.003 | Active Scanning: Wordlist Scanning | AUTHZ-001, WEB-001, WEB-004 |
| T1620 | Reflective Code Loading | EXEC-010, LNX-004 |
| T1648 | Serverless Execution | AWS-012 |
| T1674 | Input Injection | DEV-001 |
| T1685 | Disable or Modify Tools | AWS-006, AWS-009, AZ-002, EXEC-011, GCP-003, LNX-005, SELF-002, SELF-004, SELF-005, WIN-007, WIN-008, WIN-009, WIN-010, WIN-011, WIN-012 |
| T1685.001 | Disable or Modify Tools: Disable or Modify Windows Event Log | SELF-003 |
| T1685.002 | Disable or Modify Tools: Disable or Modify Cloud Log | AWS-006, AWS-009, AZ-002, GCP-003 |
| T1685.004 | Disable or Modify Tools: Disable or Modify Linux Audit System Log | LNX-005 |
| T1685.005 | Disable or Modify Tools: Clear Windows Event Logs | WIN-005 |
| T1685.006 | Disable or Modify Tools: Clear Linux or Mac System Logs | LNX-006 |
| T1686 | Disable or Modify System Firewall | AWS-008 |
| T1686.001 | Disable or Modify System Firewall: Cloud Firewall | AWS-008 |
<!-- rules-attack:end -->

ATT&CK v20 moved *Clear Windows Event Logs*
from T1070.001 (Indicator Removal, now revoked) to T1685.005 under Defense Impairment. In the
same way the cloud techniques for logs and firewalls moved: *Disable or Modify Cloud Logs*
(T1562.008) and *Disable or Modify Cloud Firewall* (T1562.007) are revoked in v20, replaced by
T1685.002 and T1686.001.

PRH-IDS-001 to PRH-IDS-003 are the only built-in rules without ATT&CK tags (see above); the test
of the tags lists them by id.

### Runbooks

A rule's `response` key names its runbook. Built-in runbooks are packaged in
`src/prohori/runbooks/` and `response: runbooks/<name>.md` is resolved against the `prohori`
package, so they are available after `pip install`. Every runbook has the same sections, in this
order: *What it means*, *Triage*, *Recommended actions* (a bullet list), *False positives* and
*ATT&CK*.

Recommended actions that start with exactly `For SSH,` are shown only for incidents that contain
SSH events, and those starting with exactly `For the web app,` only for incidents that contain
web-app events.

## Example

```yaml
id: PRH-AUTH-001
title: Brute-force sign-in attempts from one IP
status: stable
severity: high
description: Many failed sign-ins from a single source IP in a short window.
tags: [attack.credential_access, attack.t1110]
logsource: {category: authentication}
detection:
  selection:
    event.action: [auth.signin.failure, ssh.login.failure]
  aggregate:
    group_by: [source.ip]
    window: 5m
    count_gte: 10
  condition: selection and aggregate
falsepositives: [Users behind a shared NAT, password-manager misconfiguration]
response: runbooks/brute-force.md
```

## Top-level keys

| Key | Required | Rules |
| ----- | ---------- | ------- |
| `id` | yes | Upper-case words joined by hyphens, for example `PRH-AUTH-001`. Unique across all loaded rules |
| `title` | yes | 3-200 characters |
| `status` | yes | `stable`, `test`, `experimental` or `deprecated`. Built-in rules are `stable`, or `test` (`experimental` when the simulator cannot measure their false positives) until they have run against real logs |
| `severity` | yes | `low`, `medium`, `high` or `critical` |
| `description` | no | Free text |
| `author` | no | Free text |
| `tags` | no | Lower-case tags. ATT&CK tags must be `attack.tNNNN`, `attack.tNNNN.NNN` or `attack.<tactic>` |
| `logsource` | no | `category` (an event category) and/or `log_source`; events must match every given key |
| `detection` | yes | Selections, a `condition`, and optionally one `aggregate` or `sequence` block |
| `falsepositives` | no | List of known benign causes |
| `response` | no | Relative path to a Markdown runbook, for example `runbooks/brute-force.md` |
| `references` | no | List of `http(s)://` links |
| `timezone` | no | IANA timezone for the `time.*` fields, for example `Asia/Dhaka` (default `UTC`) |
| `names_item` | no | `true`: the alert names the event's file or registry value, so a playbook can disable or quarantine it. Only for rules about a single event (default `false`; since 1.6) |
| `names_process` | no | `true`: the alert names the event's process (`process.pid`, `process.executable`, `process.name`, and its signer and parent program when known), so a playbook of the endpoint policy can act on it and an allow entry can name what started it. Only for rules about a single event (default `false`; since 1.6) |

Unknown keys are errors, so typos are caught.

## Selections

Every key in `detection` other than `condition`, `aggregate` and `sequence` is a **selection**:
a name (letters, digits, underscore) mapped to field conditions.

```yaml
detection:
  scanner:                         # all keys must match
    http.status|gte: 400
    user_agent|contains: [sqlmap, nikto, zgrab]   # any value may match
  admin_paths:                     # a list of mappings: any mapping may match
    - http.path|startswith: /admin
    - http.path: [/wp-login.php, /phpmyadmin*]
  internal:
    source.ip|cidr: [10.0.0.0/8, 192.168.0.0/16]
  condition: scanner and admin_paths and not internal
```

Field names are the dotted schema names from [SCHEMA.md](SCHEMA.md) (`event.action`,
`source.ip`, `http.path`, ...) or `extra.<key>`. Unknown fields are errors.

Three **time fields** are computed from the event's `timestamp` in the rule's `timezone`:
`time.hour` (0-23), `time.weekday` (0 = Monday ... 6 = Sunday) and `time.minute_of_day`
(0-1439). Use them with numeric comparisons in selections; they cannot be used in `group_by`,
`distinct` or sequence `by` fields.

```yaml
timezone: Asia/Dhaka
detection:
  admin:
    event.category: admin
  night:
    - time.hour|gte: 22
    - time.hour|lt: 7
  condition: admin and night
```

### Matching rules

| Rule | Example |
| ------ | --------- |
| Keys within one mapping must **all** match | `{http.method: GET, http.status: 404}` |
| A list of mappings matches if **any** mapping matches | `- {a: 1}` / `- {b: 2}` |
| A list of values matches if **any** value matches | `event.action: [x, y]` |
| `\|all` requires **every** value to match | `http.path\|contains\|all: [wp, login]` |
| Strings compare **case-insensitively** | `GET` matches `get` |
| `\|cased` makes the comparison case-sensitive | `http.path\|cased: /Admin` |
| `*` matches any run of characters and `?` one character in plain values | `/phpmyadmin*` |
| `\*`, `\?` and `\\` match literal `*`, `?` and `\`; any other backslash is literal | `'C:\Windows\System32'`; `'C:\Users\\*'` (backslash, then a wildcard) |
| A YAML number equals a numeric field or a numeric string with the same value | `http.status: 404` matches `404` and `"404"` |
| `true` / `false` match booleans (and the strings `true` / `false`) | `extra.flag: true` |
| `null` matches a **missing** field | `user.name: null` |
| A missing field never matches a non-null value or an operator other than `exists` | |

### Modifiers

Append modifiers to the field name with `|`. Use at most one operator, optionally with the
flags `all`, `cased` and `urldecode`.

| Modifier | Meaning |
| ---------- | --------- |
| *(none)* | Equality, with wildcards for strings |
| `contains` | Substring |
| `startswith` / `endswith` | Prefix / suffix |
| `re` | Regular-expression **search** with RE2 (linear time; case-insensitive unless `cased`); see below |
| `cidr` | IP address inside a network, for example `203.0.113.0/24` or `2001:db8::/32` |
| `gt`, `gte`, `lt`, `lte` | Numeric comparison; non-numeric field values never match |
| `exists` | `true`: the field is set; `false`: it is missing |
| `fieldref` | From 1.3: the field equals another field of the same event, named as the value (`process.parent.executable\|fieldref: process.executable`); with a list, any of them (all with `all`). Never matches when the field is missing. In a suppressions file it needs the events: an alert decided by its entities alone never matches it |
| `all` (flag) | Every listed value must match (needs at least two values) |
| `cased` (flag) | Case-sensitive comparison |
| `urldecode` (flag) | Percent-decode the value first (`%27` becomes `'`, `+` a space), repeatedly for double encoding (at most three rounds). Only with equality, `contains`, `startswith`, `endswith` and `re` |

Limits: at most 512 values per key and 1,024 characters per value.

### Regular expressions (`re`)

`|re` patterns are compiled with [RE2](https://github.com/google/re2) (the `google-re2`
package), not Python's `re` module. RE2 never backtracks: matching time is **linear in the length
of the field by construction**, so no pattern can hang a run, even on hostile 8 KiB log lines.
Patterns are searched (they may match anywhere in the value) and are case-insensitive unless
`|cased` is used.

What RE2 does not support, and rejects when the rule is validated:

| Not supported | Example |
| --------------- | --------- |
| Backreferences | `(a)\1` |
| Look-ahead and look-behind | `(?=admin)`, `(?<!x)` |
| Atomic groups and possessive quantifiers | `(?>a+)`, `a++` |
| Repeat counts above 1,000 | `a{1001}` |
| Patterns longer than 256 characters | |

Differences from Python's `re` worth knowing:

- `\w`, `\d` and `\s` match ASCII characters only; use `\pL` (letters) or `\pN` (digits) for Unicode.
- `$` matches only at the end of the value. Event fields contain no newlines, so this rarely matters.

Accepted examples: `\.env$`, `union\s+select`, `(\d{1,3}\.){3}\d{1,3}`, `^/(wp-login\.php|phpmyadmin)`.
Prefer `contains`, `startswith`, `endswith` or wildcards where they suffice; they are simpler to
read.

## Condition

The `condition` combines selections:

```text
selection and not filter
(probe_paths or probe_agents) and not internal
1 of probe_*            # any selection whose name starts with probe_
all of probe_*          # every such selection
1 of them               # any selection
selection and aggregate # threshold rule (see below)
sequence                # sequence rule (see below)
```

Grammar: `not` binds tightest, then `and`, then `or`; parentheses group. Keywords are
case-insensitive. Conditions are parsed by a small recursive-descent parser (never `eval`),
limited to 1,000 characters and 32 levels of nesting.

Validation errors: unknown names, unparseable conditions, and selections that are defined but never
used (usually a typo).

## Thresholds: `aggregate`

Counts the events that pass the rest of the condition, per group and time window.

```yaml
aggregate:
  group_by: [source.ip]       # 1-5 fields (or alternatives, see below)
  window: 5m                  # 1s to 7d: a number followed by s, m, h or d
  mode: sliding               # sliding (default) or tumbling
  count_gte: 10               # exactly one of count_gte, distinct or ratio
  # distinct: {field: user.name, gte: 5}
  # ratio: {selection: client_error, gte: 0.8, min_count: 20}
```

- `count_gte`: at least N matching events.
- `distinct`: the field takes at least N distinct values (for example many users from one IP).
  Since 1.1 it may be a list of two or three thresholds that must all be reached in the same
  window (many accounts *and* many addresses), and a field may list alternatives like
  `group_by` (`field: [source.ip, source.host]`). Each set keeps at most its threshold's newest
  values, so state stays bounded however many values arrive:

  ```yaml
  distinct:
    - {field: [user.id, user.name, user.email_hash], gte: 38}
    - {field: [source.ip, source.host], gte: 38}
  ```

- `ratio`: the share of matching events that also match another selection reaches `gte`, once at
  least `min_count` events have been seen.
- `unless_followed` (since 1.3, with any threshold): an event counts only when no event of
  another selection with the same `by` values follows within `within` (at most `1d`). PRH-AUTH-012
  counts the failures no success of the same account from the same address answers:

  ```yaml
  unless_followed:
    selection: success
    by: [[user.id, user.name, user.email_hash], [source.ip, source.host]]
    within: 30m
  ```

  Each candidate waits until its `within` has passed in event time (an event later than its
  timestamp plus `within` arrives) and is counted then, so such a rule alerts that much later.
  An event without every `by` value can never be answered and counts when its time is over. At
  the end of the input the events still waiting count as not followed; a quiet input
  (`flush()`) leaves them waiting. At most 10,000 wait per rule; beyond that the oldest is
  decided early, as not followed (`waiting_decided_early`).

`aggregate` must appear in the condition as a top-level `and` term next to at least one selection:
`selection and aggregate`.

**Alternatives.** An entry of `group_by` (or of a sequence's `by`) can list two or three fields:
the first one the event has a value for is used. The built-in SSH and sign-in rules group by
`[[source.ip, source.host]]`, so a source that sshd logged by host name (`UseDNS yes`) is
counted too:

```yaml
aggregate:
  group_by: [[source.ip, source.host]]   # the address, or the host name when there is none
```

The field that was used is part of the group, and the alert's entities name it
(`{"source.host": "scanner.example"}`), so an address and a host name are never counted
together. Added in 1.1; rules without alternatives are unchanged.

### Counting by network

`source.ip_prefix` is the /24 (IPv4) or /48 (IPv6) of an address and always there. With `prohori detect --asn` (since 1.12) a rule can also count by `source.asn`, the provider or company an address belongs to:

```yaml
aggregate:
  group_by: [source.asn]
  window: 1h
  distinct: {field: user.id, gte: 50}
```

An event whose network is not known does not count. No built-in rule uses it: in many countries a few providers carry nearly all customers, so only you can say how many failures from one of them are odd for your site.

## Sequences: `sequence`

Ordered steps for the same entity within a time limit, for example many failures then a success.

```yaml
detection:
  failure: {event.action: [ssh.login.failure, auth.signin.failure]}
  success: {event.action: [ssh.login.success, auth.signin.success]}
  sequence:
    by: [source.ip]           # 1-5 fields identifying the entity
    within: 15m
    steps:                    # 2-5 steps, in order
      - {selection: failure, count_gte: 5}
      - {selection: success}
  condition: sequence
```

A sequence rule's condition must be exactly `sequence`. A rule uses either `aggregate` or
`sequence`, not both.

## Evaluation semantics

The engine (`prohori.rules.engine.RuleEngine`) evaluates every rule in a single pass over the
events, holding only bounded state.

| Topic | Behaviour |
| ------- | ----------- |
| Order | Events are evaluated in one total order: by timestamp, ties broken by event id. A reorder buffer holds events until the newest timestamp seen (the *watermark*) is more than `lateness` past them |
| Out-of-order events | An event that arrives with a timestamp of at least `watermark - lateness` is never late, so any arrival order within that bound produces identical alerts |
| Late events | An event that would sort before one already evaluated is dropped and counted (`late_events`). In ordered mode (the live endpoint path) the stateless rules still evaluate it, counted in `late_evaluated`; threshold and sequence rules skip it |
| Held events | Events at the newest timestamp (or within `lateness` of it) wait until a later event arrives or the input ends (`flush()`, or `finish()` at the end of the input, which also decides the events an `unless_followed` rule holds). With `lateness` 0 this only delays ties |
| Future timestamps | With a reference time ("now"), events more than one day after it are dropped and counted (`future_events`). Without one, a bogus future timestamp still lets in-order events through, but it disables out-of-order tolerance for the rest of the input. The engine never reads the clock itself |
| Sliding windows | An event is inside the window at time `t` when `t - event time < window`; an event exactly `window` old is outside |
| Tumbling windows | Aligned to the Unix epoch in UTC (a `1m` window runs from :00 to :59) |
| Re-alerting | When a threshold fires, that group's state is cleared; the next alert needs the threshold to be reached again by later events. A completed sequence stays open until `start + within`: every further `count_gte` events matching its last step raise another alert with the earlier steps' events (a second account change after one sign-in is reported too). Meanwhile new first-step events build up a fresh sequence, which replaces the completed one when its first step completes, so a second sign-in opens a new window. Stateless rules alert once per matching event |
| Missing group fields | An event without a value for every `group_by` / `by` field (or for any of an entry's alternatives) is skipped for that rule and counted (`ungrouped_events`) |
| Sequences | Step 1 keeps its matches within `within` of the newest one; when it reaches its count, the sequence starts at the oldest of them. Later steps must complete before `start + within`; an event at or after that moment restarts the sequence with that event (step-1 matches still inside the window count towards it). Until a later step matches, new step-1 events build up a fresh first step, and when it completes the window restarts from it, so the window follows the latest sign-in: an attacker who signs in inside the owner's window is still matched (from 1.3; before, later step-1 events were ignored). Once a later step has matched, step-1 events no longer restart it. An event matching several steps counts for the current step. After the last step, see re-alerting |

Alerts carry the rule's id, title, severity, ATT&CK tags and an explanation. Their entities are
the `group_by` / `by` values (for an entry with alternatives, the field used), or for stateless
rules whichever of `source.ip`, `source.host`, `user.name`, `user.id`, `host` and `request_id`
the event has. An alert lists at most the 100 most recent event
ids; the explanation gives the full count. Scores follow severity (low 25, medium 50, high 75,
critical 100) until incident scoring adds context.

Bounded state: the reorder buffer holds at most 100,000 events (overflows are released early and
counted); each stateful rule tracks at most 50,000 groups (the least recently seen are evicted and
counted); expired groups are removed as time advances; ratio thresholds keep at most 10,000 events
per group; an `unless_followed` rule holds at most 10,000 waiting events.

## Suppressions and allow-lists

Some activity is known to be benign: a planned admin role grant, your own vulnerability scanner.
Changing a rule for it would change the rule for everyone. A **suppressions file** instead
records each exception with a reason, an owner and an expiry date, and every command that
detects applies it the same way (`--suppressions FILE` on `detect`, `incidents`, `triage` and
`pipeline replay` / `tail` / `run`; decided in ADR-0043).

```yaml
suppressions:
  - id: planned-admin-onboarding       # lower case, digits, . _ - (at most 64)
    rule: PRH-ADMIN-001                # one rule id, a list of them, or "*" (every rule and model)
    match:                             # a selection: field|modifier: value(s), as in rules
      user.id: u-0001
      event.action: admin.role.granted
      time.hour|gte: 10                # time.* fields use the entry's timezone
      time.hour|lt: 18
    timezone: Asia/Dhaka               # optional, default UTC
    reason: Planned onboarding by u-0001 during office hours (change tickets)
    owner: security-team
    expires: 2027-06-30                # required: in force up to and including this day (UTC)
allow_ips:
  - id: vuln-scanner
    addresses: [192.0.2.50, 2001:db8:1::/48]   # addresses or networks
    reason: Weekly authorised scan
    owner: it-ops
    expires: 2026-12-31
allow_asns:                                    # from 1.3
  - id: company-vpn
    asns: [64510]                              # autonomous system numbers
    reason: Company VPN with exit points in several countries
    owner: it-ops
    expires: 2027-06-30
```

`samples/suppressions.yml` is a working example for the simulated shop. Check a file with
`prohori rules validate --suppressions FILE`.

**What a suppression does.** An alert is suppressed by the first entry, in file order, that:

1. covers the alert's detector: its rule id is listed, or the entry says `*`;
2. is in force on the day of the alert's last event (UTC), so a replay of last month's log is
   judged by the entries as they were then, and the same input always gives the same result;
3. matches **every** event the alert lists, with the same matching rules as a rule's selection
   (list of mappings = any, keys in a mapping = all, the same modifiers). An alert lists at most
   100 events, so for a longer one, or one whose events are no longer remembered, the alert's
   entities decide instead: the group of a threshold or sequence rule, the fields of a
   single-event alert, the address of a model alert. Those values are shared by every event of
   the alert, so the entities decide only when every field of a group is among them, and
   otherwise the alert is not suppressed.

A suppressed alert is **never dropped**. It is marked with the entry (`"suppression": {"id",
"reason", "owner", "expires"}` in its JSON) and counted per entry and rule:

| Command | What happens to suppressed alerts |
| ------- | ----------- |
| `detect` | The table lists them per entry and rule ("Suppressed alerts") and counts them in the summary; `-f json` writes each one with its `suppression`, and the summary on standard error has `suppressed` and `suppressed_by_entry` (entry -> rule -> count). They do not count toward exit code 3 |
| `incidents`, `triage` | Kept out of the incidents and out of the alert cap; counted in the JSON summary and the table, and listed per entry and rule in `summary.md` (entries, rules and counts only; a redacted run leaves out the reasons and owners, which may name accounts) |
| `pipeline` | The detector marks them and publishes them like any alert, so the sink stores them (`alerts.record`); the incident stage counts them and keeps them out of incidents. Both stages report a `suppressed` counter. The warehouse's `stg_alerts.suppression_id` names the entry; the marts count them apart (`suppressed_alerts`) |

**What it never does.** A suppression only touches the alerts it matches. Another rule's alert
about the same account or address, or the same rule's alert with one event that does not match,
still joins its incident as before, so a suppression cannot hide an incident's other alerts. An
alert's id does not depend on suppressions.

**Allow-listed addresses.** An `allow_ips` entry is a `rule: "*"` suppression for alerts whose
events all come from the listed addresses (`source.ip`), and also withholds those addresses'
reputation points from incident scores: the breakdown shows a 0-point line, "Not counted (N
points): Reputation of ... allow-listed by 'vuln-scanner'", so the exception stays visible.

**Allow-listed networks** (from 1.3). An `allow_asns` entry silences no alert. Sign-ins from its
autonomous systems are left out of the account-baseline checks (impossible travel, new country or
network; see [INCIDENTS.md](INCIDENTS.md#account-baselines)), judged on the day of the incident's
last event like every entry, and the incident names the entry. `allow_ips` addresses are left out
of those checks too.

**Warnings.** An entry past its `expires` day is reported on every run ("expired on ...; it no
longer applies to new alerts: review it, then renew or delete it"); so is an entry naming a rule
that is not loaded, since a typo would silence nothing.

**Invalid files.** The file is loaded with the rule-file limits (128 KiB, safe YAML, no aliases)
and every problem is reported with its line. A file with any problem is not used and the command
exits 2: half a file would silence some alerts and not others. Every entry needs `reason`,
`owner` and `expires`; a `*` entry needs field matchers; ids must be unique.

**Memory.** The suppressor remembers which entries matched, for at most 200,000 events (the
oldest first are forgotten); alerts about forgotten events fall back to their entities. Counts
are exact; a batch run keeps at most 1,000 suppressed alerts themselves in memory, and
`detect -f json` writes every one as it is raised.

**Measured effect.** `scripts/evaluate_rules.py` applies `samples/suppressions.yml` to the same
simulated detections and records precision and recall with and without it
(`results/rules_eval.json`, `suppressions`). Over 5 seeds the planned admin grant is the only
false positive it removes: PRH-ADMIN-001 goes from 5 false positives to 0 (precision 0.5 to 1.0)
in every variant, no true positive is lost and every attack is still detected (40/40 default
and held-out, 35/40 heldout2, as without it). Overall precision moves from 0.618 to 0.622
(default), 0.448 to 0.453 (held-out) and 0.498 to 0.503 (heldout2): PRH-ACCT-001 (owners
changing their own settings) is the main source of false positives, and nothing in those events
tells an owner from an attacker, so the example does not suppress it. A suppression that relies
on the simulator's attacker network would look better and mean nothing.

## Importing Sigma rules

`prohori rules import-sigma PATH... --out DIR` converts [Sigma](https://sigmahq.io/) rules
(files or directories, searched recursively) into Prohori rules, for the subset Prohori's
engine can express, and writes one file per converted rule. Every rule that is not converted is
listed with the reason: nothing is translated loosely. Use the result like any other rules:

```bash
prohori rules import-sigma ~/sigma/rules --out my-sigma-rules
prohori rules validate my-sigma-rules
prohori detect Security.evtx --rules my-sigma-rules
```

Prohori ships no Sigma rules. The SigmaHQ rules are under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License); import
your own copy. A converted rule keeps what the licence asks for: the author (in `author` and in
the title, so every alert names them), the Sigma rule's id and references, and a link to the
licence in `references` and in the file's header.

**What converts.** Prohori's rule language started from Sigma, so a selection means the same:
every key of a mapping must match, any mapping of a list, any value of a list; `*` and `?` are
wildcards with the same escapes; comparison ignores case; `null` matches a missing field. The
importer translates what differs:

| Sigma | Prohori |
| ----- | ------- |
| A field name (`Image`, `c-uri`, `eventName`, ...) | the event field of the logsource's table below; a field not in it makes the rule skipped |
| `logsource` | the rule's `logsource`, plus a `logsource_filter` selection where needed (`event.action: process.created` for `process_creation`) |
| `\|contains`, `\|startswith`, `\|endswith` | the same, with escapes removed; a value with a wildcard becomes a plain glob (`*value*`), since Prohori's operators take literal text |
| `\|re` (case-sensitive in Sigma) | `\|re\|cased`; `\|re\|i` becomes `\|re`; `\|re\|m` and `\|re\|s` become inline flags. Patterns must suit RE2 (no look-around or back-references) |
| `\|all`, `\|cidr`, `\|exists`, `\|gt`, `\|gte`, `\|lt`, `\|lte`, `\|cased` | the same (`\|cased` is refused on fields Prohori normalises: `host`, `http.method`, `process.integrity_level`, `destination.domain`) |
| `\|windash` | every value written with `-`, `/`, en dash, em dash and horizontal bar before an option |
| `\|base64`, `\|base64offset`, with `\|wide` / `\|utf16le` / `\|utf16be` / `\|utf16` before them (from 1.3) | the encoded values, written out: `base64offset` gives the three forms Sigma's definition gives, so `\|base64offset\|contains` matches the text at any offset. A UTF-16 encoding without a base64 one is skipped (fields hold decoded text) |
| `\|fieldref` (from 1.3) | Prohori's `\|fieldref` with the other field mapped too; only plain equality |
| Correlation rules (from 1.3; from step 38d also naming rules of other files read in the same import) | `event_count` becomes an `aggregate` with `count_gte`, `value_count` one with a distinct count, `temporal_ordered` a `sequence` of the rules' selections; `group-by` and `timespan` as in the rules; `generate: false` rules are used but not written |
| An empty value `''` | `null` or `''`: Prohori stores most empty fields as missing |
| Keywords (a list of values without a field) | `raw` contains, where the logsource allows it (Linux auth logs) |
| `1 of selection_*`, `all of them` | written out as `or`/`and` over the Sigma rule's own selections, before the filter is added |
| A list of conditions | joined with `or` |
| `\| count() by field > N` with `timeframe` | an `aggregate` block (`count_gte: N+1`; `>=` gives `N`); `count(f) by x` becomes a distinct count |
| `level` | `severity` (`informational` becomes `low`) |
| `status: deprecated` or `unsupported` | not imported |

**What is skipped, with the reason:** logsources and fields not in the tables; the modifier
`expand`; `\|fieldref` combined with another operator; `N of` other than 1; aggregations other
than `count() by`; `near` (deprecated in Sigma: write it as a `temporal_ordered` correlation);
correlation rules naming a rule that is not among the files read, or that rules of two or
more other files are named (ambiguous), unordered `temporal` correlations (no Prohori
equivalent), `event_count` or `value_count` over several rules, conditions other than `gte` or
`gt`, and `temporal_ordered` over rules whose condition is more than one selection; rule
collections; Windows
rules whose event ids Prohori's parsers never read (such as 4698); and rules whose converted
form does not validate (more than 512 values in one field, a pattern RE2 cannot compile). ATT&CK
tags in a valid format are kept; tags that are not verified against ATT&CK v20 (renamed or
revoked techniques, `attack.defense_evasion`) are listed as notes, and tags Prohori cannot
store (`attack.g0001`) are left out. Selections the condition does not use are left out with a
note, as Prohori refuses unused selections.

**Logsources.** The mapping is data, in `src/prohori/rules/sigma_logsources.yml`; adding a
logsource is adding an entry there.

| Sigma logsource | Prohori parsers | Notes |
| --------------- | --------------- | ----- |
| `linux` / `auth`, `sshd`, `sudo` | `auth_log`, `journald` | keywords only; only lines the parsers turn into events are searched |
| `webserver` | `access_log`, `suricata_eve` (HTTP) | the query string is in `extra.query` by default and inside `http.path` with `--keep-query` |
| `windows` / `security` | `windows_security` | event ids the parser reads; `TargetUserName` is refused for group-membership events (4728, 4732, 4756), where it names the group |
| `windows` / `process_creation`, `network_connection`, `dns_query`, `file_event`, `file_delete`, `image_load`, `process_access`, `create_remote_thread`, `registry_set`, `registry_event`, `registry_add`, `registry_delete` | `windows_security` and `sysmon` (Sysmon, and 4688 for process creation) | Sysmon's `User` is not mapped: Prohori splits it into `user.name` and `extra.user_domain` |
| `windows` / `ps_script`, `ps_module` | `windows_security` (PowerShell 4104 and 4103, from 1.3) | `ScriptBlockText` and `Payload` are `script.text`, at most 8,192 characters of each part; each part of a block logged in several parts starts with the last 1,024 characters of the part before, so text split between two parts is matched |
| `windows` / `system` | `windows_security` (System log 7045 and 104, from 1.3) | other System events are not read, and rules on them are skipped with their event ids |
| `linux` / `process_creation` | `sysmon` (Sysmon for Linux event 1, from 1.3) and `auditd` (`EXECVE` records) | auditd has no parent program, parent command line or working directory; rules on them match Sysmon events only |
| `linux` / `auditd` | `auditd` (from 1.3) | one event per record: `type`, `a0`-`a9` (decoded `EXECVE` arguments, raw `SYSCALL` values), `exe`, `comm`, `name`, `key`, `SYSCALL` (named from the enriched format or the x86-64 table), `cwd`, `unit`, `op`, `acct`, `addr`; `uid`, `euid` and `auid` are not mapped |
| `azure` / `signinlogs`, `auditlogs`, `riskdetection` | `entra_id` (from 1.3) | both casings SigmaHQ uses; `properties.message` and `OperationName` of audit logs are the activity's name; `Status` is the outcome; whole `TargetResources` and `ModifiedProperties` values are not mapped |
| `azure` / `activitylogs` | `azure_activity` | `operationName`, `resourceId`, `category`, `resultType` and the caller's address are mapped (from 1.3) |
| `gcp` / `gcp.audit` | `gcp_audit` | the method, service and resource names (from 1.3); `authorizationInfo` and `logName` are not mapped |
| `aws` / `cloudtrail` | `cloudtrail` | `requestParameters` and `responseElements` are not mapped (except `ConsoleLogin`); an AWS service in `sourceIPAddress` is in `extra.source_service` |
| `zeek` / `conn` | `zeek_conn` | |
| `suricata` / `alert` | `suricata_eve` | |

On the SigmaHQ rule set of 2026-11-28 (commit `ddf1d4f`, 3,164 rules), 2,344 rules convert
(1,815 in 1.2; in 1.3 the Azure Activity, Google Cloud, PowerShell, Windows System, Linux
process, auditd and Entra ID logsources and the encoding and `fieldref` modifiers added the
rest) and every converted rule validates; the rest are skipped with a reason, most often a
logsource Prohori has no parser for (545 rules: macOS process creation, proxies, Okta, Windows
application logs, ...) and
fields of Windows Security events Prohori does not map (124). Converted rules have not been
reviewed one by one: like any imported rules, test them on your own logs before relying on them.

## Rule tests

Every rule `<name>.yml` needs a fixture file `<name>.tests.yml` next to it, with at least one
positive case (`alerts` >= 1) and one negative case (`alerts: 0`). `prohori rules test` fails for a
rule without fixtures, a fixture for a different rule id, or any case whose result differs.

```yaml
rule: PRH-AUTH-001
start: 2026-10-24T13:50:00Z         # first event time (default 2026-01-01T00:00:00Z)
defaults:                           # merged into every event (dotted schema fields)
  log_source: app-security
  event.category: authentication
cases:
  - name: ten failures within five minutes alert once
    expect: {alerts: 1, entities: [{source.ip: 203.0.113.7}]}
    events:
      - {event.action: auth.signin.failure, source.ip: 203.0.113.7, repeat: 10, every: 20s}
  - name: nine failures do not alert
    expect: {alerts: 0}
    events:
      - {event.action: auth.signin.failure, source.ip: 203.0.113.7, repeat: 9, every: 20s}
  - name: real log lines through a parser
    expect: {alerts: 0}
    log:
      parser: auth_log
      options: {year: 2026}
      lines:
        - "Oct 24 13:50:02 web01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2"
```

- **Timeline:** `at` sets an absolute time (with a timezone); otherwise `after` (default `1s`)
  advances from the previous event. `repeat` (default 1) emits copies `every` (default `1s`) apart.
- **Events** use the dotted schema fields; `raw` is generated if not given.
- **Log cases** run raw lines through a parser; any line that fails to parse fails the case.
  `auth_log` cases without a `year` option use the year of `start`, so results never depend on
  today's date.
- **Expectations:** `alerts` is the exact number of alerts; each mapping in `entities` must be
  contained in some alert's entities.
- Fixture files are loaded with the same safety limits as rules, and `rules list` / `validate`
  ignore them.

## File safety

Rule files are untrusted input:

- At most 128 KiB, UTF-8, exactly one YAML document.
- Loaded with `yaml.SafeLoader` only, so tags such as `!!python/object` are rejected.
- YAML anchors and aliases are rejected (they enable "billion laughs" expansion).
- At most 10,000 YAML nodes and 32 levels of nesting.

## Error messages

Every problem is reported with the file, the line of the offending YAML node, and its path:

```text
INVALID  rules/web.yml
  rules/web.yml:7: detection.selection.http.path|re: unsafe regex: a repeat inside an unbounded repeat (for example '(a+)+') is not allowed
```

## Authoring checklist

1. Give the rule a unique `id`, a clear `title`, `status` and `severity`.
2. Tag ATT&CK techniques and tactics (`attack.t1110`, `attack.credential_access`).
3. Prefer exact values, lists and `contains` / `startswith` / `endswith` over `re`.
4. Add a `filter` selection for activity that is benign everywhere and use `and not filter`;
   exceptions for one site (a planned change, your own scanner) belong in a suppressions file,
   with a reason, an owner and an expiry date.
5. List `falsepositives` and link a `response` runbook.
6. Run `prohori rules validate` until it reports no errors.
7. Write `<name>.tests.yml` with positive and negative cases and run `prohori rules test`.
