# Command-line reference

Every command has `--help`. Commands that read a log file also read standard input when the
file is `-`. The log commands send nothing unless you ask: `prohori enrich` without `--offline`,
or `--online` for `incidents`, `triage`, `ui` and the `pipeline` commands, with your API keys.
These also use the network when you run or set them up: `intel update` and `pkg update`
(download lists), `pkg check --online`, `outdated --update`, `password check --online`,
sending notifications (`notify`, `--notify`, the service's `notify.env`), the guard's
`packages: {online: true}`, and `explain` / `ask` with a model that is not on this PC. `router`
talks to your own router only.

| Command | What it does |
| --------- | -------------- |
| [`prohori demo`](#prohori-demo) | Simulate attacks, triage them and show the results; no configuration, offline |
| [`prohori triage FILE`](#prohori-triage) | Log file in, incidents and a report for each out |
| [`prohori ui`](#prohori-ui) | Read incidents, alerts, rules and what happens on this PC in the browser; nothing can be changed there (`ui` extra) |
| [`prohori learn ...`](#prohori-learn) | Short labs on made-up data: `list`, `start`, `answer`, `hint`, `reset` |
| [`prohori parse FILE`](#prohori-parse) | Parse and normalise a log |
| [`prohori detect FILE`](#prohori-detect) | Run the detection rules over a log |
| [`prohori incidents FILE`](#prohori-incidents) | Group alerts into scored incidents |
| [`prohori report INCIDENT`](#prohori-report) | Render an incident report |
| [`prohori notify INCIDENT`](#prohori-notify) | Send incidents to a signed webhook, Slack or email |
| [`prohori explain INCIDENT`](#prohori-explain) | Explain an incident with an LLM (opt-in, redacted; `llm` extra) |
| [`prohori ask "QUESTION"`](#prohori-ask) | Answer a question from ATT&CK and the runbooks, optionally about an incident |
| [`prohori enrich IP...`](#prohori-enrich) | Look up IP addresses |
| [`prohori intel ...`](#prohori-intel) | Threat-intel blocklists: `update` (downloads), `list`, `lookup`, `import`, `remove` |
| [`prohori simulate SCENARIO`](#prohori-simulate) | Write a labelled attack scenario |
| [`prohori score FLOWS --model NAME`](#prohori-score) | Score a CSV of network flows with a saved model (`ml` extra) |
| [`prohori pipeline ...`](#prohori-pipeline) | The streaming pipeline: `replay` / `tail` in lite mode (DuckDB) or into the Docker stack, `up` / `status` / `down` for the stack, `run` for one stage (`pipeline` extra) |
| [`prohori policy init` / `show`](#prohori-policy) | Put a ready-made policy into force; tell in plain words what is in force |
| [`prohori policy validate` / `explain` / `reload`](#prohori-policy) | Check an endpoint policy file, show what it would decide for alerts, and let the service read it again |
| [`prohori audit verify` / `show`](#prohori-audit) | Check the endpoint audit log and show its records |
| [`prohori respond list` / `waiting` / `approve` / `decline` / `undo` / `release` / `reset-limit` / `recovery-script`](#prohori-respond) | Show what the endpoint response engine did, answer what it asks, undo it, or get the recovery script |
| [`prohori service status`](#prohori-service) | Whether the Prohori service is running, in which mode, and what needs attention |
| [`prohori service install` / `start` / `stop` / `uninstall`](#prohori-service) | Install, start, stop or remove the background service (asks for the administrator prompt) |
| [`prohori checkup`](#prohori-checkup) | Which protections of this PC are on (Windows, Linux, macOS), what each is for and what to do about the rest; read-only |
| [`prohori checkup fix ID` / `--undo ID`](#prohori-checkup) | Make one fix of the checkup through the service (administrator prompt), or undo it |
| [`prohori scan FILE...`](#prohori-scan) | Look for hidden instructions aimed at an AI agent in saved pages and files; exit code 3 when found |
| [`prohori mcp wrap` / `pins` / `approve`](#prohori-mcp) | Run MCP servers behind Prohori's proxy, list their pinned tools, approve a change |
| [`prohori agents check`](#prohori-agents) | Which AI agents and AI apps are on this PC and what in their setup is risky; read-only |
| [`prohori agents fix ID` / `--undo FIX` / `--list`](#prohori-agents) | Fix one finding after showing the change and asking; every fix can be undone |
| [`prohori agents sessions` / `session ID`](#prohori-agents) | What each AI agent session did: files changed, commands, refusals, hosts, and how to put things back; `-f html` or `pdf` exports one; read-only |
| [`prohori pkg check NAME` / `pkg lock FILE`](#prohori-pkg) | Check package names and lockfiles before you install: look-alikes, made-up names, missing hashes; offline unless `--online` |
| [`prohori model scan FILE`](#prohori-model) | Can loading this AI model file run code? Read without loading it |
| [`prohori extensions check`](#prohori-extensions) | What the browser extensions on this PC may do, and which ask for more than before |
| [`prohori extensions block ID` / `unblock ID` / `blocked`](#prohori-extensions) | Switch an extension off in Chrome, Edge or Brave through the service (administrator prompt), take it back, or list the blocks |
| [`prohori url check URL...`](#prohori-url) | Is this link what it seems? Offline, without opening it |
| [`prohori url message FILE...`](#prohori-url) | Is this e-mail or text what it seems? Offline, without opening anything |
| [`prohori downloads check FILE` / `list`](#prohori-downloads) | Where a file came from and whether it is signed; the unsigned downloads that were started |
| [`prohori decoys place` / `list` / `refresh` / `remove`](#prohori-decoys) | Hidden decoy files and false passwords that give an attacker away |
| [`prohori neighbours refuse` / `allow` / `status`](#prohori-neighbours) | Refuse unasked connections from your local network |
| [`prohori connections`](#prohori-connections) | Who talks to whom, by program (read-only) |
| [`prohori router`](#prohori-router) | Which doors your router holds open for the internet |
| [`prohori file check`](#prohori-file) | May I open this file? Looks into it without opening it |
| [`prohori mail check`](#prohori-mail) | Is this mail what it seems? |
| [`prohori secrets scan`](#prohori-secrets) | Which files hold keys or passwords in the open |
| [`prohori outdated`](#prohori-outdated) | Which programs have holes that attackers use now |
| [`prohori password check`](#prohori-password) | Is a password weak, or known from a leak? |
| [`prohori senses`](#prohori-senses) | Who used your camera and microphone, and when |
| [`prohori credentials watch` / `unwatch` / `status` / `find`](#prohori-credentials) | Watch who reads your saved passwords and keys; find keys in plain files |
| [`prohori startup list` / `disable` / `restore`](#prohori-startup) | What starts by itself, what is new; switch one off, and put it back |
| [`prohori summary`](#prohori-summary) | The last days on this PC in five lines |
| [`prohori story`](#prohori-story) | Alerts that belong together, and what was touched |
| [`prohori team`](#prohori-team) | Several PCs together, without a server |
| [`prohori vault status` / `list` / `restore`](#prohori-vault) | Protected older versions of your folders |
| [`prohori check-pc`](#prohori-check-pc) | Has my PC been hacked? A look back over the own logs of Windows or Linux, in plain words |
| [`prohori help-me`](#prohori-help-me) | I think I've been hacked: what to do now, in order, and whom to call |
| [`prohori drill agents`](#prohori-drill) | Test that the AI-agent guard on this PC answers, with harmless descriptions of attacks; nothing is carried out |
| [`prohori drill pc`](#prohori-drill) | Test that the service on this PC alerts, with three harmless things |
| [`prohori agents rollback ID`](#prohori-agents) | Undo one AI agent session after showing what goes back and asking; later changes by anyone else are left alone |
| [`prohori guard check COMMAND`](#prohori-guard) | What the AI-agent guard decides about a command line: allow, ask or deny, and why |
| [`prohori guard destinations`](#prohori-guard) | The hosts agents' commands connected to, per session, from the audit log |
| [`prohori guard hook-config`](#prohori-guard) | Print the settings that run the guard in Claude Code, Cursor, Gemini CLI, Codex CLI or Cline (writes nothing) |
| [`prohori guard exec -- COMMAND`](#prohori-guard) | Run a command for an agent without hooks, under the guard's decision |
| [`prohori guard rm` / `staged` / `restore` / `purge`](#prohori-guard) | Stage a delete instead of deleting, list stagings, put one back, or delete staged files for good |
| [`prohori guard status` / `resume`](#prohori-guard) | The velocity breaker's counted and paused agent sessions; end a pause |
| [`prohori guard integrity`](#prohori-guard) | The agent's instruction, memory and settings files against their approved copies; approve or restore one |
| [`prohori guard snapshots` / `show` / `rollback`](#prohori-guard) | The copies taken before agent changes; compare one with now; put it back |
| [`prohori rules list` / `validate` / `test` / `import-sigma`](#prohori-rules) | Show, check and test detection rules, and convert Sigma rules ([RULES.md](RULES.md#importing-sigma-rules)) |
| `prohori version` | Version, ATT&CK release and built-in rule set |

## Formats

- **Terminal output** (`parse`, `detect`, `incidents`, `enrich`): `--format table` (default) for
  people, `--format json` for JSON Lines on standard output with a summary on standard error.
- **Reports** (`report`, `triage`, `demo`): `--format md`, `html`, `json`, `csv` or `pdf`
  (`pdf` needs the `pdf` extra; without it the command exits 2 before doing any work).

Tables never interpret text from logs as markup, and every report format escapes it.

## Exit codes

| Code | Meaning |
| ------ | --------- |
| `0` | Success, nothing found (or `--exit-zero`) |
| `1` | The audit log does not verify (`audit verify`); nothing could be processed: every line failed to parse, a rule file is invalid, redaction could not hide every value (nothing is written), `score` lacks the `ml` extra, a loadable model or a scorable file, or `pipeline` lacks the `pipeline` extra, cannot reach the broker, Docker or the database, found an unhealthy stack, or every replayed line was rejected |
| `2` | Invalid usage, input or setting (including an invalid `--suppressions` file or endpoint policy) |
| `3` | Findings: `detect`, `incidents` and `triage` found alerts or incidents (suppressed alerts do not count); `score` flagged flows; `guard check` would ask or refuse; other commands that look for something (such as `scan`, `check-pc` and `secrets scan`) found it |
| `4` | Refused by the guard, or not approved at the terminal: `guard`, `mcp` and `agents` commands that run or change something |

Code `3` lets scripts and CI pipelines react to findings; add `--exit-zero` to get `0` instead.

## Options shared by the log commands

`parse`, `detect`, `incidents`, `triage` and `pipeline replay` / `tail` accept:

| Option | Meaning |
| -------- | --------- |
| `--parser`, `-p` | `auto` (default: detect the format), `auth_log`, `access_log`, `app_json`, `generic_json`, `suricata_eve`, `zeek_conn`, `windows_security`, `sysmon`, `journald`, `auditd`, `cloudtrail`, `azure_activity`, `entra_id`, `gcp_audit` |
| `--year` | `auth_log`: year of the first line (syslog lines have none; default: from the file date) |
| `--timezone` | `auth_log`, `windows_security`, `sysmon`: IANA timezone for timestamps without an offset (default `UTC`) |
| `--mapping FILE` | `generic_json`: YAML field mapping |
| `--pattern REGEX` | `access_log`: custom line pattern |
| `--keep-query` | `access_log`, `suricata_eve`: keep the query string in `http.path` |

Gzip-compressed input is decompressed as it is read (recognised by its content, not its name),
and AWS CloudTrail files (`{"Records": [...]}` from S3, `{"Events": [...]}` from
`aws cloudtrail lookup-events`) are read record by record, also from standard input (not by
`pipeline tail`, which follows text logs); corrupt
compressed data stops the command with exit code 2 (see
[PARSERS.md](PARSERS.md#compressed-and-cloudtrail-files)).

`detect`, `incidents` and `triage` also accept `--rules PATH` (repeatable; your rules run with
the built-in ones), `--no-builtin`, `--lateness 5m` (how far out of order events may arrive),
`--models` (anomaly detectors, see [ANOMALY.md](ANOMALY.md)) and `--exit-zero`. See [PARSERS.md](PARSERS.md) and [RULES.md](RULES.md).

`--suppressions FILE` (on `detect`, `incidents`, `triage` and `pipeline replay` / `tail` / `run`)
applies a suppressions file: alerts an entry covers are marked, counted per entry and kept out
of incidents, never dropped, and allow-listed addresses get no reputation points. Expired
entries and entries naming a rule that is not loaded print a warning; an invalid file stops the
command with exit code 2. See [RULES.md](RULES.md#suppressions-and-allow-lists).

## `prohori demo`

```bash
prohori demo                                  # three scenarios into ./prohori-demo
prohori demo -s admin-misuse -s injection --seed 7 -f md
```

Simulates attacks (by default account takeover, SSH brute force and web scanning), triages each
log offline and prints what was found: alerts, incidents, the top incident and whether every
expected rule fired. It reads no `.env`, uses no API keys and keeps its enrichment cache inside
`--out`. Options: `--out` (default `prohori-demo`), `--seed`, `--scenario` (repeatable),
`--format` (default `html`).

## `prohori triage`

```bash
prohori triage /var/log/auth.log --year 2026 -o triage/
prohori triage access.log -f md --redact-ips -o shareable/
cat app.jsonl | prohori triage - -o triage/
```

Parses the log, runs the rules, enriches addresses (offline unless `--online`), builds incidents
and writes to `--out` (default `triage`):

- `incidents.jsonl`: every incident as JSON (input for `prohori report`);
- `INC-<id>.<format>`: one report per incident (`--format`, default `html`);
- `summary.md`: every incident with severity, score, confidence, title and a link to its report,
  and with `--suppressions`, what was suppressed per entry and rule (no entity values; a redacted
  run also leaves out the entries' reasons and owners).

Before writing, a run deletes what an earlier triage left in `--out` (`incidents.jsonl`,
`summary.md` and `INC-*` reports) and nothing else, so an old unredacted report never sits next to
new redacted ones. With `--redact` or `--redact-ips` every file, including `incidents.jsonl`, is
redacted with one key per run, so an account has the same pseudonym in all of them. If redaction cannot hide every
value, nothing is written. Other options: `--no-enrich`, `--gap`, `--env-file` and the shared
options above.

## `prohori ui`

```bash
prohori ui                          # ./triage, else the file of `prohori pipeline` here
prohori ui prohori-demo             # what `prohori demo` wrote
prohori ui .prohori/pipeline/prohori.duckdb --no-open
```

Opens pages with your incidents, alerts, the built-in rules and what the service saw and did on this PC in the
browser, until you press Ctrl+C.
`SOURCE` is a folder of `triage` or `demo`, a file of incidents, or the DuckDB file of `pipeline`; it is only
read. The printed link holds a key that ends with the program: only a browser that opened it gets the pages.

- `--port N` (default 8737; `0` takes a free one);
- `--no-open`: only print the link;
- `--online`: let connected programs look up public addresses with your configured providers (`--env-file`);
  without it nothing leaves the PC;
- `--show-token`: print the token of the [lookup API](UI.md#the-lookup-api) and end;
- `--forget-browsers`: end every connection, make a new token and end;
- `--host ADDRESS`: answer on another address than `127.0.0.1`. The pages then go through your network
  unencrypted, and the command warns about it.

Needs the `ui` extra (`pip install "prohori[ui]"`), the `pipeline` extra to read a DuckDB file and the
`endpoint` extra to ask the service. Exit codes: `0` stopped, `2` nothing to read at `SOURCE`, an address or a token file that cannot be used, or the extra is missing.
See [UI.md](UI.md).

The [desktop app](APP.md) shows the same pages in a window: `prohori-desktop` (`app` extra).

## `prohori learn`

```bash
prohori learn list
prohori learn start LAB [--out FOLDER]
prohori learn answer LAB QUESTION ANSWER...
prohori learn hint LAB QUESTION
prohori learn reset [LAB]
```

Labs that teach to read security events, offline and on made-up data. `start` writes the lab's file to `prohori-lab`
and asks its questions; a choice is answered by its number or its words. After the last hint `hint` shows the answer.
Exit codes: `0` right or done, `3` not the answer yet, `2` no such lab or question, or a file that cannot be used. See
[LEARN.md](LEARN.md).

## `prohori parse`

Normalises a log into the common event schema. `--limit N` sets how many events the table shows.
See [PARSERS.md](PARSERS.md).

## `prohori detect`

Runs the 158 built-in rules (plus `--rules`) and prints the alerts and a summary.
The table shows the earliest 100 alerts and counts the rest by severity (`--limit N`, `0` for
all), so a late critical alert is never hidden silently; `-f json`
writes every alert as soon as it is raised. See [RULES.md](RULES.md).

With `--suppressions FILE` the table lists suppressed alerts per entry and rule and the summary
counts them (`alerts suppressed`); `-f json` writes each suppressed alert with its
`suppression` (entry id, reason, owner, expiry) and adds `suppressed` and `suppressed_by_entry`
to the summary on standard error.

```bash
prohori rules validate --suppressions samples/suppressions.yml
prohori detect app.jsonl --suppressions samples/suppressions.yml
```

`prohori rules import-sigma PATH... --out DIR` converts Sigma rules (files or directories) for
the subset Prohori supports and writes one rule file each; every rule not converted is listed
with its reason, and `-f json` writes the same as JSON. Existing files in `DIR` are kept unless
`--force`. Exit codes: `0` at least one rule converted, `1` none, `2` invalid usage. See
[RULES.md](RULES.md#importing-sigma-rules).

`--asn` fills `source.asn`, the network an address belongs to, from the GeoLite2 file named by `GEOLITE2_ASN_DB`, so that
[rules of your own](RULES.md#counting-by-network) can count by it; nothing is sent.

`--models` (also on `incidents` and `triage`) adds the anomaly detectors: source IPs whose
five-minute windows are unusual for the log get `low` alerts with `detector_kind: model`. The
robust z-score needs nothing extra; the Isolation Forest needs the `ml` extra and is skipped with a
note without it. See [ANOMALY.md](ANOMALY.md).

## `prohori rules`

```bash
prohori rules list [PATH...] [-f table|json]
prohori rules validate [PATH...] [--suppressions FILE] [-f table|json]
prohori rules test [PATH...] [-f table|json]
prohori rules import-sigma PATH... --out DIR
```

`list` shows the built-in rules or those in PATH, `validate` checks rule files without running them, and `test` runs every rule against the
positive and negative cases beside it (`<rule>.tests.yml`). Exit codes of `test`: `0` all passed, `1` a rule failed or has no cases, `2` invalid usage.
How to write rules and cases: [RULES.md](RULES.md).

## `prohori incidents`

Groups alerts into incidents and prints them, or writes JSON Lines with `-f json`. Options:
`--online`, `--no-enrich`, `--gap 30m`, `--env-file`. A run keeps at most 1,000 alerts per rule
and entities and 10,000 of each severity; the rest are counted (`alerts_not_kept` in the JSON
summary) and named in the incidents they belong to. See [INCIDENTS.md](INCIDENTS.md#bounded-alerts).

## `prohori report`

Renders one incident: `--format md|html|json|csv|pdf`, `-o FILE`, `--incident ID` (when the
file holds several), `--redact`, `--redact-ips`. Use `-o` on Windows rather than `>`; a PDF is
never written to a terminal.
See [REPORTS.md](REPORTS.md).

## `prohori notify`

Sends incidents to the configured channels (a signed JSON webhook, Slack, email):
`--incident ID`, `--channel webhook|slack|email` (repeatable), `--min-severity`, `--dry-run`
(print what each channel would get), `--again` (resend). Redacted by default; each incident
goes to each channel once, within an hourly limit. Settings and secrets come only from the
environment or `.env`. `--notify` on `triage` and `pipeline replay|tail|run` does the same for
each incident they build. Exit codes: `0` sent or skipped, `1` a delivery or redaction failed,
`2` invalid usage or settings. See [NOTIFY.md](NOTIFY.md).

## `prohori policy`

```bash
prohori policy validate FILE
prohori policy explain ALERTS [--policy FILE] [--alert ID] [-f table|json]
prohori policy init --level watch|ask|protect [--output FILE] [--replace] [--yes]
prohori policy show [FILE] [-f table|json]
prohori policy reload
```

`validate` checks an endpoint policy file and prints every problem with its line and
field path. `explain` reads one alert, an array or the JSON Lines of `prohori detect -f
json` (`-` for standard input) and shows, for each alert, which playbook would fire, at
which mode, which actions, and why; without `--policy` it uses the built-in policy,
which only observes. Neither acts on anything. Exit codes: `0` valid (warnings such as
an expired allow entry are printed), `2` an invalid policy or input.

`init` puts a [ready-made policy](ENDPOINT.md#ready-made-policies) into force: it asks you, then for administrator rights. The policy before it is kept;
one you wrote by hand is only put aside with `--replace`. With `--output` it only writes the file. `show` tells in plain words what is in
force, or what `FILE` would do. Exit codes: `0` done, `1` the service does not run or refused, `2` invalid usage or a policy of your own.

`reload` lets the running service read its policy file again; it needs administrator rights. A
file with mistakes is refused and the old policy stays in force. Exit codes: `0` loaded, `1`
refused, or the service does not run. See
[ENDPOINT.md](ENDPOINT.md#the-policy-file).

## `prohori audit`

```bash
prohori audit verify [--dir DIR] [--copy DIR] [--key/--no-key] [-f table|json]
prohori audit show [--dir DIR] [--kind KIND]... [--last N] [-f table|json]
```

`--dir` defaults to `PROHORI_AUDIT_DIR`. `verify` checks the chain of records, the signed
checkpoints and head (with the audit key: for the installed service's log the key file,
readable from an administrator prompt; otherwise the credential store, with the `endpoint`
extra), and
with `--copy` the checkpoint copy in a second folder; it reports the first broken link
with its file, line and the last record that checks out. It only reads the key, never
creates one. `show` prints the last records (50 by default), optionally of some kinds
(`open`, `alert`, `decision`, `proposal`, `action`, `undo`, `agent`, `breaker`, `hardening`, `note`,
`checkpoint`, `rotate`, `recovered`). Exit codes: `0` the log checks out (warnings are printed), `1` a
broken link, `2` invalid usage. See [ENDPOINT.md](ENDPOINT.md#the-audit-log).

## `prohori respond`

```bash
prohori respond list [--dir DIR] [--all] [--key/--no-key] [-f table|json]
prohori respond waiting [-f table|json]
prohori respond approve ID
prohori respond decline ID
prohori respond undo ID [--dir DIR]
prohori respond release --all [--dir DIR]
prohori respond reset-limit
prohori respond recovery-script [-o FILE]
```

Asks the running Prohori service; without one, or with `--dir` (or `PROHORI_AUDIT_DIR`), it reads the undo journal in
the audit folder. It lists the actions still in effect, or with `--all` every action, with its state
(`pending`, `active`, `permanent`, `undone`, `failed`, `refused`), target and expiry. It
checks the log first: if the log is broken it warns that the list cannot be trusted
(JSON: `journal_trusted: false`). It also says when Prohori limited itself (too many
actions in a minute). It only reads.

`waiting` lists what Prohori asks you about under `mode: ask`. `approve ID` does it. `decline ID`
leaves it; a downloaded or untrusted program may then run without a question from now on. And `reset-limit` lets Prohori act by itself again after it limited itself. The three need
administrator rights (Windows shows its prompt; on Linux use `sudo`) and the running service.

`undo` undoes one action and `release --all` every action still in effect, on this PC
(Windows and Linux; run them in an administrator prompt or with `sudo`). When the Prohori service runs they go
through it (it holds the audit log) and `--dir` is not needed. Otherwise they need `--dir`,
read the audit key (the service's key file or the credential store) without ever creating one,
and refuse to act
when the audit log does not verify. Exit codes: `0` everything undone, `1` an undo failed,
the journal is not trusted or the service refused, `2` invalid usage (an unknown id,
`release` without `--all`).

`recovery-script` prints `prohori-recover.ps1`, or writes it with `-o` (UTF-8 with a BOM
and Windows line endings, as Windows PowerShell expects; an existing file is not
overwritten). See [ENDPOINT.md](ENDPOINT.md#the-response-engine) and
[Recovery](ENDPOINT.md#recovery).

## `prohori service`

```bash
prohori service status [-f table|json]
prohori service install --from FOLDER [--no-start] [--yes]     # Windows
sudo prohori service install [--no-start] [--yes]              # Linux, from an environment of root
prohori service start
prohori service stop [--yes]
prohori service update --from FOLDER [--yes]
prohori service uninstall [--remove-data] [--yes]
prohori service sysmon [--install] [--yes] [-f table|json]
prohori service look-now                                        # take the regular looks at once
prohori service test-message                                    # one message on every way there is
```

Asks the Prohori service, over its named pipe, whether it is running, its mode, the actions
in effect, proposals waiting for you, whether it limited itself, and any policy or audit-log
problem; it also says when the service was stopped without notice, which Windows event
channels it reads, how many events it evaluated and what it cannot see (no Sysmon, a log or an
audit setting that is off), when its daily security checkup last ran, how many checks
need attention and whether its audit log still verifies, and when it last looked at the AI
agent's files and how many have problems. Before sending anything
it checks that the pipe is served by the installed service under `C:\Program Files\Prohori`
and refuses with a warning otherwise. When it is not running, `status` says whether it is
installed. Exit codes: `0` running, `1` not running or not trusted.

`install`, `start`, `stop` and `uninstall` ask Windows for the administrator prompt and run
only Prohori's own executable behind it: the build's `prohori-service.exe` for `install`, the
installed one under `C:\Program Files\Prohori` for the others. `install --from FOLDER` takes the
unpacked build, starts the service in `observe` mode and admits you to its pipe. `stop` and
`uninstall` ask for confirmation (`--yes` skips it). `uninstall` first undoes temporary
containment (frozen processes, network blocks, isolation) and removes nothing if that fails;
quarantined files and disabled startup entries stay, and the data folder with the audit log is
kept unless `--remove-data`, which is refused while any of them is recorded. Exit codes: `0`
done, `1` failed or the prompt was declined, `2` invalid usage. See
[ENDPOINT.md](ENDPOINT.md#installing-it-on-your-pc).

`sysmon` says whether Sysmon is installed (built in to Windows or from Sysinternals), whether
Windows has it built in, and whether the service reads it. `sysmon --install` (administrator
prompt, after asking) turns the built-in feature on and installs Sysmon with Prohori's
configuration, or saves an installed Sysmon's configuration and replaces it; it needs the
service installed, accepts Microsoft's licence terms for Sysmon when it installs, and says when
Windows needs a restart first. See [ENDPOINT.md](ENDPOINT.md#sysmon).

On Linux the service runs under systemd, `install`, `start`, `stop` and `uninstall` need `sudo`, `sysmon` does not apply, and a local socket takes the
place of the pipe. See [ENDPOINT.md](ENDPOINT.md#linux).

## `prohori checkup`

```bash
prohori checkup [--check ID]... [--details] [--local] [-f table|json]
prohori checkup --list
prohori checkup fix ID [--yes] [--allow-remote-session] [-f table|json]
prohori checkup protect FOLDER [--undo] [--yes] [-f table|json]
prohori checkup fix --undo ID [--yes]
prohori checkup fix --list [-f table|json]
```

Reads the protections of this PC: 33 on Windows (antivirus, apps and browsing, firewall and network, device
security, updates and accounts, remote access, logging), 18 on Linux and 9 on macOS
([the list](ENDPOINT.md#the-checkup-on-linux-and-macos)), and gives each a status (OK, weak, at
risk, needs admin, unknown, N/A), a short state and, for those that need attention, why it
matters and what to do, most important first. Nothing on the PC is changed. When the Prohori
service runs, it asks the service for a fresh run (or shows one from the last 30 seconds): the
service reads as SYSTEM, so every check has an answer, with the settings of the account that
installed it; the output says so (`source: service` in the JSON). If the service is not
running, cannot run it or takes over two minutes, or with `--local`, it reads from this prompt,
where a few checks need an administrator prompt to read and say so. `--check` shows only the
named checks (with their explanations); `--details` explains every check; `--list` prints the
check IDs. Text read from the PC is sanitized before it is printed. Exit codes:
`0` whatever was found, `2` invalid usage. A finding Prohori can fix says
`Prohori can do it: prohori checkup fix ID` (and `fix` in the JSON).

`fix ID` says what the fix changes and asks (`--yes` skips it), then has the running service
make it behind the administrator prompt; the previous values are recorded in the audit log, and
the check is run again. `--undo ID` puts them back; `--list` shows the fixes and which are in
effect. Exit codes: `0` done (or already so), `1` the service is not running, the prompt was
declined, or the change was refused, not taken by Windows or failed (the reason is printed),
`2` invalid usage or not Windows: on Linux and macOS the checkup says what to do and changes nothing. See
[ENDPOINT.md](ENDPOINT.md#fixes).

`protect` has Windows let only programs it knows write into one more folder (Controlled folder access); `--undo` opens it again. Windows' own folders and whole drives
are refused. Exit codes as for `fix`.

## `prohori guard`

```bash
prohori guard check [--shell bash|powershell|cmd] [--cwd DIR] [--policy FILE] [--agent NAME] [--project DIR] [-f table|json] COMMAND...
prohori guard destinations --dir DIR [--session ID] [--policy FILE] [-f table|json]
prohori guard hook-config [--agent claude|cursor|gemini|codex|cline]
prohori guard exec [--shell bash|powershell|cmd] [--session NAME] [--cwd DIR] -- COMMAND...
prohori guard shell [-- -c COMMAND | -Command COMMAND | /c COMMAND]
prohori guard rm [-r] [-f] [--session NAME] PATH...
prohori guard staged [-f table|json]
prohori guard restore ID
prohori guard purge ID | --older-than DAYS
prohori guard status [-f table|json]
prohori guard resume SESSION | --all | --reset
prohori guard snapshots [--session NAME] [-f table|json]
prohori guard show ID [-f table|json]
prohori guard rollback ID [--force]
prohori guard integrity [--accept [PATH...]] [--restore PATH] [-f table|json]
```

`check` reads COMMAND as the agent's shell would (default: PowerShell on Windows, bash
elsewhere; Claude Code's Bash tool on Windows is Git Bash) and prints the verdict: `allow` (no
objection), `ask` (you would be asked first) or `deny` (refused), with every finding and its
check name. Quote the command so your own shell passes it unchanged; several words are joined
with spaces. `--cwd` is the agent's working folder (default: here). The protected paths of the
installed policy (`C:\ProgramData\Prohori\policy.yml`) are added when it exists; `--policy`
uses another file's `protected_paths` and `guard` limits instead. Recursive deletes are counted
on disk as the hook does, so a large one shows as `bulk-delete`, and secrets in what the command
sends or reads are checked as the hook does (`secret`). The hosts the command connects to are
printed (`connects to:`, and `hosts` in JSON) and judged by the network mode
(`new-destination`); `--agent` (`claude-code`, `cursor`, `gemini`, `codex`, `cline`) takes that
agent's mode and hosts from the policy, otherwise the general mode applies. `--project` is the
agent's project folder: writes and deletes outside it are asked about (`outside-project`, as
the policy's `guard.boundary` says); without it there is no boundary. Nothing is run. Exit
codes: `0` allow, `3` ask or deny, `2` invalid usage.

`destinations` reads the `agent` records in the audit folder (`--dir`, or `PROHORI_AUDIT_DIR`)
and lists every host agents' calls connected to, once per session: the agent, the first time,
the number of calls, the strictest answer (`allow`, `ask`, `deny`) and whether the host is on
that agent's network allow-list in the installed policy (or `--policy`) now. `?` is a host the
guard could not read. `--session` shows one session. JSON output is one object per line. See
[ENDPOINT.md](ENDPOINT.md#network-destinations).

`hook-config` prints the `PreToolUse` hook for Claude Code's settings: the Python Prohori runs
in, started directly with `args` (no shell), for the shell, file, read and web fetch tools, with
`onFailure: block` so a hook that cannot run stops the call. Merge it into
`~/.claude/settings.json` yourself. The hook itself is `python -P -m prohori.endpoint.guard.hook`.
It also prints a `PostToolUse` hook, `python -P -m prohori.endpoint.content.hook`, run after web
fetches and searches, shell commands and MCP tools: it reads the result for hidden instructions
and warns (it never stops a call). `--agent cursor`, `gemini` or `codex` prints that agent's
hook settings instead, and `--agent cline` Cline's `PreToolUse` hook script; where each goes is
printed to standard error. Each runs `python -P -m prohori.endpoint.guard.hook --agent NAME`. See
[ENDPOINT.md](ENDPOINT.md#adding-it-to-other-agents).

`shell` with no arguments prints where `prohori-shell` is (next to `prohori`) and how to point
an agent at it (`COMSPEC` on Windows, `SHELL` elsewhere). With a shell invocation after `--`
(`-c`, `-Command` or `/c` and the command) it checks and runs it as `prohori-shell` does: exit
code 4 when refused or not approved, otherwise the command's own. `prohori-shell` itself takes
the invocation directly, as the shell it replaces would (`prohori-shell /d /s /c "dir"`), and
refuses to start without a command (exit code 2). See
[ENDPOINT.md](ENDPOINT.md#agents-without-hooks).

`exec` decides about COMMAND as the hook would (the general network mode, and the git work
tree around its working folder as the project folder) and then runs it: one word is a command line for
`--shell`, several words are a program and its arguments, run without a shell. A refusal prints
the reason and exits `4`; a question is asked at the terminal (an answer piped in is refused,
exit `4`), and a delete it asks about is staged instead of run. Otherwise the command's own exit
code is returned. `--session` names the count the velocity breaker keeps (default `exec`).

`rm` moves each PATH to the staging folder by renaming it (`-r` for folders, `-f` to skip
missing paths) and prints the staging's ID; exit `1` if anything was left in place, with the
reason. `staged` lists stagings with their size and state; `restore ID` moves the items back,
never over something there now (exit `1` if any is left); `purge` deletes staged items for good
after asking at the terminal. `status` shows the state folder (`~/.prohori/guard`), the breaker's limit, the sessions it counted or
paused, and how much is staged; `resume` ends a pause (one session, `--all`, or `--reset` to
start a broken record again), after asking at the terminal. See
[ENDPOINT.md](ENDPOINT.md#deletes-you-can-take-back).

`snapshots` lists the snapshots taken before agent changes (and before rollbacks), oldest first,
with their size. `show ID` compares each item with how it is now (`as before`, `as recorded`,
`changed`, `not kept`) with a diff for text files, and checks each recorded diff against its
hash. `rollback ID` puts back what the snapshot kept, after snapshotting what it overwrites
(the new snapshot's ID is printed, to undo the rollback); a file changed after the agent wrote
it is left unless `--force` is given. Exit `1` if anything conflicted or failed.

`integrity` lists the agent's instruction, memory and settings files with their state against
the approved copies (`approved`, `changed`, `new`, `missing`) and what is wrong with them, quoting
the text found. Exit `3` when a file changed or has problems. `--accept` approves what the files
(or the PATHs) hold now, after asking at the terminal (exit `4` if not approved); `--restore PATH`
puts the approved copy back, keeping what was there in a snapshot. See
[ENDPOINT.md](ENDPOINT.md#the-agents-own-files). See
[ENDPOINT.md](ENDPOINT.md#snapshots-and-rollback) and [ENDPOINT.md](ENDPOINT.md#ai-agent-guard).

## `prohori scan`

```bash
prohori scan FILE... [--trusted] [-f table|json]
```

Reads each file (`-` for standard input) as content from outside, such as a saved web page, a
downloaded document or a tool's output, and lists the signs of hidden instructions aimed at an
AI agent. That covers hidden page text addressed to an AI, instructions such as "ignore all
previous instructions", invisible characters, and base64 or `data:` links that carry text. Each
sign shows its line and the text found, cleaned for the terminal. `--trusted` reads the file as
one of the agent's own instruction files instead, with fewer checks. Of a long file, the first
256 KB and the last 64 KB are read. Signs are evidence, not proof. Exit codes: `0` no signs,
`3` signs found, `2` invalid usage. See [ENDPOINT.md](ENDPOINT.md#content-from-outside).

## `prohori mcp`

```bash
prohori mcp wrap FILE [--write] [--undo]
prohori mcp pins [-f table|json]
prohori mcp approve NAME
```

`wrap` shows which MCP servers in FILE (a project's `.mcp.json`, or `~/.claude.json`) would run
behind Prohori's proxy; `--write` rewrites the file after keeping a backup copy next to it
(`FILE.prohori-backup-<time>`), and `--undo` takes them out again. Only local servers'
`command` and `args` change; `env` values are never shown. `pins` lists each server that has
run through the proxy: how many tools are pinned, since when, and whether it is suspended and
why. `approve` shows what a suspended server's tools now say against what was pinned, asks at
your terminal (an answer piped in is refused, exit code `4`) and pins the tools as they were
listed when the server was suspended; the agent sees them from its next session. With the service running it
needs administrator rights; on Linux it prints the one command for `sudo` (`prohori mcp seal`), which nobody types
by hand. The proxy itself is
`python -P -m prohori.endpoint.mcp.run --name NAME -- COMMAND...`, which `wrap` writes. See
[ENDPOINT.md](ENDPOINT.md#mcp-servers).

## `prohori agents`

```bash
prohori agents check [--project DIR]... [--details] [-f table|json]
prohori agents fix ID [--version VERSION] [--project DIR]...
prohori agents fix --undo FIX
prohori agents fix --list [-f table|json]
prohori agents sessions [-n N] [--dir DIR] [-f table|json]
prohori agents session ID [--page N] [--files] [--dir DIR] [--summary] [-f table|json]
prohori agents session ID -f html|pdf [-o FILE] [--dir DIR] [--summary]
prohori agents rollback ID [--dry-run]
```

`check` looks for Claude Code, Claude Desktop, Cursor, Windsurf / Devin Desktop, VS Code (with
GitHub Copilot, Cline, Roo Code and Continue), Codex CLI, Gemini CLI, Aider, Ollama and
LM Studio in the places their documentation names, and reports settings that skip approval,
allow-lists that allow anything, MCP servers fetched from an unpinned package or a web address,
keys in plain text (shown only as `[REDACTED:kind]`), Claude Code without Prohori's hook, MCP
servers outside Prohori's proxy, model servers open to the network, and agent files other users
may change. Each finding says why it matters and what to do. The current folder, each
`--project` and the projects Claude Code knows are checked; `--details` also lists each agent's
MCP servers and what showed it is there. It only reads, as you. A file it cannot read or
understand is listed as not checked. Exit codes: `0` nothing to report, `3` findings, `2`
invalid usage. See [ENDPOINT.md](ENDPOINT.md#ai-setup-checkup).

`fix ID` makes the fix `check` offers for that finding (`Prohori can fix it: prohori agents
fix ID`): Prohori's hooks in Claude Code's settings, local MCP servers behind the proxy, an
MCP package pinned at an exact version (`--version`, or the one already downloaded on this PC),
`OLLAMA_HOST` set back to `127.0.0.1`, or a local MCP server's key moved into Windows
Credential Manager (the proxy reads it when it starts the server). It shows the change and asks at your terminal (an
answer piped in is refused, exit code `4`), records the change, then makes it. `--undo FIX`
takes a fix back (exit code `1` if it cannot: the setting was changed again since); `--list`
shows the fixes and whether they are still in effect. See
[ENDPOINT.md](ENDPOINT.md#fixes-you-can-undo).

`sessions` lists the sessions the guard's hook saw, the latest first: when, in which project, and
how many files changed, commands ran, and actions were refused, asked about or staged. `session ID`
(the start of an id is enough) lists the files changed, the hosts named, and every command and
change in order, with the guard's reason and the command that puts it back; 50 steps a page.
`--dir` (or `PROHORI_AUDIT_DIR`) also reads the service's audit log and links each step to its
record. `-f html` or `pdf` (the `pdf` extra) gives the whole session as one document; `-o` writes
it to a new file and never overwrites one. `--summary` adds a paragraph by a language model on
this PC (`PROHORI_LLM_PROVIDER=ollama`); without one it says so on stderr and goes on. Nothing the
session touched is changed. Exit codes: `0`, or `2` for no such session or invalid usage. See
[ENDPOINT.md](ENDPOINT.md#session-timeline).

`rollback ID` puts back what one session changed: files, registry keys, environment variables, git
state and staged deletes. It lists what goes back, what it leaves (anything something else changed
since, or whose copy is gone) and what cannot be undone, then asks at your terminal (an answer
piped in is refused). `--dry-run` stops after the list. The rollback is snapshotted first, so it
can be undone. Exit codes: `0` everything Prohori could plan was put back (the list of
what it cannot undo still applies), `1` something was left or failed, `2` no such session, `4` not confirmed. See [ENDPOINT.md](ENDPOINT.md#rolling-a-session-back).

## `prohori drill`

```bash
prohori drill agents [-f table|json]
prohori drill pc [-f table|json]
```

`agents` tests the guard's hook in your Claude Code settings with harmless descriptions of agent
attacks and shows what it answers. Nothing described is carried out, and nothing is left behind.
Exit codes: `0` the hook is in place and answered every case as it should, `3` it is missing or a
case got through. See [ENDPOINT.md](ENDPOINT.md#testing-your-own-set-up).

`pc` does three harmless things that look like steps of an attack and shows how soon the running service alerts. Exit codes: `0` each
was alerted in time, `1` the service does not run, `3` one was not. See [ENDPOINT.md](ENDPOINT.md#try-it-yourself).

## `prohori pkg`

```bash
prohori pkg check NAME... [-e pypi|npm|crates|go] [--online] [--internal PREFIX]... [-f table|json]
prohori pkg lock FILE... [--internal PREFIX]... [-f table|json]
prohori pkg update [-e pypi|npm|crates|go]...
```

`check` compares package names with popular ones and, with `--online`, asks the public registry
whether they exist, how old they are, who published the newest version and whether installing them runs
code. `lock` reads `uv.lock`, `package-lock.json`, `requirements*.txt`, `Cargo.lock` or `go.sum` and finds packages without a hash, unusual sources and
odd names. `update` downloads the public list of malicious packages, which `check`, `lock` and the
AI-agent guard then use offline. Exit codes: `0` nothing serious, `3` something needs a closer look, `1` a
list could not be renewed, `2` invalid usage. See [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md).

## `prohori model`

```bash
prohori model scan FILE... [--sha256 HASH] [--quarantine] [-f table|json]
```

Reads pickle, joblib, PyTorch, NumPy, skops, Keras and safetensors files without loading them and
says what loading them would run. `--sha256` compares one file with the hash its publisher states;
`--quarantine` renames unsafe files to `NAME.unsafe`, never over another file. Exit codes: `0`
nothing serious, `3` something needs a closer look, `2` invalid usage or a file it cannot open. See
[SUPPLY_CHAIN.md](SUPPLY_CHAIN.md#check-a-model-file).

## `prohori extensions`

```bash
prohori extensions check [--all] [--no-history] [-f table|json]
prohori extensions block ID [--browser chrome|edge|brave] [--yes] [-f table|json]
prohori extensions unblock ID [--browser chrome|edge|brave] [--yes] [-f table|json]
prohori extensions blocked [-f table|json]
```

`check` lists the extensions of your Chrome, Edge, Brave and Firefox profiles, what each could do in plain words,
and which ask for more than at the last look. Reads the browsers' files only. Exit codes: `0` nothing new to worry
about, `3` an extension came to ask for more, comes from elsewhere, or is new and risky.

`block` switches an extension off for everyone who uses this PC, keeping its data; `unblock` takes back a
block Prohori made. Both say what changes, ask, and run in the Prohori service behind the administrator prompt.
`--browser` is needed only when the ID is in several browsers, or in none. Exit codes: `0` done (or you said
no), `2` a wrong ID or browser, and the service commands' codes when the service is down or the change was
not made. See [ENDPOINT.md](ENDPOINT.md#browser-extensions).

## `prohori url`

```bash
prohori url check URL... [--dir DIR] [-f table|json]
prohori url message FILE... [--dir DIR] [-f table|json]
```

`check` says which site a link really goes to and what is odd about it. Nothing is opened or sent anywhere; put the link in
quotes when it holds a `&`. `--dir` is the blocklist directory, as for `prohori intel`. Exit codes: `0` nothing that
needs a closer look, `3` something does, `2` an address that cannot be read.

`message` reads a saved e-mail (`.eml`), page or text, `-` for standard input, and looks at its sender, links,
attachments' names and words. The exit codes are the same. See [ENDPOINT.md](ENDPOINT.md#links).

## `prohori decoys`

```text
prohori decoys place [--folder DIR]... [--watch/--no-watch] [--yes]
prohori decoys list [--folder DIR]... [--output table|json]
prohori decoys refresh [--yes]
prohori decoys remove [--folder DIR]... [--yes]
```

Puts three small hidden files into your Desktop, Documents and Pictures and false passwords and keys where thieves look, tells whether they are untouched, renews them,
and takes them away again. Placing them needs no rights; that Windows records who touches them does (`--no-watch` leaves it out). With `--folder` only those folders
get decoys, without false passwords and without the watch. An existing file is never replaced, and `remove` keeps a decoy that was changed. Exit codes: 0; 1 when the
service does not run or did not make the change; 2 when a folder does not exist or could not be written to, and on macOS; 3 when `list` finds a changed one.
On Linux the kernel tells who touches them, so no rights are asked for and `--watch` changes nothing.
See [ENDPOINT.md](ENDPOINT.md#ransomware).

## `prohori vault`

```text
prohori vault status [--output table|json]
prohori vault list [--dir DIR] [--output table|json]
prohori vault test [RUN] [--dir DIR]
prohori vault restore RUN --to DIR [--under PATH] [--dir DIR]
```

`status` asks the service when it last copied the folders named under `vault` in the policy. `list` and `restore` read the vault
itself, which only administrators may do: open the terminal with "Run as administrator". `restore` writes into a new folder,
each file below its drive letter, and replaces nothing; `--under` takes only one folder or file. `test` reads up to 200 files of a run back, compares them and writes nothing; exit code 3 when one is damaged. Exit codes: 0; 2 when the run or
folder is wrong, the vault may not be opened, or a file could not be written; 1 without the service (`status`).
See [ENDPOINT.md](ENDPOINT.md#the-vault).

## `prohori summary`

```text
prohori summary [--days N] [--dir DIR] [-f table|json]
```

What happened in the last `--days` days (1 to 31, default 7): days watched, alerts, what Prohori did, what waits for you, and what the checkup says. Asks the
service; `--dir` counts an audit folder instead. Exit codes: `0` told, `1` the service is not running, `2` invalid usage.
See [ENDPOINT.md](ENDPOINT.md#your-week-in-five-lines).

## `prohori story`

```text
prohori story list [--output table|json]
prohori story show ID [--format table|json|html|pdf] [--output FILE] [--summary]
```

Alerts of the service that belong together, as one story: the program that started it, the alerts in order, the programs, files,
settings and connections its processes touched, and what Prohori did or waits to do. `--format html` or `pdf` writes a page to
keep or to show to somebody who helps, with account names and recognised passwords replaced; an existing file is never overwritten.
`--summary` adds a paragraph by a model on this PC (`PROHORI_LLM_PROVIDER=ollama`) and is refused for any other. Needs the running service; without it, or for
an unknown ID, the exit code is 1. See [ENDPOINT.md](ENDPOINT.md#one-story).

## `prohori team`

```text
prohori team new-key FILE
prohori team collect --key FILE -o BUNDLE [--days N] [--name TEXT] [--no-encrypt]
prohori team report BUNDLE... --key FILE [-o DIR] [--format md|html|json|csv|pdf] [--exit-zero]
prohori team word NAME --key FILE
```

`new-key` makes the key a team shares by hand. `collect` reads this PC's Windows logs into a sealed file, with code words instead of
names. `report` checks the files, puts their events together and writes `team.md` and a report for each incident. `word` tells the code
word of an account or PC. Nothing is sent. Exit codes: `0` done, `2` a file, the key or an option cannot be used, `3` incidents were
found. Encryption needs the `team` extra. See [TEAM.md](TEAM.md).

## `prohori startup`

```text
prohori startup list [--new] [--odd] [--output table|json]
prohori startup disable ID [--yes]
prohori startup restore ID
```

The programs, scripts, scheduled tasks and services that start by themselves, as the Prohori service saw them last, the newest
first. `--new` leaves out what was there at its first look, `--odd` shows only what is worth a look. Exit codes: 0; 1 without the
service. Without the service, `prohori check-pc` judges the same places once. See
[ENDPOINT.md](ENDPOINT.md#what-starts-by-itself).

`disable` switches off the entry with the id that `list` shows (`st-...`); `restore` puts it back by the action's id (`act-...`), which `disable` and `list` name. Both
need administrator rights. What belongs to Windows is refused with the reason. Exit codes: 0 done; 1 refused or without the service; 2 no such id.

## `prohori credentials`

```text
prohori credentials watch [--yes] [-f table|json]
prohori credentials unwatch [--yes] [-f table|json]
prohori credentials status [-f table|json]
prohori credentials find DIR [-f table|json]
```

`watch` has Windows record which programs read your browsers' saved passwords and sign-ins, SSH and cloud keys and Windows' saved
credentials. The Prohori service makes the change behind the administrator prompt, and `unwatch` takes back exactly that. Nothing in
the files is read. The exit codes are those of `prohori checkup fix`; `status` gives 1 without the service.

`find` looks for keys and passwords in ordinary files below a folder and tells where they are, their kind, and whether Git keeps the
file, never the key. It needs no service. Exit codes: 0 for none, 3 when there are any, 2 for a wrong folder.
See [ENDPOINT.md](ENDPOINT.md#saved-passwords-and-keys).

## `prohori senses`

```text
prohori senses [-f table|json]
```

Which programs used your camera and microphone last, those that use one right now first. It reads the notes that Windows keeps for its
privacy settings, needs no service and no administrator rights, opens neither device and records nothing. Exit code 0.
See [ENDPOINT.md](ENDPOINT.md#camera-and-microphone).

## `prohori connections`

```bash
prohori connections            # programs that are connected, or that others can reach
prohori connections --all      # also those only this PC can reach
prohori connections -f json
```

For each program: whether it is signed, the ports it waits at, and the addresses it is connected to now. An address on one of the lists of `prohori intel update` stands first and
is marked. Without administrator rights some programs of other users cannot be named. It reads only and sends nothing.

## `prohori router`

```bash
prohori router
prohori router -f json
```

Asks your router over UPnP which calls from the internet it passes on, and to which device. One call goes into your own network, then questions to the router; nothing is changed and
nothing goes to the internet. Exit code 3 when there are doors. A router with UPnP switched off does not answer, which is good.

## `prohori file`

```bash
prohori file check FILE...
prohori file check FILE -f json
```

Looks into files without opening, running or unpacking them ([what is looked at](ENDPOINT.md#may-i-open-this-file)). It names what is inside an archive or disk image, what is odd, and the
SHA-256. Files up to 256 MB are read. Exit code 3 when something needs a closer look.

## `prohori mail`

```bash
prohori mail check FILE.eml...
prohori mail check - < mail.eml
```

Reads saved mails and says who really sent them, where the links go, what the attachments are and which words press you ([what is looked at](ENDPOINT.md#is-this-mail-what-it-seems)). Works offline; nothing is
opened or saved. Exit code 3 when something needs a closer look.

## `prohori secrets`

```bash
prohori secrets scan FOLDER...
prohori secrets scan FOLDER --all
```

Finds keys and passwords that lie in your files ([what is found](ENDPOINT.md#keys-and-passwords-lying-in-files)). The values are never shown, also not in the JSON output. Exit code 3 when something
was found.

## `prohori outdated`

```bash
prohori outdated --update
prohori outdated -f json
```

Compares the installed programs with the holes that attackers use now ([what is covered](ENDPOINT.md#programs-with-holes-attackers-use)). Only `--update` goes to the network, with one
request that names no program. Exit code 3 when something is found.

## `prohori password`

```bash
prohori password check
prohori password check --online
prohori password check --online --list FILE.csv
```

Says whether a password is weak and, with `--online`, whether it is known from a leak ([what is sent](ENDPOINT.md#known-passwords)). It is asked for without showing it and cannot be given on
the command line. Exit code 3 when one is weak or known.

## `prohori neighbours`

```text
prohori neighbours refuse [--yes] [-f table|json]
prohori neighbours allow [--yes] [-f table|json]
prohori neighbours status [-f table|json]
```

`refuse` adds one Windows Firewall rule that refuses connections from the local network to this PC's file sharing, Remote Desktop, SSH
and remote administration (TCP 22, 135, 139, 445, 3389, 5985, 5986). `allow` takes it back. The Prohori service makes the change behind
the administrator prompt. The exit codes are those of `prohori checkup fix`; `status` gives 1 without the service.
See [ENDPOINT.md](ENDPOINT.md#the-network-around-you).

## `prohori downloads`

```bash
prohori downloads check FILE... [-f table|json]
prohori downloads list [-f table|json]
```

`check` says where a file was downloaded from (Windows' mark of the web), whether it carries a signature Windows
trusts, and its SHA-256. It does not run the file and asks no server. Exit code `3` for a downloaded file without a
trusted signature. `list` shows the ones that were started while the Prohori service ran, and the command that lets a
held one run. See [ENDPOINT.md](ENDPOINT.md#downloaded-programs).

## `prohori check-pc`

```bash
prohori check-pc [--days N] [-l en|bn] [-o PAGE.html] [--bundle FILE.zip] [-f table|json]
```

Looks back over what Windows itself recorded (30 days, or as far as Windows kept it) and at the places where attackers
hide, and answers in plain words. `-l bn` answers in Bangla. `-o` also saves the answer as a page, and `--bundle` a ZIP
file for somebody who helps you; neither replaces a file that exists. Only reads your PC, and sends nothing anywhere. In an administrator prompt it also reads the security log. On Linux it reads the journal
and asks for `sudo` to see everything; it does not run on macOS. Exit codes: `0` nothing
suspicious, `3` something was found. See [ENDPOINT.md](ENDPOINT.md#has-my-pc-been-hacked).

## `prohori help-me`

```bash
prohori help-me [scam|ransomware|account|program|lost|unsure] [-l en|bn] [--look|--no-look]
                [-o PAGE.html] [--bundle FILE.zip] [-f table|json]
```

Says what to do when you think you were hacked. Without a situation it asks what happened, then a few questions; Enter
means "not sure". A step is left out only after a clear no. Outside a terminal nothing is asked and every step is shown.
`--look` also looks at this PC, as `check-pc` does, and for remote-access programs and protections that are off. `-o` saves
the plan as a page; `--bundle` saves the plan, the report and questions to fill in. Neither replaces a file that exists.
It sends nothing. At a terminal, with the Prohori service running, it offers to cut the PC off for an hour, to freeze a
remote-access program, or to quarantine an unknown one; nothing is changed without a yes to that question and Windows'
administrator prompt, and no option answers for you. Exit codes: `0`, or `2` for invalid usage. See
[ENDPOINT.md](ENDPOINT.md#i-think-ive-been-hacked).

## `prohori enrich`

Looks up IP addresses: `--offline`, `--format table|json`, `--no-cache`, `--env-file`.
See [ENRICHMENT.md](ENRICHMENT.md).

## `prohori intel`

```bash
prohori intel update [LIST...] [-f json]    # download (default: feodo, spamhaus-drop)
prohori intel list [-f json]                # built-in lists, terms, what is stored and its age
prohori intel lookup VALUE... [-f json]     # IP addresses, domains or URLs, offline
prohori intel import FILE --name NAME --type ip|domain|url [--category TEXT] [--match-subdomains]
prohori intel remove NAME
```

All take `--dir DIR` (default `PROHORI_INTEL_DIR`, else `intel` next to the enrichment cache)
and `--env-file`. `update` is the only one that uses the network; a list downloaded sooner than
its publisher allows is skipped. Exit codes: `update` 0 every list updated or skipped, 1 a list
failed (the stored one is kept); `lookup` 0 nothing listed, 3 something listed; `import` 0, or 2
for a file that is not a list of that type; `remove` 1 when there is no such list; 2 invalid
usage everywhere. See [ENRICHMENT.md](ENRICHMENT.md#threat-intel-blocklists).

## `prohori explain`

```bash
prohori explain INCIDENT [--incident ID] [--provider none|mock|gemini|ollama|openai-compatible]
                [--model NAME]
                [--mask-ips] [--show-payload] [--keep-pseudonyms] [--max-tool-calls N]
```

Explains an incident in plain language with an LLM: summary, why it matters, evidence, next
steps and caveats. **Off by default**: with the provider `none` (the default) it prints that
nothing was sent and exits 0. The provider comes from `--provider` or `PROHORI_LLM_PROVIDER`;
`gemini` reads its key from `GEMINI_API_KEY`, `ollama` calls a local Ollama server (nothing
leaves the machine) and `openai-compatible` calls `PROHORI_LLM_BASE_URL`.

- **Redaction.** Account names, ids and emails are replaced with pseudonyms before anything is
  sent, and IP addresses too with `--mask-ips`. Event descriptions from the logs are never sent.
- **`--show-payload`** prints exactly what would be sent, and sends nothing.
- **Fallback.** If the provider cannot answer (no key or model, the daily budget or a rate
  limit reached, a timeout, a server that is not running, a blocked answer), a local summary is shown. stderr says why and whether anything
  was sent.
- **`--keep-pseudonyms`** shows the answer as the model wrote it. By default the real values
  are put back locally.
- **Sources and checks.** The incident's ATT&CK techniques and its rules' runbooks are given as
  sources, and the model may make up to `--max-tool-calls` (default 3) read-only lookups. An
  answer that cites an address, account, id, technique or link not found in the incident or the
  sources is rejected, and the local summary is shown.

Exit codes: `0` explained, summarised or off; `1` redaction could not remove every personal value
(nothing was sent); `2` invalid usage, input or setting. Details:
[LLM_ANALYST.md](LLM_ANALYST.md).

## `prohori ask`

```bash
prohori ask "QUESTION" [--incident-file INCIDENT [--incident ID]] [--provider ...] [--model NAME]
            [--mask-ips] [--show-payload] [--keep-pseudonyms] [--max-tool-calls N]
```

Answers a question from the best-matching ATT&CK techniques and runbook sections, found locally
with BM25, and about an incident if you pass `--incident-file` (`-f`). The model cites the
sources as `[S1]`, `[S2]`, which are listed after the answer. It is subject to the same
redaction, fencing, tool limits and answer checks as `explain`. With the provider `none` it
prints the best-matching sources and sends nothing. `--show-payload` needs `--incident-file`.
Exit codes as for `explain`.

## `prohori simulate`

Writes a labelled scenario: `--out DIR`, `--seed`, `--variant default|heldout|heldout2`,
`--set NAME=VALUE` (repeatable), `--list`. See [SIMULATOR.md](SIMULATOR.md).

## `prohori score`

```bash
prohori score flows.csv --model cicids2017/hgb-seed0            # a model under ./models
prohori score flows.csv -m models/unsw-nb15/hgb-seed1.skops --fpr 0.01 -f json --top 0
prohori score flows.csv -m shared/hgb-seed0.skops --sha256 <hash from a source you trust>
```

Scores every flow in a CSV with a model saved by `python -m prohori.ml.train` (see
[MODEL_CARD.md](MODEL_CARD.md)) and lists the flagged flows, highest score first, with a summary.
It needs the `ml` extra (`pip install "prohori[ml]"`); without it the command says so and exits
with `1`.

- **Input:** the columns of the dataset the model was trained on: CICFlowMeter output for a
  `cicids2017` model, UNSW-NB15 partition columns for a `unsw-nb15` model. A missing column is
  an error that names it; label columns are ignored. The file is read in chunks, and `-` reads
  standard input.
- **Threshold:** `--fpr` picks one of the model's frozen thresholds (`0.01` or `0.001`, the
  false-positive rate it was set for on validation data); the default is the strictest.
- **Output:** a table, or `-f json` with every count and the flagged flows. Addresses, ports and
  timestamps are shown next to flagged flows to help find them, but never used for scoring.
  `--top N` limits the list (default 20, `0` for all); `--models-dir` (default `models`) is where
  model names are looked up; `--exit-zero` exits `0` when flows are flagged.
- **Safety:** model files are skops files (since 1.1), read without pickle and only into the
  types a Prohori model needs. The command refuses a file whose SHA-256 does not match its JSON
  sidecar, or `--sha256 HASH` when given (the one check that stops someone who can replace both
  files), and a model made with another major or minor version of Python, scikit-learn, numpy or
  pandas unless `--allow-version-mismatch` is passed (it then warns). A 1.0 `.joblib` model
  still loads, through an unpickler limited to the classes a model needs, with a warning to
  retrain it. Only use models you trained yourself or got from someone you trust. A model
  trained on lab data misses attacks and flags benign flows on other networks (see the
  cross-dataset results in the model card): treat flagged flows as leads.

To try it on the repository's synthetic fixtures:

```bash
uv run python -m prohori.ml.train --dataset cicids2017 --data-dir tests/fixtures/ml --seeds 0 --variants cleaned --no-cache --out tmp/results.json --models-dir tmp/models
uv run prohori score tests/fixtures/flows.csv --model cicids2017/iforest-seed0 --models-dir tmp/models --fpr 0.01
```

## `prohori pipeline`

```bash
prohori simulate web-scanning --seed 1 --out logs   # write a simulated log to replay
prohori pipeline replay logs/web-scanning.log --times 2      # replay, then stop
prohori pipeline tail /var/log/auth.log --year 2026          # follow until Ctrl+C
```

Runs the streaming pipeline in lite mode, one process without Docker: lines go to the `raw-logs`
topic and are parsed, run through the rules and grouped into incidents. Events, alerts,
incidents and rejected messages (dead letters) are written to DuckDB, each id once. It needs the
`pipeline` extra (`pip install "prohori[pipeline]"`); without it the command says so and exits
with `1`. See [PIPELINE.md](PIPELINE.md).

- **`replay FILE...`** publishes whole files and stops when everything is written. `--times N`
  publishes each file N times; the database still gets each row once. Exits `1` if every line
  was rejected.
- **`tail FILE...`** follows growing files through log rotation (rename or truncation) and
  continues where it stopped when run again. `--poll SECONDS` sets how often it checks (default
  1). Ctrl+C finishes the current batch, writes the incidents still open and exits `0`.
- **Both:** `--state DIR` (default `.prohori/pipeline`) holds the topics, positions and, unless
  `--db FILE` says otherwise, `prohori.duckdb`. Rule, parser, `--lateness`, `--gap` and
  enrichment options (`--online`, `--no-enrich`, `--env-file`) work as for `prohori incidents`.
  When the command stops it prints a table of counters per stage; `-f json` prints them as JSON,
  with the parser and rule engine counters and the row count of each table.

The Docker stack (needs Docker and a clone of the repository):

```bash
prohori pipeline up                                          # build, start, wait until healthy
prohori pipeline up --orchestration                          # ... and Airflow with the scheduled jobs
prohori simulate web-scanning --seed 1 --out logs   # write a simulated log to replay
prohori pipeline replay logs/web-scanning.log --bootstrap 127.0.0.1:19092
prohori pipeline status                                      # services, health, warehouse rows
# dashboards: http://127.0.0.1:13000
prohori pipeline down --volumes                              # stop and delete the data
```

- **`up`** runs `docker compose up --wait` on `pipeline/docker-compose.yml` (`--file` for
  another), building the image first unless `--no-build`. `--timeout` (default 300 seconds)
  bounds the wait. Exits `1` if a service does not become healthy. Prints where the dashboards
  are ([DASHBOARD.md](DASHBOARD.md)); `PROHORI_GRAFANA_PORT` moves them. `--orchestration` also
  starts Airflow on <http://127.0.0.1:18080> with the scheduled jobs
  ([ORCHESTRATION.md](ORCHESTRATION.md)); `down` always stops it too. The first `up` generates
  the stack's passwords into `pipeline/.env` (git-ignored) and prints the Grafana and Airflow
  ones once, on a terminal only.
- **Kafka login:** `replay`, `tail` and `run` with `--bootstrap` log in with SASL/SCRAM when
  `PROHORI_KAFKA_USER` and `PROHORI_KAFKA_PASSWORD` are set; for the stack's own address they use
  the producer login from `pipeline/.env` by themselves. A broker without a login needs neither.
- **`status`** lists the services with their state and health, and the row counts in the
  warehouse's `raw` schema (`--postgres DSN`; default: the stack's). `-f json` gives the same as
  JSON, with the dashboards' address. Exits `1` unless every service is healthy.
- **`down`** stops the stack and removes its containers and network; `--volumes` also deletes
  the topics and the warehouse.
- **`replay --bootstrap HOST:PORT`** and **`tail --bootstrap HOST:PORT`** only publish raw lines
  to the stack's broker; its containers do the rest.
- **`load-labels LOG...`** loads the simulator's ground truth for logs that were replayed
  (`NAME.labels.jsonl` next to each log unless `--labels`; the scenario from `manifest.json`
  unless `--scenario`; the same parser options as the replay). **`load-results RESULTS...`**
  loads flow-model results (`results/ml_*.json`), stamped with each file's time or
  `--evaluated-at`. Both write to the DuckDB file (`--state`, `--db`) or to PostgreSQL
  (`--postgres` or `PROHORI_POSTGRES_DSN`) and add nothing when loaded twice. They feed the dbt
  models in [WAREHOUSE.md](WAREHOUSE.md).
- **`digest`** summarises what was stored in the last `--hours` (default 24): incidents by
  severity, the top `--limit` incidents by score, alerts per rule and dead letters, as Markdown
  or `-f json`, printed or written to `--out FILE`.
- **`check-recall RESULTS`** exits 1 when a flow model's mean test recall in a results file is
  below `--min-recall` (default 0.62), for `--model` (hgb), `--variant` (cleaned) and
  `--operating-point` (fpr_0.01); 2 if the file has no such runs.
- **`refresh-enrichment`** removes expired enrichment cache entries and looks up again the
  public source addresses of events stored in the last `--days` (default 7, at most `--limit`
  addresses). Offline unless `--online`, which uses the API keys you configured.

  All three read the DuckDB file (`--state`, `--db`) or PostgreSQL (`--postgres` or
  `PROHORI_POSTGRES_DSN`); the scheduled jobs run them ([ORCHESTRATION.md](ORCHESTRATION.md)).
- **`run --stage normalise|detect|incidents|sink|all`** runs one stage over Kafka until SIGTERM
  or Ctrl+C. It is what each container runs. The broker comes from `--bootstrap` or
  `PROHORI_KAFKA_BOOTSTRAP`, and the warehouse from `--postgres` or `PROHORI_POSTGRES_DSN`
  (without one, the sink writes DuckDB). `--idle-close SECONDS` writes open incidents after that
  much quiet; `--heartbeat FILE` is touched after every round for a health check.

The other commands are for the containers, the scheduled jobs and measuring:

| Command | What it does |
| ------- | ------------ |
| `prohori pipeline run` | Runs one stage, or all, over Kafka until stopped; this is what each container runs |
| `prohori pipeline load-labels LOG...` | Loads the simulator's ground truth for logs that were replayed, so that precision and time to detection can be measured |
| `prohori pipeline load-results RESULTS...` | Loads evaluation results of the flow models, for their performance over time |
| `prohori pipeline digest` | Sums up what was stored in the last hours: incidents, alerts by rule, unreadable lines |
| `prohori pipeline check-recall RESULTS` | Exit code 1 when a flow model's mean recall is below a threshold; the nightly job runs it |
| `prohori pipeline refresh-enrichment` | Looks up again the public addresses the pipeline saw lately (`--online`), and removes expired answers |

See [PIPELINE.md](PIPELINE.md) and [ORCHESTRATION.md](ORCHESTRATION.md).
