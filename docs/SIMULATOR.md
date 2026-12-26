# Simulator and rule evaluation

`prohori simulate` writes realistic, labelled attack scenarios as log files: an attack hidden in
benign background activity, a label for every line, and a manifest. They are for trying Prohori
without real logs and for measuring how well the detection rules work.

**Nothing is attacked and nothing is sent anywhere.** The simulator only writes files. Every IP
address is from a documentation range (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`2001:db8::/32`), every account is made up, and tests check both.

```bash
prohori simulate --list                                         # scenarios and parameters
prohori simulate ssh-bruteforce --seed 1 --out out/             # write a scenario
prohori simulate ssh-bruteforce --seed 1 --out out/ --variant heldout
prohori simulate account-takeover --seed 7 --out out/ --set attempts=20 --set rate=5
prohori detect out/ssh-bruteforce.log --parser auth_log --year 2026
prohori incidents out/account-takeover.jsonl
```

The same scenario, variant, seed and parameters always give byte-identical files (checked in CI
on Linux and Windows with Python 3.11 to 3.14). Exit codes: `0` written, `2` invalid usage,
scenario, variant or parameter.

## Scenarios

| Scenario | Log | Attack | Expected rules |
| ---------- | ----- | -------- | ---------------- |
| `ssh-bruteforce` | `auth.log` | Password guessing against root and common user names | PRH-AUTH-001, PRH-SSH-001 |
| `password-spraying` | app JSON | One password tried against many accounts | PRH-AUTH-002, PRH-AUTH-001 |
| `credential-stuffing` | app JSON | Leaked credentials replayed; a few still work | PRH-AUTH-001, PRH-AUTH-002, PRH-AUTH-003 |
| `token-reuse` | app JSON | Stolen refresh tokens replayed | PRH-SESS-001 |
| `account-takeover` | app JSON | Guessing one account's password, then disabling 2FA and changing the payout number | PRH-AUTH-001, PRH-AUTH-003, PRH-ACCT-001 |
| `bot-abuse` | app JSON | A scraper that runs into the rate limit and the bot check (since 1.12) | PRH-ABUSE-001 |
| `lockout-campaign` | app JSON | Guessing at many accounts from many addresses until they lock (since 1.12) | PRH-AUTH-004 |
| `id-probing` | app JSON | A signed-in customer asks for other people's orders one after the other (since 1.12) | PRH-AUTHZ-001 |
| `web-scanning` | access log | Automated scan for admin tools, backups and leaked files | PRH-WEB-001, PRH-WEB-003, PRH-WEB-004 |
| `injection` | access log | SQL injection, cross-site scripting and path traversal in query strings | PRH-WEB-002 |
| `admin-misuse` | app JSON | A hijacked admin session at night grants admin rights to another account | PRH-ADMIN-001, PRH-ADMIN-002 |
| `windows-intrusion` | Sysmon and Windows Security (Winlogbeat JSON) | A macro document starts encoded PowerShell, which installs a service, reads lsass and signs in to a server with the stolen account; defanged (since 1.2) | PRH-PROC-001, PRH-PROC-002, PRH-PROC-003, PRH-PROC-004 |
| `windows-signin` | Windows Security (Winlogbeat JSON) | Remote-desktop password spraying and guessing on a server, a successful sign-in, then a new account added to Administrators (since 1.2) | PRH-WIN-001, PRH-WIN-002, PRH-WIN-003, PRH-WIN-004 |
| `impossible-travel` | app JSON | A phished password used from another continent half an hour after the owner signed in at home, then the payout number changed (since 1.3; measured for the account-baseline signals, [below](#account-baselines)) | PRH-ACCT-001 |
| `aws-intrusion` | AWS CloudTrail (JSON Lines) | Console password guessing and a sign-in without MFA, then an access key for another user, enumeration with it, MFA removed from a third user, SSH opened to everyone and logging stopped (since 1.2) | PRH-AWS-001, PRH-AWS-002, PRH-AWS-004, PRH-AWS-005, PRH-AWS-006, PRH-AWS-007, PRH-AWS-008 |

The expected rules are declared in the scenario code (`src/prohori/simulate/scenarios.py`)
before any evaluation is run.

### Variants

Every scenario has three variants with the same expected rules:

- **`default`**: the attack as the rules were designed for: fast, from one or two addresses,
  with obvious tools.
- **`heldout`**: how a careful attacker would change it. Slower than the rules' thresholds
  (SSH guessing at 1.5 attempts per minute per address, spraying at 0.4), spread over more
  addresses (credential stuffing from 30), with a browser user agent instead of a scanner's,
  obfuscated injection payloads, an account takeover that waits more than 30 minutes before
  changing settings, and admin misuse at 21:30 instead of 02:40.

- **`heldout2`** (since 1.1): added after the evasion-resistant rules PRH-AUTH-005 to 010 were
  fixed, to check they were not fitted to `heldout`. It follows a rule written down before it
  existed (ADR-0036): the `heldout` parameters with rates halved and sources doubled, and a
  distributed attack's sources spread over every documentation network: two /24s and IPv6
  addresses in /48s of their own. The default and `heldout` logs were unchanged by it.

The `impossible-travel` variants test the account baselines rather than a rule (PRH-ACCT-001
fires in every variant): `default` signs in from the attackers' provider (placed in the
Netherlands by the offline data) 30 minutes after the owner signed in at home (Bangladesh);
`heldout` through a residential proxy in the owner's country but on another network; `heldout2`
through one on the owner's own network. Its `heldout2` is written by hand, not derived from
`heldout`: the scenario has no rate or source count for the ADR-0036 rule to change.

The held-out `token-reuse` variant is no harder than its default (only the address family and
client change): the reuse event itself is logged either way. A miss in a held-out variant is a
real miss, and the results below report it.

### Addresses (address model 2)

Since step 28c (ADR-0038) the simulator uses **address model 2**, recorded as `"addresses": 2` in
every manifest and in `results/rules_eval.json`, and printed by `prohori simulate`. Model 1 put
every customer in `192.0.2.0/24` (and every IPv6 customer in one /48), so a per-network rule was
measured against a background no real site has. Model 2, fixed before any rule was scored on
it:

- **Benign hosts** (customers, web visitors, staff, admins) each have one stable home address.
  18 % are on IPv6, each in a /48 of its own inside `2001:db8::/32`: APNIC Labs measured 18.3 %
  IPv6 use in Bangladesh in 2025, and the simulated shop is there (its admins work in Asia/Dhaka
  time). The rest are on IPv4 in `192.0.2.0/24` or `198.51.100.0/24`. Only three IPv4
  documentation /24s exist, so IPv4 customers are far more concentrated than on a real site:
  the per-network counts measured here are an upper bound.
- **A shared NAT:** five customers (a third of them in model 1) also sign in through one shared
  address, an office or carrier NAT, so the per-network rule's stated false positive still
  appears in the background.
- **Other internet hosts** (SSH background probes) are spread the same way.
- **Attackers** keep their scenario's meaning. `203.0.113.0/24` is the attackers' provider
  network and holds no benign address. Every default attack comes from one address there (two
  for credential stuffing). Held-out SSH guessing (3 addresses) and password spraying (4
  addresses) stay inside that one provider network, as a careful attacker renting a few servers
  from one host would. Held-out credential stuffing (30 addresses), described as spread out, and
  every `heldout2` attack with several sources are spread over every network
  (`AddressPool.take_spread`). Token reuse comes from one address (IPv6 in the held-out
  variants); the other scenarios from one address.

The address draws share each scenario's random stream, so every simulated log changed with
model 2, including the web and SSH scenarios. Results recorded on model 1 are kept in
`results/rules_eval.json` under their own labels and are not comparable with model 2's.

### Background activity

Each attack is mixed into normal activity of the same log type, including the cases that
cause false positives:

- **SSH:** staff logging in with keys, a mistyped password followed by a success, cron
  sessions, and stray probes from the internet.
- **Web:** customers browsing pages and static files, the odd 404, and a search-engine crawler
  that hits a few dead links.
- **App:** customers signing in, refreshing sessions, an occasional typo, a few customers behind
  one shared NAT address, authorisation denials, rate-limit hits, owners changing their password
  or payout number shortly after signing in (2% of background events), and admins doing routine
  work in office hours, including one planned role grant.
- **Windows** (since 1.2): an office file and remote-desktop server on a working day. Staff open
  shares from their workstations (network logons and logoffs), the backup service signs in, an
  administrator uses remote desktop (with special privileges), staff mistype a password now and
  then (about once per person every two hours) and then get it right, a phone with an old
  password fails one to three times at every sync (about every 15 minutes) and never succeeds,
  and the internet sends stray remote-desktop guesses. The attack's held-out variant guesses at
  1.5 attempts per minute from each of four addresses instead of 20 a minute from one.
- **What honest people do that looks alike** (since 1.12): in `bot-abuse` two customers' apps try again too fast, 8 to 15 times; in `lockout-campaign` three customers lock themselves out; in `id-probing` two
  customers follow three old links they may not open. The held-out attacks are ten to twenty times slower and come from several addresses.
- **Windows workstation** (since 1.2, `windows-intrusion`): Sysmon and Security events from one
  workstation on a working day: mail, documents and the browser opened (with their DNS lookups
  and connections), Word printing, Windows and Defender touching `lsass.exe` as they always do,
  files saved, and two known false positives kept on purpose: a configuration agent's encoded
  PowerShell every two hours and one software updater installing a service. The held-out
  variant changes the attacker's way in: a script double-clicked from a zip runs plain
  PowerShell (no Office parent, no encoded command), persistence goes in a Run key, and a dropped
  tool reads lsass. Everything is defanged.
- **AWS account** (since 1.2, `aws-intrusion`): CloudTrail records of a small company's account
  (account id `111122223333`, AWS's documentation example) on a working day: four developers and
  an administrator signing in to the console with MFA in the morning (one in four after a
  mistyped password), developers' command-line tools reading the account, console sessions, a
  CI pipeline assuming its deployment role through GitHub's OIDC provider and updating stacks
  and functions, AWS services acting for the account (their `sourceIPAddress` is the service's
  name), a developer denied something their policy does not allow, and a reporting job denied
  the same metric call every few minutes for weeks. Once a day the administrator opens a web
  security group to everyone on port 443 and SSH to the office, and two known false positives
  are kept on purpose: the administrator rotates the backup user's key (PRH-AWS-005) and a
  developer replaces a phone (PRH-AWS-004). The attack guesses the administrator's console
  password (names that do not exist first, which CloudTrail hides), signs in without MFA,
  creates a key for the reporting user and tries twelve services with it from a script, removes
  a developer's MFA and resets her password, opens SSH on the database servers to everyone and
  stops the trail. The held-out variant guesses at 0.4 attempts a minute from each of two
  addresses, enumerates one call every two minutes, opens SSH as two halves of the internet
  (`0.0.0.0/1` and `128.0.0.0/1`) and leaves management events out of the trail
  (`PutEventSelectors`) instead of stopping it. Access key ids are 16 characters, shorter than
  real ones, so no secret scanner mistakes them for keys.

### Parameters

Each scenario's defaults are listed by `prohori simulate --list`. Change them with
`--set NAME=VALUE`; values outside the allowed range are rejected.

| Parameter | Meaning | Range |
| ----------- | --------- | ------- |
| `start` | Start time, ISO 8601 with a timezone | any |
| `duration` | Minutes of background activity | 10-1440 |
| `users` | Accounts in the background population (app scenarios) | 5-500 |
| `noise` | Background events per minute | 0-60 |
| `attack_at` | Minutes after the start when the attack begins | 0-1440 |
| `rate` | Attack attempts per minute, per attacking address | 0.1-600 |
| `attempts` | Attack attempts | 1-10,000 |
| `sources` | Attacking addresses | 1-50 |

A run writes at most 200,000 lines.

## Output

`--out DIR` receives three files:

- `<scenario>.log` or `<scenario>.jsonl`: the log, in time order.
- `<scenario>.labels.jsonl`: one line per log line, `{"line": 12, "attack": "ssh-bruteforce-1"}`,
  with `"attack": null` for benign lines. Line numbers start at 1, as in the parsers.
- `manifest.json`: scenario, variant, seed, start time, the year (`auth.log` lines have none;
  pass it with `--year`), parameters, the parser to use, file names with SHA-256 hashes, line
  counts and each attack with its expected rules.

## Rule evaluation

```bash
uv run python scripts/evaluate_rules.py          # writes results/rules_eval.json
uv run python scripts/generate_results_table.py  # updates the tables below
```

The evaluation runs each scenario, in all three variants, for seeds 1 to 5. Each log goes through
the same path as `prohori detect`: the scenario's parser and all built-in rules with 5 minutes of
lateness. Then:

- An alert is a **true positive** if at least half of the events it lists come from attack
  lines; otherwise it is a false positive. **Precision** = true-positive alerts / all alerts.
- An attack is **detected by a rule** if the rule raised a true-positive alert for it.
  **Recall** = attacks detected by the rule / attacks that expect the rule.
- Rules that no scenario expects have no recall: they are **not evaluated**, not "0%" or "100%".
  That is 120 of 158 rules, nearly all of them those that watch a PC, read other clouds or need a network sensor;
  `not_evaluated` in `results/rules_eval.json` names them. Their examples (`prohori rules test`) show that they
  work, not how often they are wrong. [RULES.md](RULES.md#how-each-rule-was-tested) says for each rule what else was tried.
- A scenario's expected rules are the same in every variant, so a rule meant for slower or
  spread-out attacks (PRH-AUTH-005 to 010) shows misses in the default variants, whose attacks
  are fast and come from one address. That is by design, not a regression.
- `results/rules_eval.json` also holds frozen **baselines** under their labels, each with the
  address model it was scored on: the 1.0 rules and the step-28b rules on address models 1 and
  2, recorded with `--freeze-baseline LABEL --rules DIR` from those rules' files in git and never
  replaced. They feed the before-and-after table in
  [RULES.md](RULES.md#evasion-resistant-rules-before-and-after).

### Results

<!-- results:start -->
Generated by `scripts/evaluate_rules.py`: 15 scenarios, seeds 1 to 5 per variant. Do not edit by hand.

| Rule | Precision (default) | Recall (default) | Precision (held-out) | Recall (held-out) | Precision (held-out 2) | Recall (held-out 2) |
| ------ | --------------------: | -----------------: | ---------------------: | ------------------: | -----------------------: | --------------------: |
| PRH-ABUSE-001 | 100% (50/50) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-ACCT-001 | 3% (15/544) | 100% | 3% (15/503) | 100% | 3% (15/504) | 100% |
| PRH-ADMIN-001 | 50% (5/10) | 100% | 50% (5/10) | 100% | 50% (5/10) | 100% |
| PRH-ADMIN-002 | 100% (10/10) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AUTH-001 | 100% (101/101) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AUTH-002 | 100% (106/106) | 100% | 100% (20/20) | 50% | no alerts (0/0) | 0% |
| PRH-AUTH-003 | 100% (26/26) | 100% | 100% (5/5) | 50% | 100% (5/5) | 50% |
| PRH-AUTH-004 | 100% (20/20) | 100% | 100% (21/21) | 100% | 100% (9/9) | 80% |
| PRH-AUTH-005 | 100% (60/60) | 0% | 100% (70/70) | 0% | 100% (141/141) | 100% |
| PRH-AUTH-006 | no alerts (0/0) | 0% | 100% (15/15) | 100% | 100% (15/15) | 100% |
| PRH-AUTH-007 | 100% (16/16) | 100% | 100% (12/12) | 100% | 100% (4/4) | 0% |
| PRH-AUTH-008 | no alerts (0/0) | 0% | 100% (7/7) | 100% | 100% (10/10) | 100% |
| PRH-AUTH-009 | no alerts (0/0) | 0% | 100% (16/16) | 100% | 100% (16/16) | 100% |
| PRH-AUTH-010 | no alerts (0/0) | 0% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AUTH-011 | 100% (10/10) | 0% | 100% (10/10) | 0% | 100% (10/10) | 0% |
| PRH-AUTH-012 | 100% (47/47) | 100% | 100% (40/40) | 100% | 100% (40/40) | 100% |
| PRH-AUTHZ-001 | 100% (60/60) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AWS-001 | 100% (5/5) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AWS-002 | 100% (5/5) | 100% | 100% (5/5) | 100% | no alerts (0/0) | 0% |
| PRH-AWS-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-AWS-004 | 50% (5/10) | 100% | 50% (5/10) | 100% | 50% (5/10) | 100% |
| PRH-AWS-005 | 50% (5/10) | 100% | 50% (5/10) | 100% | 50% (5/10) | 100% |
| PRH-AWS-006 | 100% (5/5) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AWS-007 | 100% (5/5) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AWS-008 | 100% (5/5) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-AWS-009 | no alerts (0/0) | not evaluated | 100% (5/5) | not evaluated | 100% (5/5) | not evaluated |
| PRH-AWS-010 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-AWS-011 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-AWS-012 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-AZ-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-AZ-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-BOOT-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-BOOT-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-BOOT-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-BOOT-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-006 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-C2-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DEV-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DEV-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DEV-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DRV-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DRV-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DRV-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-DRV-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-006 | 100% (5/5) | not evaluated | no alerts (0/0) | not evaluated | no alerts (0/0) | not evaluated |
| PRH-EXEC-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-008 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-009 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-010 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-EXEC-011 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-FILE-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-GCP-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-GCP-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-GCP-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-IDS-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-IDS-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-IDS-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-INJ-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-INJ-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LAN-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LAN-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LAN-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LAN-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LAN-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LIMIT-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-006 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-008 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-009 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-010 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-LNX-011 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-MAC-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-NET-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-NET-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-NET-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-NET-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-PRIV-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-PRIV-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-PROC-001 | 33% (5/15) | 100% | 0% (0/10) | 0% | 0% (0/10) | 0% |
| PRH-PROC-002 | 100% (5/5) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-PROC-003 | 67% (10/15) | 100% | 0% (0/5) | 0% | 0% (0/5) | 0% |
| PRH-PROC-004 | 100% (5/5) | 100% | 100% (5/5) | 100% | 100% (5/5) | 100% |
| PRH-RANSOM-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-RANSOM-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-RANSOM-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-RANSOM-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-RANSOM-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-RANSOM-006 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-RANSOM-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SELF-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SELF-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SELF-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SELF-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SESS-001 | 100% (15/15) | 100% | 100% (15/15) | 100% | 100% (15/15) | 100% |
| PRH-SPREAD-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-006 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPREAD-008 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-002 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-003 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-004 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-006 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SPY-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-SSH-001 | 100% (50/50) | 100% | 100% (10/10) | 100% | 100% (10/10) | 100% |
| PRH-STORY-001 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WEB-001 | 100% (70/70) | 100% | 100% (70/70) | 100% | 100% (70/70) | 100% |
| PRH-WEB-002 | 100% (30/30) | 100% | 100% (20/20) | 100% | 100% (20/20) | 100% |
| PRH-WEB-003 | 100% (25/25) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-WEB-004 | 100% (15/15) | 100% | 100% (15/15) | 100% | 100% (15/15) | 100% |
| PRH-WIN-001 | 100% (20/20) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-WIN-002 | 100% (5/5) | 100% | no alerts (0/0) | 0% | no alerts (0/0) | 0% |
| PRH-WIN-003 | 100% (5/5) | 100% | 100% (5/5) | 100% | 100% (5/5) | 100% |
| PRH-WIN-004 | 100% (5/5) | 100% | 100% (5/5) | 100% | 100% (5/5) | 100% |
| PRH-WIN-005 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-006 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-007 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-008 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-009 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-010 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-011 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-012 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-013 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-014 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-015 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-016 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-017 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-018 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-019 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-020 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-021 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-022 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-023 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-024 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-025 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-026 | 100% (5/5) | not evaluated | 100% (5/5) | not evaluated | 100% (5/5) | not evaluated |
| PRH-WIN-027 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |
| PRH-WIN-028 | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated | not evaluated |

Attacks caught by at least one of their expected rules:

| Scenario | Default | Held-out | Held-out 2 | Missed in held-out by | Missed in held-out 2 by |
| ---------- | --------: | --------: | --------: | ------ | ------ |
| account-takeover | 5/5 | 5/5 | 5/5 | PRH-AUTH-001 (5/5), PRH-AUTH-010 (5/5) | PRH-AUTH-001 (5/5), PRH-AUTH-010 (5/5) |
| admin-misuse | 5/5 | 5/5 | 5/5 | PRH-ADMIN-002 (5/5) | PRH-ADMIN-002 (5/5) |
| aws-intrusion | 5/5 | 5/5 | 5/5 | PRH-AWS-001 (5/5), PRH-AWS-006 (5/5), PRH-AWS-007 (5/5), PRH-AWS-008 (5/5) | PRH-AWS-001 (5/5), PRH-AWS-002 (5/5), PRH-AWS-006 (5/5), PRH-AWS-007 (5/5), PRH-AWS-008 (5/5) |
| bot-abuse | 5/5 | 0/5 | 0/5 | PRH-ABUSE-001 (5/5) | PRH-ABUSE-001 (5/5) |
| credential-stuffing | 5/5 | 5/5 | 5/5 | PRH-AUTH-001 (5/5), PRH-AUTH-002 (5/5), PRH-AUTH-003 (5/5) | PRH-AUTH-001 (5/5), PRH-AUTH-002 (5/5), PRH-AUTH-003 (5/5) |
| id-probing | 5/5 | 0/5 | 0/5 | PRH-AUTHZ-001 (5/5) | PRH-AUTHZ-001 (5/5) |
| impossible-travel | 5/5 | 5/5 | 5/5 | - | - |
| injection | 5/5 | 5/5 | 5/5 | - | - |
| lockout-campaign | 5/5 | 5/5 | 4/5 | - | PRH-AUTH-004 (1/5) |
| password-spraying | 5/5 | 5/5 | 5/5 | PRH-AUTH-001 (5/5), PRH-AUTH-011 (5/5) | PRH-AUTH-001 (5/5), PRH-AUTH-002 (5/5), PRH-AUTH-007 (5/5), PRH-AUTH-011 (5/5) |
| ssh-bruteforce | 5/5 | 5/5 | 5/5 | PRH-AUTH-001 (5/5), PRH-AUTH-005 (5/5) | PRH-AUTH-001 (5/5) |
| token-reuse | 5/5 | 5/5 | 5/5 | - | - |
| web-scanning | 5/5 | 5/5 | 5/5 | PRH-WEB-003 (5/5) | PRH-WEB-003 (5/5) |
| windows-intrusion | 5/5 | 5/5 | 5/5 | PRH-PROC-001 (5/5), PRH-PROC-002 (5/5), PRH-PROC-003 (5/5) | PRH-PROC-001 (5/5), PRH-PROC-002 (5/5), PRH-PROC-003 (5/5) |
| windows-signin | 5/5 | 5/5 | 5/5 | PRH-WIN-001 (5/5), PRH-WIN-002 (5/5) | PRH-WIN-001 (5/5), PRH-WIN-002 (5/5) |
<!-- results:end -->

### Account baselines

The incident builder compares each sign-in with the account's earlier sign-ins (impossible
travel, a new country or network, an unusual hour; see [INCIDENTS.md](INCIDENTS.md#account-baselines)).
`scripts/evaluate_baselines.py` builds the incidents of every scenario, variant and seed with
the bundled offline location data and counts the signals on attack incidents (at least half
of their alerts' events are attack lines) and on benign ones.

<!-- baselines:start -->
Generated by `scripts/evaluate_baselines.py`: 15 scenarios, seeds 1 to 5 per variant. Do not edit by hand.

Attack incidents of the `impossible-travel` scenario with each signal:

| Signal | default | held-out | held-out 2 |
| ------ | -----: | -----: | -----: |
| Impossible travel | 5/5 | 0/5 | 0/5 |
| New country | 5/5 | 0/5 | 0/5 |
| New network | 0/5 | 5/5 | 0/5 |
| Unusual hour | 0/5 | 0/5 | 0/5 |

Benign incidents of every scenario with each signal (false signals in the background):

| Signal | default | held-out | held-out 2 |
| ------ | -----: | -----: | -----: |
| Impossible travel | 1/529 | 1/491 | 1/490 |
| New country | 0/529 | 0/491 | 1/490 |
| New network | 13/529 | 9/491 | 8/490 |
| Unusual hour | 1/529 | 3/491 | 0/490 |

Benign incidents of every scenario's default variant when a share of addresses is placed at a distant gateway (Singapore, about 2,900 km away), as carrier geolocation often is:

| Signal | 5% misplaced | 10% misplaced | 20% misplaced |
| ------ | -----: | -----: | -----: |
| Impossible travel | 1/529 | 6/529 | 10/529 |
| New country | 0/529 | 3/529 | 6/529 |
| New network | 13/529 | 11/529 | 8/529 |
| Unusual hour | 1/529 | 1/529 | 1/529 |
<!-- baselines:end -->

- The `default` attack is seen by impossible travel and a new country every time; `heldout`
  (a proxy in the owner's country) only as a new network; `heldout2` (a proxy on the owner's
  network) not at all. No location check can see an attacker who borrows the victim's network.
- Benign incidents with a signal are mostly customers who sign in both from home and through
  the shared office or carrier address (another network, so "new network"), and the owner's
  own sign-in after an attacker's in `impossible-travel`, which really is travel between the
  two (the incident is labelled benign because its alert matched the owner's change).
- The offline data places every customer network in one city. The last table measures what
  real geolocation errors would do: a share of addresses is placed at a distant carrier gateway
  (evaluation only; the logs and the offline data are unchanged). With 10 % misplaced, 4 of 372
  benign incidents get a false impossible-travel flag; with 20 %, 7. Those are customers who use
  two addresses and have one of them misplaced; the 500 km and 1,000 km/h thresholds keep it
  to a few, and the points are capped.

### How to read these numbers

- **They are not a measure of real-world accuracy.** The same author wrote the rules and the
  scenarios, and the default variants were written knowing the rules' thresholds, so the default
  columns mostly confirm that the rules do what they say. The held-out columns are the more
  honest number: they show which plausible changes in attacker behaviour slip past the rules.
- **PRH-AUTH-011 (site-wide spraying, 1.3) misses `password-spraying` in every variant.** Its
  threshold (38 accounts in an hour, twice the busiest benign hour) and its target (4 of 5
  held-out 2 runs) were fixed before scoring; the 30-account spray stays under it. Its alerts
  come from credential stuffing. See ADR-0052.
- **PRH-AUTH-012 (failures never followed by a success, 1.3)** catches that spray by what
  happens next: a user who mistypes signs in again from the same address, a spray's failures
  stay failed. Simulated users always sign in again, so its threshold (12) assumes a quarter of
  them give up instead; it was committed before fresh held-out runs (`heldout2`, seeds 6 to 10)
  were generated and caught all 5 with no false alert, even with half the users giving up
  (`results/unrecovered_eval.json`, ADR-0055). A spray slower than about 11 accounts an hour
  stays under it.
- **Precision depends on the background mix.** PRH-ACCT-001 fires for every sensitive change
  shortly after a sign-in, so the owners' own changes in the background are false positives, as
  they would be in real use. The planned admin role grant is a false positive for PRH-ADMIN-001.
- Rules and scenarios were not adjusted after the held-out results were seen. The results were
  regenerated once in step 11 after an engine bug fix (a second sign-in did not open a new
  sequence window), which changed no threshold. The 1.1 rules were scored once on the held-out
  variants, after their thresholds were committed (ADR-0036).
- Real logs are noisier and more varied than any simulator. Test rules on your own logs before
  trusting them.
