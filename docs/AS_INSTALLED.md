# As a user gets it

Tests in a repository run the code of the repository. A user gets something else: a package with whatever versions of its dependencies are new that day, a frozen service, a container image. So a
workflow, [as-installed.yml](../.github/workflows/as-installed.yml), installs Prohori the way a user does and tries it on fresh machines of GitHub. Before a release that is the package built from the
pull request; every week, and by hand, it is what is published: the package from PyPI, the service from the GitHub release and the image from ghcr.io.

- **Every command** is run once with real arguments: with all extras, without any, in the Docker image, and with a running service. Each has an expected answer; a crash, another exit code or a
  missing word is a failure. Without the extras a command may say which one it needs.
- **An update:** version 1.8.0 gets a service, a policy and an alert; then the new version is installed over its data. Every old record has to be there and verify.
- **Removal:** services, start-up places, program folders, firewall rules and Windows' audit settings are listed before and afterwards. Nothing of Prohori may be left.
- **The live drills** run against the published service too, each week: harmless versions of attacks, and what the service answers. Before a release they run in their own workflow. How each protection
  was tested stands in [RULES.md](RULES.md#how-each-rule-was-tested), and how soon it answered in [ENDPOINT.md](ENDPOINT.md#measured-from-start-to-finish-live-drills).
- **Ordinary work:** an hour of real programs under the level `protect`, where every alert is a false one.

What is not covered: a PC that is used by a person for months, other language versions of Windows, and what `help-me` does after somebody answers its questions.

**Only people with real devices can try these, and nobody has yet:** a new keyboard or stick being plugged in, a false or weaker Wi-Fi, an update of the firmware, a flood of connections from another computer, a sign-in by Remote Desktop from another PC, cutting a real PC off the network, a real Slack or
mail account for the messages, several PCs of a team, a day of package updates on a Linux PC in use, and somebody without a technical background using the app, the labs and the extensions. The app's window was opened on Macs and Linux by tests only.

## Results

<!-- installed:start -->
Generated from `results/as_installed.json`, written by the workflow (version 2.0.0, 2026-12-27). Do not edit by hand.

| System | Installed | Tried | As expected | Needs an extra, and says so | Failed |
| --- | --- | ---: | ---: | ---: | ---: |
| Windows | updated from 1.8.0 | 9 | 9 | 0 | 0 |
| Windows | with a service | 49 | 49 | 0 | 0 |
| Windows | with extras | 141 | 141 | 0 | 0 |
| Windows | without extras | 141 | 93 | 48 | 0 |
| Linux | Docker image | 143 | 139 | 4 | 0 |
| Linux | updated from 1.8.0 | 9 | 9 | 0 | 0 |
| Linux | with a service | 33 | 33 | 0 | 0 |
| Linux | with extras | 143 | 143 | 0 | 0 |
| Linux | without extras | 143 | 133 | 10 | 0 |
| macOS | with a service | 28 | 28 | 0 | 0 |
| macOS | with extras | 141 | 141 | 0 | 0 |
| macOS | without extras | 141 | 131 | 10 | 0 |

A dash means that the command was not tried there.

| Command | Windows, with a service | Windows, with extras | Windows, without extras | Linux, Docker image | Linux, with a service | Linux, with extras | Linux, without extras | macOS, with a service | macOS, with extras | macOS, without extras |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `version` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `parse` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `detect` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `enrich` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `incidents` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `report` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `explain` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `ask` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `simulate` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `score` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `triage` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `demo` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `ui` | - | yes | needs an extra | needs an extra | - | yes | needs an extra | - | yes | needs an extra |
| `learn list` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `learn start` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `learn hint` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `learn answer` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `learn reset` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `notify` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `scan` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `rules list` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `rules validate` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `rules test` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `rules import-sigma` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `intel import` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `intel list` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `intel lookup` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `intel remove` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `intel update` | - | - | - | yes | - | yes | yes | - | - | - |
| `pipeline replay` | - | yes | needs an extra | yes | - | yes | needs an extra | - | yes | needs an extra |
| `pipeline tail` | - | yes | needs an extra | yes | - | yes | needs an extra | - | yes | needs an extra |
| `pipeline run` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `pipeline load-labels` | - | yes | needs an extra | yes | - | yes | needs an extra | - | yes | needs an extra |
| `pipeline load-results` | - | yes | needs an extra | yes | - | yes | needs an extra | - | yes | needs an extra |
| `pipeline digest` | - | yes | needs an extra | yes | - | yes | needs an extra | - | yes | needs an extra |
| `pipeline check-recall` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `pipeline refresh-enrichment` | - | yes | needs an extra | yes | - | yes | needs an extra | - | yes | needs an extra |
| `pipeline up` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `pipeline down` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `pipeline status` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `policy validate` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `policy show` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `policy explain` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `policy init` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `policy reload` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `audit verify` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `audit show` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `respond list` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `respond undo` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `respond waiting` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `respond approve` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `respond decline` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `respond reset-limit` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `respond release` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `respond recovery-script` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `service status` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `service install` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `service start` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `service stop` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `service look-now` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `service test-message` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `service update` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `service uninstall` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `service sysmon` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `summary` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `senses` | yes | yes | yes | yes | - | yes | yes | - | yes | yes |
| `checkup` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `checkup fix` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `checkup protect` | yes | yes | yes | yes | - | yes | yes | - | yes | yes |
| `check-pc` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `help-me` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `startup list` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `startup disable` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `startup restore` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `story list` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `story show` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `vault status` | yes | yes | needs an extra | yes | yes | yes | yes | yes | yes | yes |
| `vault list` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `vault test` | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| `vault restore` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `decoys place` | yes | yes | yes | yes | yes | yes | yes | - | yes | yes |
| `decoys list` | yes | yes | yes | yes | yes | yes | yes | - | yes | yes |
| `decoys refresh` | yes | yes | needs an extra | yes | yes | yes | yes | - | yes | yes |
| `decoys remove` | yes | yes | yes | yes | yes | yes | yes | - | yes | yes |
| `credentials watch` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `credentials unwatch` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `credentials status` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `credentials find` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `neighbours refuse` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `neighbours allow` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `neighbours status` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `connections` | yes | yes | needs an extra | needs an extra | yes | yes | needs an extra | yes | yes | needs an extra |
| `router` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `drill pc` | yes | yes | needs an extra | yes | yes | yes | yes | - | yes | yes |
| `url check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `url message` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `file check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `mail check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `secrets scan` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `outdated` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `password check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `downloads check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `downloads list` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `pkg check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `pkg lock` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `pkg update` | - | - | - | yes | - | yes | yes | - | - | - |
| `model scan` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `extensions check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `extensions block` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `extensions unblock` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `extensions blocked` | yes | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `guard check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard hook-config` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard exec` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard shell` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard rm` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard staged` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard restore` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard purge` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard destinations` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard status` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard resume` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard snapshots` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard show` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard rollback` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `guard integrity` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `mcp wrap` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `mcp pins` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `mcp seal` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `mcp approve` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `agents check` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `agents fix` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `agents sessions` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `agents session` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `agents rollback` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `drill agents` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `team new-key` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
| `team collect` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `team report` | - | yes | needs an extra | yes | - | yes | yes | - | yes | yes |
| `team word` | - | yes | yes | yes | - | yes | yes | - | yes | yes |
<!-- installed:end -->

## The app, the extensions and the rest

What is not a command is tried in workflows of its own. Each row names what GitHub's machines did with the finished product: the installer that a user opens, a real VS Code, a real browser.

<!-- products:start -->
Generated from `results/end_products.json`, written by `scripts/end_products.py` (version 2.0.0, 2026-12-27). Do not edit by hand.

| What | Where | Tried, and it passed | Did not pass |
| --- | --- | --- | --- |
| The app | Windows | the window opens; every command; installed, protection turned on and updated, two broken updates taken back, removed; installed and removed with winget and Scoop | - |
| The app | macOS (Apple) | the window opens; every command; disk image; installed and removed with Homebrew | - |
| The app | macOS (Intel) | the window opens; every command; disk image; installed and removed with Homebrew | - |
| The app | Linux | the window opens; every command; AppImage | - |
| Browser extension | Chromium | connected with a code, addresses and links | - |
| Browser extension | Firefox | connected with a code, an address, a link | - |
| VS Code extension | Windows | a log checked and marked | - |
| VS Code extension | Linux | a log checked and marked | - |
| GitHub Action | Linux | stops at something serious, tells only when asked to | - |
| GitHub Action | Windows | stops at something serious, tells only when asked to | - |
| GitHub Action | macOS | stops at something serious, tells only when asked to | - |
| Website | Chromium | every kind of page on a phone's width, light and dark; its links | - |
| Python library, labs, pages in the browser | Windows | the guide's examples, all labs, every page | - |
| Python library, labs, pages in the browser | Linux | the guide's examples, all labs, every page | - |
| Python library, labs, pages in the browser | macOS | the guide's examples, all labs, every page | - |
<!-- products:end -->

## Ordinary work

<!-- work:start -->
Generated from `results/ordinary_work.json`: builds with Git, Node.js, Python, .NET and Go, a browser, photos, PowerShell scripts, archives and the installation of a program on GitHub's Windows, over and over. Do not edit by hand.

| Measured | Result |
| --- | --- |
| Time, rounds of work | 61.8 minutes, 30 |
| Events the rules looked at | 455,153 |
| Alerts, all of them false | PRH-RANSOM-003 (30), PRH-PROC-003 (4), PRH-WIN-019 (3), PRH-SPY-006 (1), PRH-SELF-003 (1) |
| Actions, each against an honest program | none |
| Let go again by a stand-in for the person at the PC, after 20 s | 0 |
| Memory of the service | 68.1 MB before, 106.9 MB afterwards |
| Processor time of the service | 236 s, 6.4 % of one processor |
<!-- work:end -->

What the alerts were about: PRH-RANSOM-003 is the script of this test, which deletes its own pictures after each round; under `protect` Prohori asks about that and holds nothing. PRH-ADMIN-002 is work as an administrator at night,
since GitHub's clock says so. PRH-SPY-006 is a tool of GitHub's that shows what runs. The first hours of this test ended badly: Prohori froze a part of Windows and with it the whole machine, later the
script that tidied up. What was changed is in [ADR-0190](DECISIONS.md).

## A made-up week

<!-- week:start -->
Generated from `results/ordinary_week.json`: 7 days of surfing, writing, building, playing and updating on a made-up PC under the level `protect`, 65,373 events. Result: no alert, no action. The same person wrote the rules and this week, so it shows less than real work does. Do not edit by hand.

| Day | Events | Memory of the service's core |
| ---: | ---: | ---: |
| 1 | 9,124 | 2.2 MB |
| 2 | 9,365 | 3.5 MB |
| 3 | 9,568 | 5.2 MB |
| 4 | 9,628 | 6.1 MB |
| 5 | 9,006 | 8.4 MB |
| 6 | 9,076 | 9.3 MB |
| 7 | 9,606 | 12.1 MB |

What still grows is the list of the last 100,000 events, which has its limit there (about 14 MB).
<!-- week:end -->
