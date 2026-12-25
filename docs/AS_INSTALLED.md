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

## Results

<!-- installed:start -->
Not measured yet.
<!-- installed:end -->

## Ordinary work

<!-- work:start -->
Not measured yet.
<!-- work:end -->

## A made-up week

<!-- week:start -->
Generated from `results/ordinary_week.json`: 7 days of surfing, writing, building, playing and updating on a made-up PC under the level `protect`, 65,373 events. Result: no alert, no action. The same person wrote the rules and this week, so it shows less than real work does. Do not edit by hand.

| Day | Events | Memory of the service's core |
| ---: | ---: | ---: |
| 1 | 9,124 | 2.3 MB |
| 2 | 9,365 | 3.5 MB |
| 3 | 9,568 | 5.2 MB |
| 4 | 9,628 | 6.2 MB |
| 5 | 9,006 | 8.5 MB |
| 6 | 9,076 | 9.4 MB |
| 7 | 9,606 | 12.1 MB |

What still grows is the list of the last 100,000 events, which has its limit there (about 14 MB).
<!-- week:end -->
