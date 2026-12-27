# Prohori in a GitHub workflow

Checks log files in your own workflow, and stops the job when something serious is in them. It comes with the version after
1.12.0.

```yaml
- uses: UtshaBasak/Prohori@v2.0.0
  with:
    logs: |
      logs/access.log
      logs/auth*.log
```

You get a table of what was found in the summary of the run, and the reports as an artifact.

| Input | Default | What it does |
| ----- | ------- | ------------ |
| `logs` | (needed) | Log files, one on each line. Patterns such as `logs/*.log` work; one that finds nothing is a mistake |
| `rules` | none | A file or folder with [rules of your own](RULES.md), run with the built-in ones |
| `fail-on` | `high` | The job fails when an incident is at least this serious: `low`, `medium`, `high`, `critical`, or `never` |
| `redact` | `true` | Replaces account names, ids and mail addresses in the reports. IP addresses stay |
| `online` | `false` | Asks the services named in the environment about public addresses, as `prohori enrich` |
| `report-name` | `prohori-reports` | The name of the artifact. Empty for none |

| Output | What it is |
| ------ | ---------- |
| `incidents` | How many incidents were found |
| `highest` | How serious the worst one is: `none`, `low`, `medium`, `high` or `critical` |
| `reports` | The folder with the reports |

## Good to know

- **It needs no permissions and no token,** and sends nothing anywhere unless you set `online`.
- **It runs the version you name.** Name a full commit instead of a tag to be sure that it never changes. What Prohori needs
  comes by hash from its lock file.
- **In a public repository everybody can read the artifact and the summary.** The titles of incidents are in the summary; keep
  `redact` on, and set `report-name` to nothing if the reports should not be there.
- **Each use has a folder of its own for its reports.** If you use it twice in one job and keep both artifacts, give them different names with `report-name`.
- **A log that cannot be read** is named in the summary, the other logs are checked all the same, and the job fails.
- A log cannot give GitHub orders: nothing of it is printed.
- Prohori is free for personal and other noncommercial use ([licence](../LICENSE)).
