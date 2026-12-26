# The desktop app

Prohori in a window of its own, for people who do not want a terminal. It is in the making for v2.0.0: today it starts
from a clone, and installers come next.

```bash
uv sync --extra app
uv run prohori-desktop
```

## Without Python

[A workflow](../.github/workflows/app.yml) builds the app, `prohori` and `prohori-shell` as programs that carry their own
Python, for Windows, Macs (Apple and Intel) and Linux. Each build is started on the machine that made it, and its
commands are tried there. Until v2.0.0 they are kept with the runs of that workflow for some
weeks; you need a GitHub account to download them.

- They hold everything but the learned models, the message queue of the Docker stack and the language model.
- The build for Intel Macs has no `prohori team`: the package that seals its files offers nothing for them.
- `prohori guard hook-config` and `prohori mcp wrap` write the standalone program down, so AI agents need no Python
  either.
- The Linux build opens the pages in your browser: the web view of Linux is a package of the system and cannot be
  carried along.

## What it does

- **Check a log file:** drop a file on the field, or choose one. Prohori reads it on your PC, sends nothing anywhere, and
  shows what is suspicious, beginning with what happened and what to do now. No log at hand? Try the made-up one.
- **Everything of [`prohori ui`](UI.md):** incidents, alerts, rules, what happens on this PC, the labs, and connecting a
  browser extension.
- **Settings:** the app tells you about new versions, if you switch that on. It then asks GitHub once a day for the
  newest version, sends nothing about you, and never downloads or installs anything.

## Where things are

| What | Where |
| ------ | ------- |
| Your reports, a folder for each check | `Documents/Prohori reports` |
| Settings, progress in the labs, the token of the lookup API | `%LOCALAPPDATA%\prohori`, or `~/.config/prohori` |

The window keeps no history and no cookies. Closing it ends everything the app does; the
[background service](ENDPOINT.md) is separate and goes on.

## What it needs

It uses the web view of your system: Edge WebView2, which is part of Windows 11, WebKit on a Mac, and WebKitGTK or Qt on
Linux. If there is none, the pages open in your browser instead.

## Limits

- The window itself was tried on Windows only so far; on a Mac the workflow starts the app without it.
- A file may be up to 512 MB.
- A syslog file has no year in its lines; the app takes the one that fits today.
