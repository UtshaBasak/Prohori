# The desktop app

Prohori in a window of its own, for people who do not want a terminal.

## Install it

### Windows 10 and 11

1. On the [releases page](https://github.com/UtshaBasak/Prohori/releases) click `prohori-setup-windows-x64.exe`.
2. Open the downloaded file. Windows says "Windows protected your PC". Click **More info**, then **Run anyway**.
3. Read the licence, click **I accept the agreement**, **Next** and **Install**. Before that Windows asks once for an administrator: Prohori goes into a folder that other
   programs cannot change.
4. Prohori opens. Later you find it in the Start menu under **Prohori**.

5. Click **Turn on protection** if Prohori is to watch the PC, and say yes when Windows asks. It only tells you what it
   sees until you choose another level in the settings.

To remove it: first, in Prohori, This PC, **Take it off this PC**. Then Settings, Apps, Installed apps, the three dots beside Prohori, **Uninstall**. A removal that asks nothing, such as `winget uninstall`, takes the protection off, too. Your
settings and your progress in the labs stay in the folder `%LOCALAPPDATA%\prohori`, and your reports in **Prohori reports**; delete them if you do not want them any more.

### Mac

1. Download `prohori-macos-arm64.dmg` (M1 and newer) or `prohori-macos-x64.dmg` (Intel) and open it.
2. Drag Prohori onto the folder Applications.
3. Open it from there. The Mac says that it cannot check the app. Close that message, open System Settings, Privacy &
   Security, scroll down and click **Open Anyway**.

To remove it, drag it from Applications to the Bin.

### Linux

1. Download `prohori-linux-x64.AppImage`.
2. Allow it to run: `chmod +x prohori-linux-x64.AppImage`, or tick "Executable" in the file's properties.
3. Open it. With words behind it, it is the command line:
   `./prohori-linux-x64.AppImage demo`.

### With a package manager

If you use one of these, it installs Prohori with one command, and updates it with your other programs:

| Tool | Install | Update |
| ---- | ------- | ------ |
| [winget](https://learn.microsoft.com/windows/package-manager/) (part of Windows 11) | `winget install UtshaBasak.Prohori` | `winget upgrade UtshaBasak.Prohori` |
| [Scoop](https://scoop.sh/) | `scoop bucket add prohori https://github.com/UtshaBasak/Prohori`, then `scoop install prohori/prohori` | `scoop update prohori` |
| [Homebrew](https://brew.sh/) on a Mac | `brew tap utshabasak/prohori https://github.com/UtshaBasak/Prohori`, then `brew install --cask utshabasak/prohori/prohori` | `brew upgrade --cask prohori` |

Each brings the app and the command `prohori`. winget follows some days after a release, since Microsoft looks at every
new version first. If the protection is on, click **Update protection** in the app after an update.

### Why does my computer warn me?

The warning says that nobody paid for a certificate, not that something is wrong with the file. Such certificates cost
money every year, and Prohori is free. You can check that the file is the one that was built here:

- With GitHub's own tool: `gh attestation verify FILE --owner UtshaBasak`.
- Or compare its SHA-256 sum with the one on the releases page. In PowerShell:
  `Get-FileHash .\prohori-setup-windows-x64.exe`.

If neither fits, do not open it, and [tell us](https://github.com/UtshaBasak/Prohori/security/policy).

There is also a portable archive for Windows and Linux: unpack it anywhere and start `prohori-desktop`. On Windows prefer the installer if Prohori is to watch the PC: in an unpacked folder, and in Scoop's, any program of yours can change the files that
**Turn on protection** starts as administrator. The app warns you there.

## Start it from a clone

```bash
uv sync --extra app
uv run prohori-desktop
```

## Without Python

[A workflow](../.github/workflows/app.yml) builds the app, `prohori` and `prohori-shell` as programs that carry their own
Python, for Windows, Macs (Apple and Intel) and Linux. Each build is started on the machine that made it, and its
commands are tried there. Those of a release lie on the releases page; others are kept with the runs of that workflow for some
weeks; you need a GitHub account to download them.

- They hold everything but the learned models, the message queue of the Docker stack and the language model.
- The build for Intel Macs has no `prohori team`: the package that seals its files offers nothing for them.
- `prohori guard hook-config` and `prohori mcp wrap` write the standalone program down, so AI agents need no Python
  either.
- The window is the app's own on every system; no browser is needed. The Linux build carries Qt's web view for that,
  which makes it larger.

## What it does

- **Turn on protection:** one button has Prohori watch this PC in the background, also when the window is closed. It can
  be paused and taken off again here. The installer for Windows brings that part along; on Linux and a Mac it is set up
  in a terminal.
- **Update protection:** the part that watches is a copy of its own, so a newer app does not change it by itself. The app
  tells you when it is older, and one button replaces it. Your settings and records stay, and if the new one does not
  work, the one before is put back.
- **New versions:** on its first start the app asks once whether to tell you about them. It never installs one by itself.
- **One look says how this PC stands:** whether Prohori watches it, how many things need you, and where to go.
- **Check a log file:** drop a file on the field, or choose one. Prohori reads it on your PC, sends nothing anywhere, and
  shows what is suspicious, beginning with what happened and what to do now. No log at hand? Try the made-up one.
- **Beside the clock and at the start (Windows):** with the protection on, the app stays beside the clock when you close its
  window, and starts with Windows. The small shield opens it again; its menu closes it for good. The protection goes on
  without it. Both can be switched off in the settings. From an unpacked archive the app does not start by itself,
  since any program could put another in its place.
- **Widgets (Windows):** four small windows for your desktop, chosen on the page **Widgets**, where you see each as it looks
  now. *Protection* says how the PC stands and what Prohori asks; *Check* takes a link or a whole message and gives the
  verdict with its reasons; *What happened* shows the latest suspicious events; *Quick help* leads to the first steps after an attack.
  They come back where you put them and can stay over other windows. They are windows of Prohori, not entries of Windows' own
  widgets board, which takes only signed packages.
- **Extensions:** a page for Prohori in Chrome, Edge, Firefox and VS Code, with the download, the steps and the connection.
- **Answer Prohori and take things back,** if the [background service](ENDPOINT.md) runs: say yes or no to its questions,
  undo what it did, let it make a fix of the checkup, and choose in the settings how far it may go (Watch only, Ask me,
  Protect by itself). After a fix Prohori looks again by itself, and says so if the PC has to be restarted. Each button first shows what will happen and what can go wrong, and then your system asks for an
  administrator.
- **Has my PC been hacked?** One button looks at the last 30 days of this PC and tells you what it found. "I think I've
  been hacked" leads you through what to do, and "Undo everything" takes back whatever Prohori did.
- **Files that can come back:** what an AI agent deleted goes back with one button. So do the copies the service keeps of
  your folders: each lands in a new folder in your documents, and nothing you have now is replaced (Windows).
- **Delete what you made:** the reports of a checked log file, one or all, the answers of the checks, the connection of a browser, and
  the protection with all its records. Files of your own beside the reports are left alone.
- **AI agents:** which there are, what is risky in their settings, with a button where Prohori can change it, and what
  they did, session by session. A whole session can be taken back.
- **Check something** before you open, click, type or install: links, messages, mails, files, passwords, old programs,
  browser extensions, packages, AI models, addresses, and whether passwords lie open in your files.
- **More protection:** what starts by itself, who reads your saved passwords, false documents as a trap for ransomware,
  who talks to the internet, your router, and a harmless drill that shows whether you would be warned.
- **More:** explanations by a language model, sending incidents by mail or to Slack, and one report of several PCs. Keys
  and addresses for these are in the settings; nothing is sent before you use it.
- **Network:** close the doors other devices of your network could use, with one button, and open them again.
- **Copied addresses:** some malware exchanges a bank account or a crypto address after you copied it, so that your money
  goes to a thief. If you switch it on, the app warns you when that happens (Windows only). It looks at what you copy
  while it is open or beside the clock, keeps nothing of it and sends nothing. What a password manager marks as private is not read.
- **Everything of [`prohori ui`](UI.md):** incidents, alerts, rules, what happens on this PC, the labs, and connecting a
  browser extension.
- **Settings:** the app tells you about new versions, if you switch that on. It then asks GitHub once a day for the
  newest version, sends nothing about you, and never downloads or installs anything.

## Where things are

| What | Where |
| ------ | ------- |
| Your reports, a folder for each check | `Documents/Prohori reports` |
| Settings, progress in the labs, the token of the lookup API | `%LOCALAPPDATA%\prohori`, or `~/.config/prohori` |

The window keeps no history and no cookies. Closing it ends everything the app does, unless it stays beside the clock; the
[background service](ENDPOINT.md) is separate and goes on.

## What it needs

Nothing but the system on Windows 11 and on a Mac, whose own web views draw the window. The Linux build brings Qt's
along. A Windows 10 without Edge WebView2 gets it from Microsoft for free; the installer offers that. Only if no window
can be opened at all, the pages open in your browser.

## Limits

- The window is opened on every system by the workflow that builds the app, but no person has used it on a Mac or on
  Linux yet.
- **Not in the app,** each for a reason that `src/prohori/desktop/coverage.py` names: deleting kept files for good, letting
  a paused agent go on and approving changed tools of an MCP server (an AI agent could press a button), the Docker stack,
  the tools for people who write rules, and scoring with the learned models.
- On Linux and a Mac, files out of the service's copies need an administrator's terminal.
- The icon beside the clock and the widgets are there on Windows only.
- An exchange of a copied address is seen when it comes within two seconds and more than a tenth of a second after the
  copying, from another program than the one you copied in. No real malware of that kind was tried.
- Decisions come as windows of the service and as pages here, not as buttons in a notification of Windows.
- A file may be up to 512 MB.
- A syslog file has no year in its lines; the app takes the one that fits today.
