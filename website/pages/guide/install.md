---
description: The app, the command line or Docker. Which one suits you, and how to install it on Windows, Mac and Linux.
hide: [navigation]
search:
  boost: 3
---

<!-- markdownlint-disable MD033 -->

# Get Prohori

| | Good for | When |
| --- | --- | --- |
| [**The app**](#the-app) | Most people. A window with everything in it | <!-- app state --> |
| [**The command line**](#the-command-line) | You are not afraid of a terminal | <!-- today --> |
| [**Docker**](#docker) | Checking log files on a server | <!-- today --> |

Personal and other non-commercial use is free. The [licence](https://github.com/UtshaBasak/Prohori/blob/main/LICENSE)
says it exactly.

## The app

The app is the easiest way, and it has everything.

1. Open the [download page](https://github.com/UtshaBasak/Prohori/releases/latest) and click the file for your computer:

    | Your computer | File |
    | --- | --- |
    | Windows 10 or 11 | `prohori-setup-windows-x64.exe` |
    | Mac with an M chip | `prohori-macos-arm64.dmg` |
    | Older Mac with Intel | `prohori-macos-x64.dmg` |
    | Linux | `prohori-linux-x64.AppImage` |

2. Open the file. Your computer warns you, because nobody paid for a certificate. On Windows click **More info**, then
   **Run anyway**.
3. Click **Turn on protection** if Prohori is to watch the PC.

[The page of the app](../reference/APP.md) has every click for each system, and shows how to check that the file is the
real one.

## The command line

This works today, on Windows, Mac and Linux. You need [Python](https://www.python.org/downloads/) 3.11 or newer.

1. Open a terminal. On Windows: press the Windows key, type `terminal`, press Enter.
2. Type this and press Enter:

    ```bash
    pip install "prohori[endpoint,ui]"
    ```

    If it says `externally-managed-environment`, as on newer Linux and with Homebrew, use
    [pipx](https://pipx.pypa.io/): `pipx install "prohori[endpoint,ui]"`.

3. Try it. This plays three made-up attacks and changes nothing on your PC:

    ```bash
    prohori demo
    ```

4. Look how safe your PC is. This only reads, too:

    ```bash
    prohori checkup
    ```

What you can do next stands in [the first day](first-day.md) and in [What Prohori does](../features.md). All commands are
in the [command reference](../reference/CLI.md).

## Docker

If you have Docker, nothing else is needed. This reads logs; it cannot watch your PC.

```bash
docker run --rm ghcr.io/utshabasak/prohori:latest demo
```

## In your browser and in VS Code

[Two small extensions](../reference/EXTENSIONS.md) check an address, a link or a log where you read it.
