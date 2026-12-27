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

The app is the easiest way, and it has everything. **It comes with version 2.0.0, which is not out yet.** Until then,
use the command line below, or look at the [demo](../demo/index.md).

[The page of the app](../reference/APP.md) has every click for Windows, Mac and Linux, and says why your computer warns
you about the file.

## The command line

This works today, on Windows, Mac and Linux. You need [Python](https://www.python.org/downloads/) 3.11 or newer.

1. Open a terminal. On Windows: press the Windows key, type `terminal`, press Enter.
2. Type this and press Enter:

    ```bash
    pip install "prohori[endpoint]"
    ```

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

[Two small extensions](../reference/EXTENSIONS.md) check an address, a link or a log where you read it. They come with
version 2.0.0, too.
