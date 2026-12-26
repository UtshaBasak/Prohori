# Install it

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

All commands are in the [command reference](../reference/CLI.md).

## Docker

If you have Docker, nothing else is needed. This reads logs; it cannot watch your PC.

```bash
docker run --rm ghcr.io/utshabasak/prohori:latest demo
```

## In your browser and in VS Code

[Two small extensions](../reference/EXTENSIONS.md) check an address, a link or a log where you read it. They come with
version 2.0.0, too.
