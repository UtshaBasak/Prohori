# PowerShell command line written to hide what it does

**Rules:** PRH-EXEC-007

## What it means

The command line breaks its words apart: backticks inside words, text glued together from tiny
pieces or from character numbers, shuffled format strings, reversed text, or Base64 that is decoded
and run. That gets past a search for known words. People do not write scripts for each other that
way.

## Triage

1. Which program started it (`process.parent.name`), and where is that program's file?
2. Do not run it to see what it does. Read it, or ask somebody who can.
3. Look at what happened in the next minutes: connections, new files, new start-up entries.

## Recommended actions

- Freeze the process, and cut the PC off the network if it already started something else.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.
- Keep the command line: it is the best evidence for somebody who helps you.

## False positives

- Tools that wrap a script in Base64 to avoid quoting problems.

## ATT&CK

- T1027.010 Command Obfuscation (Stealth)
- T1059.001 PowerShell (Execution)
