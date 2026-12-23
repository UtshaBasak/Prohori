# PowerShell script loaded a program into memory

**Rules:** PRH-EXEC-010

## What it means

A script that PowerShell ran loaded a program from bytes instead of from a file, or asked Windows for
memory that can be run. A program loaded this way never touches the disk, so a scan of files does
not find it. It lives until its process ends.

## Triage

1. Is there a file behind the script (`script.path`)? A module you installed can carry a compiled
   part.
2. Which program started PowerShell, and when? A document, a browser or a scheduled task you do not
   know is a bad sign.
3. Look at the connections of the process.

## Recommended actions

- If you cannot explain it, freeze the process and cut the PC off the network. Do not restart yet if
  somebody is going to help you: what is in memory is lost then.
- Scan the PC with Microsoft Defender, best with its offline scan.
- Change your passwords from another device.

## False positives

- Developer and administration modules that carry a compiled part inside the script.

## ATT&CK

- T1620 Reflective Code Loading (Stealth)
- T1059.001 PowerShell (Execution)
