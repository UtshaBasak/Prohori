# A shell was connected to another computer

**Rules:** PRH-LNX-003

## What it means

A command tied a shell to a network connection. Somebody at the other end can then type commands on this PC, with the rights of whoever
started it.

## Triage

1. Do you do an exercise on security on this PC? Nothing else explains it.
2. Which address is in the command line, and what started the command?
3. Which commands ran after it? `prohori story list` and `story show` tell them.

## Recommended actions

- Cut the PC off the network now, then end the program.
- Before you restart or delete anything, copy the logs: `journalctl > journal.txt` and `/var/lib/prohori/audit`.
- Change the passwords and keys this account could reach, from another device.
- Find out how the command got here: a hole in a server program, a package, a script you ran.
- A policy can freeze the program until you decide (`docs/ENDPOINT.md`, "Linux").

## False positives

- Exercises of a security course on this PC.

## ATT&CK

- T1059.004 Unix Shell (Execution)
- T1095 Non-Application Layer Protocol (Command and Control)
