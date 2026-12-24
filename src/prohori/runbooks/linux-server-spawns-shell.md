# A server program started a shell

**Rules:** PRH-LNX-001

## What it means

A web server, a database or a similar program started a command shell. Such programs answer requests from others, and a shell is what
somebody wants who found a hole in one of them.

## Triage

1. Which server was it, and is it reachable from the internet?
2. What does the command line of the shell say? Commands that look around (`id`, `whoami`, `uname`) or fetch something point to a person.
3. Look at the server's own log at that moment: which request came right before?

## Recommended actions

- If you cannot explain it, stop the server program and cut the PC off the network.
- Before you restart or delete anything, copy the logs: `journalctl > journal.txt` and `/var/lib/prohori/audit`.
- Look for new files in the folders of the web server, and update the server and its applications before it runs again.
- For a tool your application calls on purpose, add an `allow` entry.

## False positives

- Web applications that call a tool for pictures, PDF files or backups.
- PostgreSQL's archive command.

## ATT&CK

- T1505.003 Web Shell (Persistence)
- T1059.004 Unix Shell (Execution)
