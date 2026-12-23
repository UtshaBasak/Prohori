# Server program or Windows management started a shell

**Rules:** PRH-EXEC-004

## What it means

A web server, a database server or Windows Management Instrumentation (WMI) started a command shell
or script host. Nobody sits in front of these programs. A shell under them often means that somebody
controls them from elsewhere: a page planted on the web server, a weakness in it, or a command sent
through WMI.

## Triage

1. Which parent is it (`process.parent.name`)? Do you run that server on purpose?
2. Read the command line. Commands that look around (who am I, which users, which network) are what
   an intruder types first.
3. For a web server, compare its access log at the same second, and look for new files in its folder.

## Recommended actions

- For a server you do not need, stop it. For one you do, take it off the internet until you know.
- Remove planted files, update the server software and change the passwords it can read.
- For WMI, find where the command came from: sign-ins from another computer at the same time.

## False positives

- Company management software that runs its scripts through WMI.
- A web application or database job that runs a command on purpose.

## ATT&CK

- T1505.003 Server Software Component: Web Shell (Persistence)
- T1190 Exploit Public-Facing Application (Initial Access)
- T1047 Windows Management Instrumentation (Execution)
- T1059 Command and Scripting Interpreter (Execution)
