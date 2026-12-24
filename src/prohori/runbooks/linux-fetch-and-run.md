# A script from the internet went straight into a shell

**Rules:** PRH-LNX-002

## What it means

A command fetched a script and ran it without saving it. Many install guides ask for that. It also means that the website decides at that
moment what runs on your PC, and that nothing is left to look at.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Do you know the website? `prohori url check ADDRESS` says what is odd about it.
3. What was started right afterwards? `prohori story list` and `story show` tell it.

## Recommended actions

- If it was your installation: next time save the script, read it, then run it.
- If you cannot explain it, treat the PC as broken into and follow `prohori help-me` for an unknown program.
- A policy can freeze the program until you decide (`docs/ENDPOINT.md`, "Linux").

## False positives

- Installing a developer tool the way its website says.
- Set-up scripts of servers and build jobs.

## ATT&CK

- T1105 Ingress Tool Transfer (Command and Control)
- T1059.004 Unix Shell (Execution)
