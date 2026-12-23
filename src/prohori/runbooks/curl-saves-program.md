# Command line saved a program in a temporary folder

**Rules:** PRH-EXEC-005

## What it means

`curl` or `wget` saved a program or script in a folder that any program may write to and few people
look into. Installers of developer tools do that every day, and so does malware. A file fetched this
way carries no "downloaded from the internet" mark, so Windows does not ask before it starts.

## Triage

1. Do you know the site in the command line, and were you installing something?
2. Which program started it (`process.parent.name`)? A terminal, an editor or an AI agent you are
   working with explains it.
3. Was the saved file started afterwards? `prohori url check` says what is odd about the address.

## Recommended actions

- If you cannot explain it, do not start the file; scan it with Microsoft Defender and delete it.
- If it was started already, follow `prohori help-me` for an unknown program.
- For your own build jobs, add an allow entry for the program that starts them.

## False positives

- Installation scripts of developer tools, which download to a temporary folder.
- Build jobs and AI agents that fetch a tool.

## ATT&CK

- T1105 Ingress Tool Transfer (Command and Control)
