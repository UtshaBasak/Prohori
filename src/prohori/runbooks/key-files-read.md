# Program from an open folder read your key files

**Rules:** PRH-SPY-002

## What it means

A program that lies in a folder where any program may put files opened your SSH or cloud keys. With
them somebody can get into your servers and run up a bill in your name. Many developer tools live in
such folders and use the keys honestly.

## Triage

1. Do you know the program (`process.executable`)? Is it a tool or environment of a project of yours?
2. Did you or an AI agent start something that needs the key just then?
3. Did the program connect somewhere you do not know afterwards?

## Recommended actions

- If you do not know it, freeze it, then replace the keys: make new ones, and delete the old ones
  where they were allowed in.
- Look at the bill and the sign-in log of your cloud account.
- For a tool of your own, add an `allow` entry that names it.

## False positives

- Developer tools and Python environments in your own folders that use these keys.
- Programs you built yourself.

## ATT&CK

- T1552.004 Unsecured Credentials: Private Keys (Credential Access)
- T1552.001 Unsecured Credentials: Credentials In Files (Credential Access)
