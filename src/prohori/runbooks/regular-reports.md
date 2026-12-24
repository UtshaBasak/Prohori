# Program reports to the same address at regular times

**Rules:** PRH-C2-001

## What it means

A program without a trusted signature, in a folder where any program may put files, connected to
the same address again and again at nearly equal distances. Malware that waits for orders asks its
controller like that. Small honest tools that look for updates do it too.

## Triage

1. Do you know the program (`process.executable`)? Where did it come from?
2. Which address is it (`destination.domain`)? `prohori url check` says what is odd about a name.
3. Does it start by itself? `prohori startup list --new` shows since when.

## Recommended actions

- If you do not know it, freeze it and block its network; a playbook can do both.
- Change your important passwords from another device: such programs often steal them.
- Scan the PC with Microsoft Defender, then set the file aside with `prohori help-me`.

## False positives

- Small tools without a signature that look for updates or keep a connection.
- Programs you built yourself.

## ATT&CK

- T1071 Application Layer Protocol (Command and Control)
- T1071.001 Web Protocols (Command and Control)
