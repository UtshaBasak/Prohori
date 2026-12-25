# A program puts programs onto a stick

**Rules:** PRH-SPREAD-007

## What it means

A program without a trusted signature, or a script, wrote a program, script or shortcut onto a stick, card or USB disk. Some malware copies itself onto every stick, often under the name
of a folder that was there.

## Triage

1. Which program wrote it (`process.executable`), and what (`file.path`)? Did you start a copy or a backup?
2. Did folders on the stick vanish, and shortcuts with their names appear?

## Recommended actions

- If it was not you, freeze the program and leave the stick unplugged from other PCs.
- Scan the PC and the stick with Microsoft Defender Offline.
- PCs the stick was in before may have the same malware. Look at them with `prohori check-pc`.

## False positives

- An unsigned copy or backup program.
- Your own program when you build it on a stick.

## ATT&CK

- T1091 Replication Through Removable Media (Lateral Movement, Initial Access)
