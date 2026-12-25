# A program loaded a library that may have been put under it

**Rules:** PRH-INJ-002

## What it means

An honest program looks for its libraries in its own folder first. Malware lays a library with a fitting name there, and the honest program runs it under its own
name and signature.

## Triage

1. Which library is it (`file.path`), and since when does it lie there?
2. Did you put it there yourself, such as a mod for a game?
3. Did you unpack the program from an archive that somebody sent you? That is how these pairs mostly arrive.

## Recommended actions

- If you do not know it, freeze the program and leave both files where they are.
- Scan the folder with Microsoft Defender, then run `prohori check-pc`.
- If the program came in an archive, delete it only after the scan, and tell the sender by another way.

## False positives

- Mods of games and other changes you made to a program on purpose.
- Your own unsigned builds that use such a name.

## ATT&CK

- T1574.001 Hijack Execution Flow: DLL (Stealth, Execution)
