# A downloaded program without a trusted signature was started

**Rules:** PRH-WIN-018

## What it means

A program that came from the internet and that nobody vouches for with a signature was started for the
first time. `process.executable` is the program, `extra.download_host` the site it was downloaded from.
This is how many Trojans get onto a PC: as a cracked game, a fake update or an invoice. It is also how
many honest small tools start.

## Triage

1. Did you start it, just now, on purpose?
2. Run `prohori downloads check FILE`: where it came from, and its SHA-256.
3. Is that the project's own site? `prohori url check ADDRESS` tells whether the address imitates another.
4. Look the SHA-256 up at a service you trust, or compare it with the one on the project's page.

## Recommended actions

- If a playbook held it and you trust it: `prohori respond undo ID` lets it run on, and it is not asked about
  again. `prohori downloads list` shows the ID.
- If you do not trust it: end it in Task Manager (a held program has done nothing since), delete the file, and
  run a scan with Microsoft Defender.
- If it was running for a while before you noticed, look at what it did
  (`prohori audit show --kind alert`), and change passwords from another device.

## False positives

- Tools of small projects, which often have no signature.
- Your own programs, downloaded from your build server.

## ATT&CK

- T1204.002 User Execution: Malicious File (Execution)
