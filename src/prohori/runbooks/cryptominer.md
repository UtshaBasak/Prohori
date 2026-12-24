# Program that mines cryptocurrency

**Rules:** PRH-C2-002

## What it means

A program was started with the options of a mining program, or a program looked up the address of
a known mining pool. Miners use the PC's power for somebody else. Malware and some "free" programs
bring them along.

## Triage

1. Do you mine on purpose? Then this is yours.
2. Which program started it, and since when does the PC run hot or loud?
3. What did you install just before that?

## Recommended actions

- Freeze the program, then remove the one that brought it.
- Look for its start-up entry, or it comes back: `prohori startup list --new --odd`.
- Scan the PC with Microsoft Defender. Who can run a miner here can do more.

## False positives

- You mine cryptocurrency on purpose on this PC.

## ATT&CK

- T1496.001 Resource Hijacking: Compute Hijacking (Impact)
