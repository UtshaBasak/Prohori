# Program used more of the PC than your policy allows

**Rules:** PRH-LIMIT-001

## What it means

A program stayed over a limit for processor time or memory for the whole time that a quota of your
policy names. A hidden miner or a program that hangs does that. So do games, builds and video
editing.

## Triage

1. Do you know the program (`process.executable`), and are you using it right now?
2. How much did it use (`extra.uses`)?
3. Did other alerts come with it, such as a mining pool (PRH-C2-002) or a new start-up entry?

## Recommended actions

- If it is yours, let it run on (`prohori respond undo ID`) and add an `allow` entry for it.
- If you do not know it, leave it frozen, scan it with Microsoft Defender and look for what started
  it.
- If a program of yours hangs, end it in Task Manager and start it again.

## False positives

- Games, builds, video editing and AI models that run on this PC (add an allow entry).

## ATT&CK

- T1496.001 Resource Hijacking: Compute Hijacking (Impact)
