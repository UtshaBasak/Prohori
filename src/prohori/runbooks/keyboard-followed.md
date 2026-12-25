# A program nobody vouches for follows your keyboard

**Rules:** PRH-SPY-007

## What it means

Windows reported that a program asked for the keys you type in other programs, and how (`extra.way`). The program has no trusted signature, or it runs what somebody else wrote, such as
PowerShell or Python. Prohori sees who asked, never what was typed.

## Triage

1. Do you know the program (`process.executable`)? Tools for shortcuts, macros and key layouts do this too.
2. Did it come today, or does it start by itself? `prohori startup list` and `prohori story list` show it.

## Recommended actions

- If you do not know it, freeze it: `prohori help-me program`.
- Do not type passwords on this PC until it is gone. Change those you typed since it started, from another device; begin with your mail and bank.
- Scan the PC with Microsoft Defender Offline and run `prohori check-pc`.

## False positives

- Small tools for shortcuts, macros or key layouts without a signature.
- Your own scripts that react to a key.

## ATT&CK

- T1056.001 Input Capture: Keylogging (Collection, Credential Access)
