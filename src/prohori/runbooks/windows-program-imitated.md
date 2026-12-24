# Program pretends to be a part of Windows

**Rules:** PRH-WIN-020

## What it means

A program with the name of one of Windows' own was started from another folder, without a
signature Windows trusts. In Task Manager it looks like Windows. Honest programs do not choose
such names.

## Triage

1. Where does the file lie (`process.executable`)? The real ones are in `C:\Windows`.
2. Which program started it, and what did it connect to?
3. Does it start by itself? `prohori check-pc` lists the start-up entries.

## Recommended actions

- Cut the PC off the network if it connected out.
- Set the file aside with `prohori help-me`. Some names are on the list Prohori never acts on;
  then end the program in Task Manager, after a look at its path, and scan with Microsoft
  Defender.
- Change your important passwords from another device.

## False positives

- Copies of Windows programs in the folders of virtual machines or development tools.

## ATT&CK

- T1036.005 Masquerading: Match Legitimate Resource Name or Location (Stealth)
