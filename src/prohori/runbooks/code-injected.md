# Program ran its code inside another program

**Rules:** PRH-INJ-001

## What it means

A program started a thread inside a browser, Explorer or a Windows sign-in process, or made
another program load a library. The code then runs under that program's name and with its access,
such as a browser's saved sign-ins.

## Triage

1. Which program did it (`process.executable`), and into which one (`extra.target_image`)?
2. Is it security, accessibility, screen-recording or game software you installed?
3. A program in `Temp`, `Downloads` or `AppData` that nobody knows is a bad sign.

## Recommended actions

- If you do not know the program, freeze it and close the program it went into.
- If it was a browser, change your important passwords from another device and sign out
  everywhere.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.

## False positives

- Security, accessibility and screen-recording software.
- Debuggers, and the protection of some games.

## ATT&CK

- T1055 Process Injection (Stealth, Privilege Escalation)
- T1055.001 Dynamic-link Library Injection (Stealth, Privilege Escalation)
