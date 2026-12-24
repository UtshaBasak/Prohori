# PowerShell script written to hide what it does

**Rules:** PRH-EXEC-009

## What it means

A script that PowerShell ran breaks its words apart (backticks inside words, text glued together
from tiny pieces or character numbers, shuffled format strings), or decodes Base64 and runs the
result. That gets past a search for known words. PowerShell often logs the unwrapped script right
after it, as a script block of its own.

## Triage

1. Is there a file behind it (`script.path`), and which program does it belong to?
2. Look at the next script blocks of the same process: they often show the plain text.
3. Do not run the script to see what it does.

## Recommended actions

- If you do not know where it comes from, freeze the process and scan the PC with Microsoft
  Defender.
- Keep the script text; it is the best evidence for somebody who helps you.
- Look for a start-up entry that runs it again: `prohori check-pc` lists them.

## False positives

- Protected scripts of commercial products.
- Tools that wrap a script in Base64 to avoid quoting problems.

## ATT&CK

- T1027.010 Command Obfuscation (Stealth)
- T1059.001 PowerShell (Execution)
