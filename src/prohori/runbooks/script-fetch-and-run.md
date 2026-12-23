# PowerShell script ran code straight from the internet

**Rules:** PRH-EXEC-008

## What it means

A script that PowerShell ran fetched text from the internet and ran it in the same line. Nothing is
saved as a file that could be looked at or scanned. Fake "fix it" and "prove you are human" pages
ask people to paste exactly such a line. Some developer tools are installed this way too; the
official one-line installers of uv, Claude Code, Bun and pnpm are left out.

## Triage

1. Did you paste this line yourself? From the maker's own page, or because a page or a caller told
   you to?
2. Read the address in the script (`script.text`). `prohori url check` says what is odd about it.
3. Look at what the process (`process.pid`) started and connected to afterwards.

## Recommended actions

- If you did not mean to install something, freeze the process, and cut the PC off the network if
  it already did more.
- Change your passwords from another device; these scripts mostly steal saved passwords.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.

## False positives

- One-line installers of tools that are not in the rule's short list.

## ATT&CK

- T1059.001 PowerShell (Execution)
- T1105 Ingress Tool Transfer (Command and Control)
