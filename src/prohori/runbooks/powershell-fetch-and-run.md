# PowerShell started hidden, or to run code from the internet

**Rules:** PRH-EXEC-006

## What it means

PowerShell was started without a window and with an encoded command, or with a command that fetches
text from the internet and runs it at once. Fake "fix it" pages, malicious documents and shortcut
files do exactly this. Some developer tools are installed the second way too; the official one-line
installers of uv, Claude Code, Bun and pnpm are left out.

## Triage

1. Were you installing something and pasted that line from the maker's own page? Then it is fine.
2. Did a web page tell you to press Windows+R and paste something? Then it is an attack.
3. An encoded command can be read: decode the Base64 text as UTF-16 in a safe tool, without running
   it.

## Recommended actions

- Freeze the process, and cut the PC off the network if it already ran.
- Change your passwords from another device; these scripts mostly steal saved passwords.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.

## False positives

- One-line installers of tools that are not in the rule's short list.
- Management software that runs encoded commands without a window.

## ATT&CK

- T1059.001 PowerShell (Execution)
- T1105 Ingress Tool Transfer (Command and Control)
- T1564.003 Hide Artifacts: Hidden Window (Stealth)
- T1027.010 Command Obfuscation (Stealth)
