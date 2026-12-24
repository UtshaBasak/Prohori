# One program looked up many names that do not exist

**Rules:** PRH-C2-003

## What it means

One program asked for at least 20 different names within 5 minutes that no server knows. Malware
that loses its controller tries a long list of made-up names until one answers.

## Triage

1. Which program was it (`process.executable`)? A link checker or a mail server explains it.
2. Do the names look like random letters?
3. Is your internet connection or DNS server broken? Then many programs fail, not one.

## Recommended actions

- If you do not know the program, freeze it and block its network.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.
- Change your important passwords from another device.

## False positives

- A program that checks a long list of addresses, such as a link checker or a mail server.

## ATT&CK

- T1568.002 Dynamic Resolution: Domain Generation Algorithms (Command and Control)
