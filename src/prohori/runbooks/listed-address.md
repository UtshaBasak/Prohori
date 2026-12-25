# A program reached an address on a blocklist

**Rules:** PRH-C2-005, PRH-C2-006

## What it means

A program connected to an address, or looked up a name, that stands on a list you downloaded with `prohori intel update`. `extra.blocklisted` says which list and what it is about. That
is a hint, not proof: lists hold mistakes, and addresses change hands.

## Triage

1. Which program was it (`process.executable`)? A browser goes where a page or a mail sends it; a program nobody vouches for (PRH-C2-005) goes where its maker wants.
2. What is the list about? A controller of malware is worse than a stolen network.
3. `prohori story list` shows what else the program did.

## Recommended actions

- A program you do not know: freeze it (`prohori help-me program`) and scan the PC with Microsoft Defender Offline.
- Your browser: close the page. If you typed a password there, change it now, from another page you opened yourself.
- If the list is wrong, `prohori intel remove NAME` takes it away, and `prohori intel update` gets a fresh one.

## False positives

- An address that belonged to somebody else when the list was made.
- An advertisement on an ordinary page.

## ATT&CK

- T1071 Application Layer Protocol (Command and Control)
