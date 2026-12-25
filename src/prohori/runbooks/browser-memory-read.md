# A program may read the memory of your browser

**Rules:** PRH-SPY-006

## What it means

A program opened your browser with the right to read its memory. Password thieves do that, since the browser holds in memory what you are signed in to. That it was
opened does not prove that something was read.

## Triage

1. Which program did it (`process.executable`)? Did you start it, and from where did you get it?
2. Is it a tool that shows what runs on the PC? Unsigned ones raise this alert too.
3. `prohori story list` shows what else it did, such as reading saved passwords or connecting to an unknown place.

## Recommended actions

- If you do not know it, freeze it: `prohori help-me program`.
- From another device, change the passwords of your mail and bank first, and sign out everywhere: a stolen sign-in works without the password.
- Scan the PC with Microsoft Defender Offline and run `prohori check-pc`.

## False positives

- Unsigned tools that show what runs on the PC.
- Tools for web developers that you built yourself.

## ATT&CK

- T1555.003 Credentials from Password Stores: Credentials from Web Browsers (Credential Access)
