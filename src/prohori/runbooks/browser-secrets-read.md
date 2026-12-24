# Program read the browser's saved passwords or sign-ins

**Rules:** PRH-SPY-001

## What it means

A program that is not the browser opened the file in which it keeps saved passwords or sign-ins, or
Windows' saved credentials. Password thieves read exactly these files, and are often done within
seconds. With a stolen sign-in, somebody can use your account without the password.

## Triage

1. Which program was it (`process.executable`)? Is it your backup, password manager or security
   software?
2. Where does it lie, and since when? `Temp`, `Downloads` or `AppData` is a bad sign.
3. Did it connect to the internet afterwards?

## Recommended actions

- If you do not know it, cut the PC off the network and freeze the program.
- From another device: sign out everywhere in your mail account first, then change its password,
  then the others. Turn on two-step sign-in.
- Scan the PC with Microsoft Defender before you sign in on it again.

## False positives

- Backup and synchronisation programs, and other security software.
- A password manager or browser that imports saved passwords because you asked it to.

## ATT&CK

- T1555.003 Credentials from Password Stores: Credentials from Web Browsers (Credential Access)
- T1539 Steal Web Session Cookie (Credential Access)
