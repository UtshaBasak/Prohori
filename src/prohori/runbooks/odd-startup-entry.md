# Something odd was set to start by itself

**Rules:** PRH-WIN-021

## What it means

A new or changed entry starts a script, a hidden command or a program nobody vouches for at sign-in,
as a scheduled task or as a service, or takes the place of a program of Windows. Malware settles this
way so that a restart does not remove it. Drivers, small tools and company scripts do it too.

## Triage

1. `prohori startup list --new --odd` shows the entry, its command and since when it is there.
2. Do you know the name? What did you install just before that time?
3. Where does the program lie? `Temp`, `AppData` or a folder with a random name is a bad sign.

## Recommended actions

- If you do not know it, switch it off: `prohori startup disable ID`, with the id from the list. `prohori startup restore`
  puts it back exactly. With a playbook in the policy, Prohori does it by itself.
- Scan the program's folder with Microsoft Defender, then remove the program that made the entry;
  otherwise it comes back.
- Run `prohori check-pc` to see whether there is more.

## False positives

- Small tools without a signature that you set to start by themselves.
- Scripts of your own or of your company.

## ATT&CK

- T1547.001 Registry Run Keys / Startup Folder (Persistence, Privilege Escalation)
- T1053.005 Scheduled Task (Persistence, Privilege Escalation)
- T1543.003 Windows Service (Persistence, Privilege Escalation)
