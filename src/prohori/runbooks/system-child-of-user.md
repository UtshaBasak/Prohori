# User's program started another one as SYSTEM

**Rules:** PRH-PRIV-001

## What it means

A program under an ordinary or a service account started one with the rights of Windows itself
(SYSTEM). Windows' own service programs do that; other programs normally cannot, not even after
the administrator prompt. It is what a successful attack on Windows' rights looks like.

## Triage

1. Which program is the parent (`process.parent.executable`)? Do you use an administration tool
   that starts programs as SYSTEM?
2. Read the command line of the new process, and look at what it started next.
3. Is Windows up to date? Most such attacks use holes that are closed already.

## Recommended actions

- If you cannot explain it, cut the PC off the network and freeze both programs.
- Scan the PC with Microsoft Defender, best with its offline scan, and install all Windows
  updates.
- Somebody with these rights can change anything. If the attack is real, setting Windows up again
  is the safe way.

## False positives

- Administration tools that start a program as SYSTEM on purpose.

## ATT&CK

- T1068 Exploitation for Privilege Escalation (Privilege Escalation)
- T1134.002 Access Token Manipulation: Create Process with Token (Privilege Escalation)
