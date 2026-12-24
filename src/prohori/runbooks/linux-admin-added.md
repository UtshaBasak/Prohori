# An account was made an administrator

**Rules:** PRH-LNX-008

## What it means

A command put an account into a group whose members can become root, or made an account with the number of root. Members of the groups of
Docker, LXD and virtual machines can become root too.

## Triage

1. Look at the command line and at what started it (`process.parent.name`). Did you, or an installation you were doing, start it?
2. Do you know the account? `getent passwd NAME` shows it.
3. `prohori checkup` tells whether there is a second root account.

## Recommended actions

- Take the right back: `sudo gpasswd -d NAME GROUP`.
- If you do not know the account, lock it (`sudo passwd -l NAME`), then follow `prohori help-me`.

## False positives

- You gave somebody administrator rights on purpose.
- Installing Docker or a virtual machine program the way its guide says.

## ATT&CK

- T1098.007 Additional Local or Domain Groups (Persistence, Privilege Escalation)
- T1136.001 Local Account (Persistence)
