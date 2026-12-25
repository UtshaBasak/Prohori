# A new key to sign in with

**Rules:** PRH-LNX-010

## What it means

A line was added to an account's `~/.ssh/authorized_keys`. Whoever has the other half of that key can sign in over SSH without a
password. Changing the password does not help against it.

## Triage

1. Is it a key of yours? The alert names its kind and its comment, such as `me@laptop`. Anybody can write any comment, so look at the
   date as well: `prohori startup list --new`.
2. Did you set up another computer, a server tool or a remote editor today?
3. Look who signed in: `last` and `journalctl -u ssh`.

## Recommended actions

- Not yours: `sudo /opt/prohori/bin/prohori startup disable ID` takes the line out, and `startup restore` puts it back. `prohori startup list`
  shows the ID.
- Then look at the other keys in the file, change the password, and follow `prohori help-me`.
- If nobody needs to sign in from outside, switch SSH off: `sudo systemctl disable --now ssh`.

## False positives

- Your own key from a new computer.
- Tools that set up servers.

## ATT&CK

- T1098.004 SSH Authorized Keys (Persistence)
- T1021.004 SSH (Lateral Movement)
