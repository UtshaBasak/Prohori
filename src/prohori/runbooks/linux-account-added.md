# A new account that can sign in

**Rules:** PRH-LNX-011

## What it means

This PC has an account with a shell that was not there half an hour ago. Attackers make one to come back later. Programs make
accounts too, but those cannot sign in and are not told.

## Triage

1. Did you make it, or somebody else who may?
2. `getent passwd NAME` shows it, `groups NAME` whether it may become root, `sudo last NAME` whether it was used.
3. Look for other alerts of the last hour: `prohori story`.

## Recommended actions

- Not yours: lock it (`sudo passwd -l NAME`) and end what it runs (`sudo loginctl terminate-user NAME`). Look at its files before you
  remove it.
- Then follow `prohori help-me`.

## False positives

- An account for a member of the household or a colleague.

## ATT&CK

- T1136.001 Local Account (Persistence)
