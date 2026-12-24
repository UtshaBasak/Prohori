# An account became an administrator of this PC

**Rules:** PRH-WIN-023

## What it means

An account is in the Administrators group that was not there at the last look, at most half an hour ago. An administrator may do
everything on this PC. An attacker who got in once makes an account of their own, so that they come back after you changed your password.

## Triage

1. Do you know the account (`user.name`)? Did you or your company make it an administrator just now?
2. `net localgroup Administrators` shows who is in the group, `net user NAME` when the account was made and when it last signed in.
3. `prohori story list` shows what else happened around that time.

## Recommended actions

- If you do not know it: `net localgroup Administrators NAME /delete`, then `net user NAME /active:no`, from a terminal opened as administrator. Do not
  delete the account yet; it is evidence.
- Change your own password, and run `prohori check-pc` and `prohori help-me program`.

## False positives

- You made an account an administrator yourself.
- A company sets up its PCs.

## ATT&CK

- T1098.007 Additional Local or Domain Groups (Persistence, Privilege Escalation)
- T1136.001 Create Account: Local Account (Persistence)
