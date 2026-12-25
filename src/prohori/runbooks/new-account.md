# A new account was made on this PC

**Rules:** PRH-WIN-026

## What it means

Windows logged that a local account was created. An attacker makes one to come back after your password was changed.

## Triage

1. Which account is it (`extra.target_name` in the event), and who made it (`user.name`)?
2. Did you add a user, or install a program just before?
3. Is it an administrator as well? Then PRH-WIN-023 or PRH-WIN-004 tells so.

## Recommended actions

- If you do not know it, switch it off first, from a terminal opened as administrator: `net user NAME /active:no`. Do not delete it yet; it is evidence.
- Change your own password and run `prohori check-pc`.

## False positives

- You added a user.
- A program that brings an account of its own, such as a database or a development tool.

## ATT&CK

- T1136.001 Create Account: Local Account (Persistence)
