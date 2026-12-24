# Remote Desktop was switched on

**Rules:** PRH-WIN-025

## What it means

Others can sign in to this PC over the network if they know a password. Windows keeps this off by default. Attackers switch it on to come back.

## Triage

1. Did you or your company switch it on?
2. `prohori story list` shows what happened around that time, such as a new account or administrator.

## Recommended actions

- If nobody wanted it: Settings > System > Remote Desktop > Off, or `prohori checkup fix remote-desktop`.
- Look at the accounts of this PC: `net user` and `net localgroup Administrators`.
- Run `prohori check-pc`.

## False positives

- You or your company switched it on to work from elsewhere.

## ATT&CK

- T1021.001 Remote Desktop Protocol (Lateral Movement)
