# Prohori was ended while the PC ran on

**Rules:** PRH-SELF-005

## What it means

The service ended without having been stopped, and Windows did not go down with it. Malware with
administrator rights ends security programs first. A crash of Prohori itself looks the same.

## Triage

1. Did you end it yourself?
2. What was alerted just before? `prohori story list` shows it.
3. `prohori audit verify` tells whether the log was changed.

## Recommended actions

- If you did not end it, take the PC off the network and run a full scan with your antivirus.
- If it happens again and again without a reason, report it as a bug.

## False positives

- You or a tool ended the process in the Task Manager.
- Prohori crashed: please report it.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
