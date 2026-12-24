# Prohori's policy lets more through than before

**Rules:** PRH-SELF-004

## What it means

The policy was changed so that less is stopped: a lower mode, a playbook or limit that is gone, or a
new exception. Only an administrator can do that.

## Triage

1. `extra.changes` lists what changed. Was it you?

## Recommended actions

- If it was you, nothing.
- If not, put the policy back from your copy, restart the service (`prohori service stop`, then `start`), and scan the PC.

## False positives

- You changed the policy yourself.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
