# Azure diagnostic setting or activity log alert deleted

**Rules:** PRH-AZ-002

## What it means

A diagnostic setting or an activity log alert was deleted. Logs stop reaching the workspace,
storage account or Event Hubs they were sent to, so what happens next may go unrecorded.

## Triage

1. Who (`user.name`, `source.ip`) and which setting (`extra.resource_id`)?
2. Was it planned, for example a move to another workspace?
3. What did the same identity do in the minutes before and after?

## Recommended actions

- Recreate the setting at once.
- If it was not planned, treat the caller's account as compromised.
- Restrict who may change diagnostic settings (a custom role or Azure Policy).

## False positives

- Planned changes to where logs are sent.
- A resource and its settings being removed together.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
- T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log (Defense Impairment)
