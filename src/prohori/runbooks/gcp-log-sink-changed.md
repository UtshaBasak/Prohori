# Google Cloud log sink deleted or changed

**Rules:** PRH-GCP-003

## What it means

A log sink was deleted or changed. Audit logs may stop reaching the bucket, dataset or
project they were sent to, so what happens next may go unrecorded there.

## Triage

1. Who (`user.name`, `source.ip`) and which sink (`extra.resource_name`)?
2. Was it planned?
3. What did the same identity do before and after?

## Recommended actions

- Recreate or restore the sink at once.
- If it was not planned, treat the caller's account as compromised.
- Route audit logs with an organisation-level sink that project owners cannot change.

## False positives

- Planned changes to where logs are routed.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
- T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log (Defense Impairment)
