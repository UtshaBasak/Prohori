# Google Cloud IAM policy changed

**Rules:** PRH-GCP-001

## What it means

An IAM policy changed. Attackers grant themselves or a second identity a role, often Owner or
Editor, so they keep access after the first way in is closed.

## Triage

1. Who (`user.name`, `source.ip`) and on what (`extra.resource_name`)?
2. Which members and roles were added? The audit entry's `serviceData.policyDelta` lists them.
3. Was it requested and approved?

## Recommended actions

- Remove bindings that were not approved and review what the member did since.
- If the caller's account did it without their knowledge, reset its credentials.
- Grant roles through groups and reviewed changes only.

## False positives

- Administrators granting access as part of their work.
- Infrastructure-as-code deployments that set policies.

## ATT&CK

- T1098 Account Manipulation (Persistence, Privilege Escalation)
- T1098.003 Account Manipulation: Additional Cloud Roles (Persistence, Privilege Escalation)
