# Azure role assigned

**Rules:** PRH-AZ-001

## What it means

An identity was given a role in Azure. Attackers give themselves or a second identity a role,
often Owner or Contributor, so they keep access after the first way in is closed.

## Triage

1. Who assigned it (`user.name`, `source.ip`) and on what scope (`extra.resource_id`)?
2. Which role, and to which identity? Look the assignment up in the portal or with `az role assignment list`.
3. Was it requested and approved?

## Recommended actions

- Remove an assignment that was not approved and review what the identity did since.
- If the caller's account did it without their knowledge, reset its credentials and revoke its sessions.
- Use Privileged Identity Management so roles are requested and time-limited.

## False positives

- Administrators granting access as part of their work.
- Deployments that assign roles to managed identities.

## ATT&CK

- T1098 Account Manipulation (Persistence, Privilege Escalation)
- T1098.003 Account Manipulation: Additional Cloud Roles (Persistence, Privilege Escalation)
