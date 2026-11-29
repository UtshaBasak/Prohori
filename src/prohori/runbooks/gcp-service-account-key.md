# Google Cloud service account key created

**Rules:** PRH-GCP-002

## What it means

A key was created for a service account. It works from anywhere until it is deleted, so
attackers create one to keep access.

## Triage

1. Who created it (`user.name`, `source.ip`) and for which service account (`extra.resource_name`)?
2. Was it for a known system outside Google Cloud?
3. What can the service account do?

## Recommended actions

- Delete a key that was not approved (`gcloud iam service-accounts keys delete`).
- Prefer workload identity federation to keys, and block key creation with the organisation policy `iam.disableServiceAccountKeyCreation`.

## False positives

- Setting up a system outside Google Cloud that must use a key.
- Key rotation.

## ATT&CK

- T1098 Account Manipulation (Persistence, Privilege Escalation)
- T1098.001 Account Manipulation: Additional Cloud Credentials (Persistence, Privilege Escalation)
