# Many S3 objects read by one identity

**Rules:** PRH-AWS-011

## What it means

One identity read a large number of different objects in a short time. Collecting a bucket's
contents is a common step before taking them out of a compromised account. It needs S3 data
events, which a trail records only when configured to.

## Triage

1. Which identity (`user.id`), from where (`source.ip`) and from which buckets (`extra.bucket`)?
2. Is it a known job (backup, replication, analytics) with a role of its own?
3. Were the objects copied to another account, or downloaded to an address outside your networks?

## Recommended actions

- If it is not a known job, disable the identity's access keys and sessions.
- Review the bucket policies and who may read the bucket.
- Raise the threshold to twice your busiest normal 10 minutes if jobs trigger it.

## False positives

- Backup, replication, analytics or build jobs that read many objects.
- A person downloading a folder with a desktop client.

## ATT&CK

- T1530 Data from Cloud Storage (Collection)
