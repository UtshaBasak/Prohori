# AWS S3 bucket deleted

**Rules:** PRH-AWS-010

## What it means

An S3 bucket was deleted. If it was the bucket a CloudTrail trail writes to, the trail's logs
stop arriving; if it held data, the data is gone. The rule cannot tell which bucket a trail
uses, so check the name (`extra.bucket`).

## Triage

1. Which bucket (`extra.bucket`), who (`user.name`) and from where (`source.ip`)?
2. Is it the bucket of a trail, of backups or of anything else that matters?
3. Did the same identity stop logging or change the trail's selectors (PRH-AWS-006, PRH-AWS-009)?

## Recommended actions

- Recreate a trail's bucket at once, with the trail's bucket policy, so logging resumes.
- If it was not planned, treat the caller's account as compromised.
- Protect important buckets: versioning, Object Lock, MFA delete and a policy that denies `s3:DeleteBucket`.

## False positives

- Cleaning up a test, build or temporary bucket.

## ATT&CK

- T1485 Data Destruction (Impact)
