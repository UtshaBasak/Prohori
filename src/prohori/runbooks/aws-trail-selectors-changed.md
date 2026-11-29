# CloudTrail event selectors changed

**Rules:** PRH-AWS-009

## What it means

Someone changed what a CloudTrail trail records. A trail can keep running while it no longer
records management events, writes or data events, so this hides activity as well as stopping
the trail does, and is quieter.

## Triage

1. Who did it (`user.name`, `source.ip`, `user_agent`) and to which trail (`extra.trail`)?
2. Compare the selectors before and after in the trail's settings: was anything removed?
3. What did the same identity do before and after? Event history still keeps 90 days of management events.

## Recommended actions

- Restore the selectors that were removed.
- If it was not planned, treat the caller's account as compromised.
- Deny `cloudtrail:PutEventSelectors` and the other selector calls to everyone but the logging administrators (a service control policy).

## False positives

- Planned changes to what a trail records, for example adding S3 data events.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
- T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log (Defense Impairment)
