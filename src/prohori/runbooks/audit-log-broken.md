# Prohori's audit log no longer verifies

**Rules:** PRH-WIN-010

## What it means

Every record in Prohori's audit log is chained to the one before and signed with a key only
the service can read. The service checks the whole log once a day. A record was changed,
removed or reordered (`extra.seq` is the first record that no longer follows, `extra.last_good`
the last one that does), or the log was rolled back to an earlier state. Changing the log needs
administrator rights: someone may be hiding what Prohori recorded about them.

## Triage

1. Run `prohori audit verify` from an administrator prompt: it says where the chain stops.
2. Was the data folder restored from a backup, or the disk repaired, around that time?
3. Read the records before the break (`prohori audit show`), and the Windows Security log for
   administrator sign-ins at that time.

## Recommended actions

- If the break is not explained by a restore or a disk fault, treat the PC as compromised: an
  administrator account was used to edit Prohori's records. Reset administrator passwords and
  check for new accounts and services.
- Keep a copy of the audit folder as it is now before changing anything.

## False positives

- A disk or file system fault damaging the log.
- Restoring the data folder from a backup.

## ATT&CK

- T1685 Disable or Modify Tools (Defense Impairment)
