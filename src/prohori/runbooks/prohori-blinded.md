# A log that Prohori reads fell silent

**Rules:** PRH-SELF-003

## What it means

A log the service was reading cannot be read any more: Sysmon was removed or stopped, or the log was
switched off. Prohori sees less from then on.

## Triage

1. `extra.log` names the log. Did you change something there?
2. `prohori service status` shows what cannot be seen now.

## Recommended actions

- Switch the log on again. For Sysmon: `prohori service sysmon --install`.
- If it was not you, look at the alerts just before and scan the PC.

## False positives

- You removed Sysmon, or a cleaning tool switched a log off.

## ATT&CK

- T1685.001 Disable or Modify Tools: Disable or Modify Windows Event Log (Defense Impairment)
