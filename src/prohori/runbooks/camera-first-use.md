# Program used your camera or microphone for the first time

**Rules:** PRH-SPY-004

## What it means

An installed or signed program that was never seen with the camera or microphone used it. It is told
once for each program and device, so that you know. Nothing is wrong when you just started a call.

## Triage

1. Do you know the program (`extra.program`), and does it need the camera or microphone?
2. Did you start a call, a recording or a voice input just then?

## Recommended actions

- If it does not need it, take it away: Settings > Privacy & security > Camera, or Microphone. Apps
  from the Store have a switch each; all other programs share one.
- If you do not know the program at all, look at when it was installed, and remove it.

## False positives

- Every new meeting, camera or recording program you use.

## ATT&CK

- T1125 Video Capture (Collection)
- T1123 Audio Capture (Collection)
