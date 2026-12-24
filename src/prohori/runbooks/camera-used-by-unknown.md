# Unknown program used your camera or microphone

**Rules:** PRH-SPY-003

## What it means

A program without a trusted signature, in a folder where any program may put files, used the camera
or microphone. Spyware does that; small honest tools rarely do.

## Triage

1. Do you know the program (`extra.program`)? Were you recording or in a call just then?
2. `prohori senses` shows who used the camera and microphone last, and who does right now.
3. Does it start by itself (`prohori startup list --new --odd`), or report somewhere (PRH-C2-001)?

## Recommended actions

- If you do not know it, freeze it and cover the camera.
- Switch desktop apps off in Settings > Privacy & security > Camera, and the same for Microphone.
- Scan the PC with Microsoft Defender, then set the file aside with `prohori help-me`.
- If somebody threatens you with recordings, do not pay; keep the messages and go to the police.

## False positives

- Small recording or video tools without a signature.
- Programs you built yourself.

## ATT&CK

- T1125 Video Capture (Collection)
- T1123 Audio Capture (Collection)
