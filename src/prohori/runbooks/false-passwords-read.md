# A program opened a file with false passwords or keys

**Rules:** PRH-SPY-005

## What it means

A program read one of the files with invented passwords or keys that `prohori decoys place` put where thieves look. Nothing on this PC uses
them. Whoever opened one was searching for passwords. The false ones open nothing, but the same program has probably read real ones too.

## Triage

1. Did you open the file yourself, in an editor or a preview? Then nothing happened.
2. Which program was it (`process.executable`)? A backup, a synchronisation or another security program explains it.
3. `prohori story list` shows what else the program did, and where it connected to.

## Recommended actions

- Freeze or end the program and cut the PC off the network: `prohori help-me program`.
- From another device, change the passwords you keep on this PC, first your mail and bank, and sign out everywhere.
- Replace SSH and cloud keys that lie in the same folders.

## False positives

- You opened the file yourself.
- Backup and synchronisation programs, and other security software: add an `allow` entry that names the program.

## ATT&CK

- T1552.001 Credentials In Files (Credential Access)
- T1552.004 Private Keys (Credential Access)
