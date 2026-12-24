# Windows tool used to download a file

**Rules:** PRH-EXEC-002

## What it means

A program that comes with Windows and has another purpose (managing certificates, background
transfers, Defender's command line) was given a web address to fetch a file from. Attackers use
these tools because Microsoft signed them and they are on every PC. Hardly anybody else does.

## Triage

1. Read the address and the file name in the command line. Do you know the site?
2. Which program started it (`process.parent.name`)? An installer you are running explains it; a
   document, a browser or a script in a temporary folder does not.
3. Does the downloaded file still exist, and was it started? Look for its name in later events.

## Recommended actions

- If you cannot explain it, freeze the process and do not open the downloaded file.
- Check the file with Microsoft Defender, then delete it.
- Look for what started the tool, and remove that too; otherwise it comes back.

## False positives

- Old installers and update scripts that use the background transfer tool.
- An administrator testing a certificate's address.

## ATT&CK

- T1105 Ingress Tool Transfer (Command and Control)
- T1197 BITS Jobs (Stealth)
