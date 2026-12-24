# Document reader, mail or chat program started a script

**Rules:** PRH-EXEC-001

## What it means

A PDF reader or mail program started a shell or script host, or a chat or archive program started a
script host or a batch file. Somebody opened a file that is not a document but a script, or a
document used a weakness of the reader. It is the first step of many attacks that begin with a
message from a stranger.

## Triage

1. Ask the person at the PC: did you open a script on purpose? Which file, and who sent it?
2. Read the command line of the new process (`process.command_line`). It usually names the file;
   a path in `Temp` or `Downloads` with a name like an invoice is a bad sign.
3. Look at what the script started next, and at new downloads and connections in the same minutes.

## Recommended actions

- If nobody opened it on purpose, freeze the process or cut the PC off the network
  (`prohori help-me` leads through it), then delete the message and the file.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.
- Tell the person whose account sent the file: it may have been taken over.

## False positives

- A script you opened yourself from an archive or a chat.
- PDF or mail add-ins that run a script on purpose (rare).

## ATT&CK

- T1204.002 User Execution: Malicious File (Execution)
- T1059 Command and Scripting Interpreter (Execution)
- T1566.001 Phishing: Spearphishing Attachment (Initial Access)
