# Windows tool ran code from the internet or its command line

**Rules:** PRH-EXEC-003

## What it means

One of Windows' own programs was told to run code from a web address or another computer, or a
script written on its command line. Task Manager then shows only the name of the Microsoft program,
not what it really runs. Fake "prove you are human" pages ask people to paste such a line.

## Triage

1. Did you or somebody else just paste a command a web page asked for? Then treat it as an attack.
2. Read the address in the command line. A company's own server can be right; an unknown site or a
   bare number address is not.
3. Look at what the program started and connected to afterwards.

## Recommended actions

- Freeze the process, and cut the PC off the network if it already started something else.
- If a web page asked for it, change your passwords from another device: such pages mostly steal
  saved passwords.
- Scan the PC with Microsoft Defender and run `prohori check-pc`.

## False positives

- Software deployment that installs packages from a company web server.
- Old administration scripts that start programs through `wmic`.

## ATT&CK

- T1218 System Binary Proxy Execution (Stealth), with T1218.005 Mshta, T1218.007 Msiexec,
  T1218.010 Regsvr32 and T1218.011 Rundll32
- T1220 XSL Script Processing (Stealth)
- T1047 Windows Management Instrumentation (Execution)
