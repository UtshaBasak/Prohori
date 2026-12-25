# Several PCs without a server

For a small office or a family with a few PCs (Windows, Linux or Mac) and nobody who runs a security server. Each PC writes a sealed file with its
security records; one laptop reads all of them and finds what belongs together. Files travel on a USB stick or through a shared
folder. Prohori sends nothing.

- [Why together](#why-together)
- [How to do it](#how-to-do-it)
- [What is in a bundle](#what-is-in-a-bundle)
- [Keep the key and the files safe](#keep-the-key-and-the-files-safe)
- [Limitations](#limitations)

## Why together

Somebody who tries one common password for two accounts on each of three PCs stays below what is suspicious on any of them. Put
together it is five accounts from one address in a few minutes: one incident.

## How to do it

You need Prohori with the `team` extra on each PC, for the encryption: `pip install "prohori[team]"`.

1. **Once, on the laptop that will read the files,** make the key and copy it to a USB stick:

   ```powershell
   prohori team new-key team.key
   ```

2. **On each PC,** open an administrator prompt, so that the security log can be read, and collect the last seven days. Give each PC a
   name you will recognise:

   ```powershell
   prohori team collect --key E:\team.key --name reception -o E:\reception.prohori
   ```

   On Linux run it with `sudo` to read everything. On a Mac use an account that may administer it:

   ```bash
   sudo /opt/prohori/bin/prohori team collect --key /media/stick/team.key --name server -o server.prohori
   ```

3. **On the laptop,** put the files together:

   ```powershell
   prohori team report E:\reception.prohori E:\office.prohori E:\till.prohori --key team.key -o team
   ```

   Open `team\team.md` first: the PCs, which logs could not be read, the incidents with the PCs involved, and what each PC found by
   itself. Each incident has a report of its own beside it.

4. **To find out who is meant** by a code word such as `user-3f9a01c2d4`, ask for the words of the accounts you know:

   ```powershell
   prohori team word amina --key team.key
   ```

Once a week is a good rhythm. Two bundles of one PC may overlap; an event counts once.

## What is in a bundle

| Part | Content |
| ---- | ------- |
| `events.jsonl` | On Windows: sign-ins, new services and accounts, cleared logs, what Defender found, and with Sysmon programs and connections. On Linux and a Mac: sign-ins over SSH and uses of `sudo` |
| `findings.json` | What `prohori check-pc` says about this PC; for a Mac only what its log shows |
| `manifest.json` | The PC's name for the report, the days, which logs were read, and the hash of the other parts |

**Replaced by code words:** names of accounts, their numbers in Windows (SID), names of PCs, email addresses and account names in
folders. The same name has the same word on every PC, and only the key can make it. Passwords and keys Prohori recognises are taken
out of command lines. The original log lines are left out.

**Kept as it is:** times, internet addresses, programs, folders and command lines. They can say something about people, for example what a
folder is called.

## Keep the key and the files safe

- **Whoever has the key can read every bundle** and test which name is behind a code word. Carry it by hand, and never put it where the
  bundles are.
- **A bundle is encrypted and signed.** One that was changed or made with another key stops the report, and nothing of it is used.
- **`--no-encrypt`** leaves the signature and the code words, but anybody can read the rest.
- **Delete the bundles when the report is read,** and keep the reports only as long as you need them. A month is enough for most teams.
- **Tell the people who use the PCs** that you do this, and why. In many countries you have to.

## Limitations

- **Only what the system still keeps:** a busy security log of Windows holds a few days, and macOS keeps such entries for some days to weeks.
- **Linux and Mac tell less** (new in v1.11.0): no programs and no connections. On a Mac some names are hidden by the system, and what starts by itself is not looked at.
- **The clocks are taken as they are.** PCs whose clocks differ by minutes can hide what belongs together.
- **An account's name is replaced wherever it stands alone.** If an account is called like a program or folder, that word is
  replaced there as well, and a rule may miss it.
- **The same account name on two PCs counts as one person.**
- **Somebody with administrator rights on a PC** can change its logs before you collect, and the bundle will be correctly signed.
