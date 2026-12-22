# A browser extension can do more than before

**Rules:** PRH-WIN-017

## What it means

The Prohori service looks at your Chrome, Edge, Brave and Firefox extensions every hour. `extra.why`
says what changed for the extension in `extra.extension` (`extra.browser`, `extra.profile`):

- **It can now do more**: an update asks for more than the version before (`extra.before`). That is how
  an extension that was sold or hijacked turns on its users.
- **It comes from elsewhere**: from another program or a folder instead of the browser's store.
- **It is new and could do much harm.**

The alert says what the extension could do, not that it does it.

## Triage

1. Run `prohori extensions check` in your own prompt: it lists what each extension can do, and its ID.
2. Did you install or update it yourself just now? Does the new feature explain what it asks for?
3. Look at its page in the browser's store: a new owner, recent bad reviews, or no page any more.

## Recommended actions

- If in doubt, switch it off: in the browser, or for everyone who uses the PC with
  `prohori extensions block ID` (Chrome, Edge, Brave). `prohori extensions unblock ID` takes it back.
- If it could read cookies or every site and looks hijacked: remove it, sign out everywhere in your
  important accounts, and change their passwords from a browser without the extension.

## False positives

- An honest update that brings a new feature and needs more access for it.
- An extension you just installed yourself.

## ATT&CK

- T1176.001 Software Extensions: Browser Extensions (Persistence)
