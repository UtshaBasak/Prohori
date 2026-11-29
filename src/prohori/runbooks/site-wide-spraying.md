# Failed sign-ins for many accounts across the site

**Rules:** PRH-AUTH-011

## What it means

Many different accounts failed to sign in within an hour, counted across the whole site rather
than per address or network. Password spraying spread over many networks, each address trying
only a few accounts, stays under every per-address and per-network rule; the site-wide count
shows it.

## Triage

1. Check whether the site had a sign-in outage, a forced password reset or a release that
   broke sign-ins in that hour: then many users fail at once and this is not an attack.
2. Count how many of the accounts failed once and never signed in afterwards (spraying) and how
   many failed and then succeeded (ordinary typos).
3. List the addresses: many hosting providers, VPN exits or countries the site's users do not
   come from point to spraying.
4. Check whether any of the accounts signed in successfully from those addresses.

## Recommended actions

- Make the owners of any account that then signed in from one of those addresses reset their
  passwords and review the sessions.
- For the web app, enforce two-step verification and reject common passwords.
- Rate-limit or challenge sign-ins site-wide while the burst lasts.

## False positives

- A busy site, where this many different users fail in an hour on an ordinary day: raise the
  threshold to twice your own busiest hour.
- A sign-in outage or a forced password reset that makes many users fail at once.

## ATT&CK

- T1110.003 Password Spraying (Credential Access)
