# Failed sign-ins never followed by a success, across the site

**Rules:** PRH-AUTH-012

## What it means

Many different accounts failed to sign in within an hour and none of them signed in from the
same address in the 30 minutes after. A user who mistypes a password tries again and gets in;
a password spray tries one or two passwords per account and moves on, so its failures stay
failed, however many addresses and networks it is spread over. The alert comes 30 minutes after
the failures, when their follow-up time is over.

## Triage

1. Check whether the site had a sign-in outage, a forced password reset or a release that
   broke sign-ins in that hour: then many users fail and give up at once and this is not an
   attack.
2. List the addresses: many hosting providers, VPN exits or countries the site's users do not
   come from point to spraying; the users' own home and office addresses point to an outage.
3. Look at the user agents: one scripting library or one browser string on every failure points
   to a tool.
4. Check whether any of the accounts signed in successfully from those addresses later on.

## Recommended actions

- Make the owners of any account that then signed in from one of those addresses reset their
  passwords and review the sessions.
- For the web app, enforce two-step verification and reject common passwords.
- Rate-limit or challenge sign-ins site-wide while the spray lasts.

## False positives

- Many users giving up at once after a sign-in outage, a forced password reset or a broken
  release.
- A busy site where more users than the threshold fail and leave within an hour on an ordinary
  day: count your own busiest hour and set the threshold to twice that.

## ATT&CK

- T1110.003 Password Spraying (Credential Access)
