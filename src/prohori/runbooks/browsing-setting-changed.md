# Setting that decides where your browser goes was changed

**Rules:** PRH-WIN-022

## What it means

A proxy, a DNS server, an entry of the hosts file for a known site, or a browser policy (start page,
search, forced extension) is new or different. Adware changes these to show its own pages and
advertisements. An attacker can read along that way, or lead you to a copy of a site.

## Triage

1. What was changed, and to what? `extra.setting` and `extra.after` say so, `extra.before` what it
   was.
2. Did you just install a VPN, an ad blocker or a "free" program? Did your company change it?
3. Does the browser show another start page or search than you chose?

## Recommended actions

- Change it back: Settings > Network & internet > Proxy, or the DNS setting of your network card. A
  browser says "managed by your organization" when policies are set; on a private PC it should not.
- Remove the program that came with it, or the setting returns.
- Do not sign in to your bank or mail until it is changed back.

## False positives

- You, a VPN or your company changed the proxy or the DNS servers.
- Ad blockers and family filters that set a DNS server.

## ATT&CK

- T1557 Adversary-in-the-Middle (Credential Access)
- T1176.001 Browser Extensions (Persistence)
