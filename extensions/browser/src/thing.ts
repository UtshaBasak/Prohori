// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// What somebody selected, clicked or typed: an address, a link, or neither.

import { addressesIn, isAddress } from '../../shared/address.ts';

export type Thing = { kind: 'address' | 'link'; value: string };

const LONGEST = 16_000;
/** What a sentence puts behind a link and does not belong to it. */
const ENDS = /[.,;:!?)\]}"'\u201d\u2019>]+$/;

const FILES = /\.(?:pdf|docx?|xlsx?|pptx?|txt|csv|md|[jt]sx?|py|rs|json|xml|html?|zip|exe|msi|dmg|png|jpe?g|gif|svg|mp[34])$/i;

/** What to look at when somebody clicked a link: where it leads. What was marked is only its text,
    which anybody can write; an address alone is asked about as it stands. */
export function clicked(marked: string, target: string | undefined): string {
  return target && !isAddress(marked.trim()) ? target : marked;
}

/** The site that the text of a link names, if the link leads to another one. */
export function saysAnother(marked: string, host: string, site: string): string | undefined {
  const named = thingOf(marked);
  if (named?.kind !== 'link' || !/^https?:/i.test(named.value) || !host) return undefined;
  const said = URL.canParse(named.value) ? new URL(named.value).hostname : '';
  // "report.pdf" and "Node.js" are names of files and things, not of sites.
  const same = !said || FILES.test(said) || said === host || said === site || said.endsWith(`.${site}`);
  return same ? undefined : said;
}

export function thingOf(text: string): Thing | undefined {
  const typed = text.trim().slice(0, LONGEST);
  const bare = typed.replace(/^\[(.*)\]$/, '$1');
  if (isAddress(bare)) return { kind: 'address', value: bare };
  if (/^(?![^:]*:\d+(?:[/?#]|$))[a-z][a-z0-9+-]*:/i.test(typed) && !/\s/.test(typed)) return { kind: 'link', value: typed };
  // A whole link in a sentence says most; a name before it may be there to calm somebody.
  const link = /\bhttps?:\/\/[^\s<>"'`]+/i.exec(typed)?.[0].replace(ENDS, '');
  if (link) return { kind: 'link', value: link };
  const inside = addressesIn(typed)[0];
  if (inside) return { kind: 'address', value: inside.value };
  const word = typed.split(/\s+/).map((w) => w.replace(/^[("'\u201c\u2018<[]+/, '').replace(ENDS, '')).find(isSite);
  return word ? { kind: 'link', value: `https://${word}` } : undefined;
}

/** Whether a word begins with the name of a site: labels with dots between them, and no address of a mail. */
function isSite(word: string): boolean {
  const labels = word.split(/[/?#:]/, 1)[0]!.split('.');
  return labels.length > 1 && !word.includes('@') && labels.every((l) => l !== '') && labels.at(-1)!.length > 1;
}
