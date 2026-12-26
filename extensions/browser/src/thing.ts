// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// What somebody selected, clicked or typed: an address, a link, or neither.

import { addressesIn, isAddress } from '../../shared/address.ts';

export type Thing = { kind: 'address' | 'link'; value: string };

const LONGEST = 16_000;

export function thingOf(text: string): Thing | undefined {
  const typed = text.trim().slice(0, LONGEST);
  const bare = typed.replace(/^\[(.*)\]$/, '$1');
  if (isAddress(bare)) return { kind: 'address', value: bare };
  if (/^(?![^:]*:\d+(?:[/?#]|$))[a-z][a-z0-9+-]*:/i.test(typed) && !/\s/.test(typed)) return { kind: 'link', value: typed };
  const inside = addressesIn(typed)[0];
  if (inside) return { kind: 'address', value: inside.value };
  const word = typed.split(/\s+/).find(isSite);
  return word ? { kind: 'link', value: `https://${word}` } : undefined;
}

/** Whether a word begins with the name of a site: labels with dots between them, and no address of a mail. */
function isSite(word: string): boolean {
  const labels = word.split(/[/?#:]/, 1)[0]!.split('.');
  return labels.length > 1 && !word.includes('@') && labels.every((l) => l !== '') && labels.at(-1)!.length > 1;
}
