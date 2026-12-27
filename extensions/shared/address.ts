// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// IP addresses in text, and which of them mean nothing outside the user's own network.

const PART = '(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)';
const V4 = `${PART}(?:\\.${PART}){3}`;
/** What may be an address; `isAddress` decides. No part of a longer number or name. */
const CANDIDATE = new RegExp(
  `(?<![\\w.:])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*(?!\\w)|(?<![\\w.])${V4}(?!\\w|\\.\\d)`,
  'g',
);
const WHOLE_V4 = new RegExp(`^${V4}$`);

export interface Found {
  value: string;
  start: number;
}

export function isV4(text: string): boolean {
  return WHOLE_V4.test(text);
}

export function isV6(text: string): boolean {
  const halves = text.split('::');
  if (text.length > 45 || halves.length > 2) return false;
  let count = 0;
  for (const [index, half] of halves.entries()) {
    if (half === '') continue;
    const groups = half.split(':');
    for (const [place, group] of groups.entries()) {
      const last = index === halves.length - 1 && place === groups.length - 1;
      if (last && isV4(group)) count += 2;
      else if (/^[0-9a-fA-F]{1,4}$/.test(group)) count += 1;
      else return false;
    }
  }
  return halves.length === 2 ? count < 8 : count === 8;
}

export function isAddress(text: string): boolean {
  return isV4(text) || isV6(text);
}

/** Every address in `text`, with its place. */
export function addressesIn(text: string): Found[] {
  const found: Found[] = [];
  for (const match of text.matchAll(CANDIDATE)) {
    const value = match[0].replace(/\.$/, '');
    if (isAddress(value)) found.push({ value, start: match.index });
  }
  return found;
}

export type Kind = 'public' | 'own' | 'example';

/** Whether an address is of the user's own network, of a manual, or of the internet. */
export function kindOf(address: string): Kind {
  if (isV4(address)) {
    const [a, b, c] = address.split('.').map(Number);
    const block = `${a}.${b}.${c}`;
    if (block === '192.0.2' || block === '198.51.100' || block === '203.0.113') return 'example';
    const own =
      a === 10 || a === 127 || a === 0 || a! >= 224 || (a === 192 && b === 168) || (a === 169 && b === 254) ||
      (a === 172 && b! >= 16 && b! <= 31) || (a === 100 && b! >= 64 && b! <= 127);
    return own ? 'own' : 'public';
  }
  const low = address.toLowerCase();
  if (/^2001:0?db8:/.test(low)) return 'example';
  return low === '::' || low === '::1' || /^(f[cd]|fe[89ab]|ff)/.test(low) ? 'own' : 'public';
}
