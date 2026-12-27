// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// What Prohori knows about an address, in everyday words: a verdict first, then why, then what to do.

import { kindOf } from './address.ts';
import { say } from './messages.ts';

export type Verdict = 'bad' | 'unclear' | 'fine' | 'unknown' | 'own';

/** The answer of `prohori enrich -f json` and of `/api/v1/enrich`, as far as it is used. */
export interface Report {
  indicator: { value: string; enrichment: { provider: string; data: Record<string, unknown> }[] };
  public: boolean;
}

export interface Told {
  address: string;
  verdict: Verdict;
  title: string;
  why: string[];
  todo: string;
}

/** From these on an address counts as bad; below, a single report can be a mistake. */
const BAD_SCORE = 50;
const BAD_SCANNERS = 3;

function largest(rows: Record<string, unknown>[], key: string): number | undefined {
  const numbers = rows.map((r) => r[key]).filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  return numbers.length ? Math.max(...numbers) : undefined;
}

function first(rows: Record<string, unknown>[], key: string): string {
  const found = rows.map((r) => r[key]).find((v): v is string => typeof v === 'string' && v !== '');
  return (found ?? '').slice(0, 120);
}

export function tell(report: Report, online: boolean): Told {
  const address = report.indicator.value;
  const kind = kindOf(address);
  if (kind === 'own') return make(address, 'own', [say('why.own')]);
  const rows = report.indicator.enrichment.map((e) => e.data);
  const score = largest(rows, 'abuse_score');
  const reports = largest(rows, 'reports');
  const scanners = largest(rows, 'malicious');
  const listed = first(rows, 'listed_in') || first(rows, 'list_category');
  const why: string[] = [];
  if (score !== undefined && reports) why.push(say('why.reports', { reports, score }));
  else if (score) why.push(say('why.score', { score }));
  if (scanners) why.push(say('why.scanners', { count: scanners }));
  if (listed) why.push(say('why.list', { name: listed }));
  const asked = score !== undefined || scanners !== undefined;
  if (asked && why.length === 0) why.push(say('why.clean'));
  let verdict: Verdict = asked ? 'fine' : 'unknown';
  if (score || scanners) verdict = 'unclear';
  if ((score ?? 0) >= BAD_SCORE || (scanners ?? 0) >= BAD_SCANNERS || listed) verdict = 'bad';
  if (rows.some((r) => r['is_tor'] === true)) {
    why.push(say('why.tor'));
    if (verdict === 'fine' || verdict === 'unknown') verdict = 'unclear';
  }
  const owner = first(rows, 'as_org');
  const country = first(rows, 'country');
  if (owner && country) why.push(say('why.place', { owner, country }));
  else if (owner) why.push(say('why.owner', { owner }));
  else if (country) why.push(say('why.country', { country }));
  if (kind === 'example') why.push(say('why.example'));
  else if (verdict === 'unknown') why.unshift(say(online ? 'why.nothing' : 'why.offline'));
  return make(address, verdict, why);
}

function make(address: string, verdict: Verdict, why: string[]): Told {
  return { address, verdict, title: say(`verdict.${verdict}`), why, todo: say(`todo.${verdict}`) };
}
