// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The card: a question, the verdict, why, and what to do.

import { say, type Key } from '../../shared/messages.ts';
import { tell } from '../../shared/verdict.ts';
import { button, byId, fill, GUIDE, keep, make, t, type Text } from './page.ts';
import { Prohori, TroubleError } from './prohori.ts';
import { saysAnother, type Thing, thingOf } from './thing.ts';

const prohori = new Prohori(keep);
const answer = byId('answer');
const field = byId<HTMLInputElement>('thing');
let last = 0;

const SIGNS = { bad: '■', unclear: '▲', odd: '▲', fine: '✓', unknown: '?', own: '✓' } as const;

function show(sign: keyof typeof SIGNS, title: string, about: string, why: string[], todo: string): void {
  const head = make('h2', '', `verdict ${sign}`);
  const mark = make('span', SIGNS[sign], 'sign');
  mark.setAttribute('aria-hidden', 'true');
  head.append(mark, title);
  const list = why.map((line) => make('p', line));
  answer.replaceChildren(head, make('p', about, 'about'), ...list, make('h3', say('label.todo')), make('p', todo));
}

async function address(value: string, turn: number): Promise<void> {
  const [report, { online }, known] = await Promise.all([
    prohori.address(value),
    prohori.online(),
    // Without incidents the verdict is still worth something.
    prohori.incidents(value).catch(() => ({ total: 0, incidents: [] })),
  ]);
  if (turn !== last) return; // something else was asked meanwhile
  const told = tell(report, online);
  show(told.verdict, told.title, say('label.address', { address: told.address }), told.why, told.todo);
  const worst = known.incidents[0];
  if (!worst) return;
  const level = say(`level.${worst.severity}` as Key);
  answer.append(
    make('h3', t('incidents')),
    make('p', say('why.incidents', { count: known.total, level })),
    ...worst.what_happened.map((line) => make('p', line)),
    make('h3', say('label.todo')),
    ...worst.what_to_do.map((line) => make('p', line)),
  );
}

async function link(value: string, turn: number, marked: string): Promise<void> {
  const found = await prohori.link(value);
  if (turn !== last) return;
  const said = saysAnother(marked, found.host, found.site);
  const bad = found.findings.some((f) => f.level === 'critical' || f.level === 'high');
  const kind = bad ? 'bad' : found.serious || said ? 'odd' : 'fine';
  const why = found.host ? [t('link.goes', { host: found.host })] : [];
  if (said) why.push(t('link.differs', { said, host: found.host }));
  why.push(...found.findings.map((f) => `${f.reason.charAt(0).toUpperCase()}${f.reason.slice(1)}.`));
  if (kind === 'fine') why.push(t('link.fine.why'));
  show(kind, t(`link.${kind}`), value.length > 200 ? `${value.slice(0, 199)}…` : value, why, t(`todo.link.${kind}` as Text));
}

function trouble(error: unknown, again: () => unknown): void {
  const kind = error instanceof TroubleError ? error.trouble : 'failed';
  if (kind === 'stranger') {
    const go = button(t('stranger.do'), () => chrome.tabs.create({ url: chrome.runtime.getURL('setup.html') }));
    answer.replaceChildren(make('p', t('stranger')), go);
    return;
  }
  const why = error instanceof Error ? error.message : '';
  const help = make('a', t('help')) as HTMLAnchorElement;
  Object.assign(help, { href: GUIDE, target: '_blank', rel: 'noreferrer' });
  const said = kind === 'away' ? [make('p', t('away')), make('p', t('away.do'))] : [make('p', t('failed', { why }))];
  answer.replaceChildren(...said, button(t('again'), again), make('span', ' '), help);
}

async function check(text: string, marked = ''): Promise<void> {
  const turn = ++last;
  const thing: Thing | undefined = thingOf(text);
  if (!thing) {
    answer.replaceChildren(make('p', t('neither')));
    return;
  }
  answer.replaceChildren(make('p', t('asking')));
  try {
    await (thing.kind === 'address' ? address(thing.value, turn) : link(thing.value, turn, marked));
  } catch (error) {
    if (turn === last) trouble(error, () => check(text, marked));
  }
}

fill();
byId('form').addEventListener('submit', (event) => {
  event.preventDefault();
  void check(field.value);
});
const { asked, marked } = await chrome.storage.session.get(['asked', 'marked']);
if (typeof asked === 'string' && asked) {
  await chrome.storage.session.remove(['asked', 'marked']);
  field.value = asked.slice(0, 16_000);
  await check(asked, typeof marked === 'string' ? marked : '');
} else {
  field.focus();
}
