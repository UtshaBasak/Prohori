// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The first page: what this is, whether Prohori runs, and the code that connects.

import { button, byId, fill, keep, make, t } from './page.ts';
import { BASE, Prohori, TroubleError } from './prohori.ts';

const prohori = new Prohori(keep);
const running = byId('running');
const connect = byId('connect');
const said = byId('said');
const field = byId<HTMLInputElement>('code');
const COMMAND = 'prohori ui';
let state = '';

function away(): Node[] {
  const get = make('a', t('step.get')) as HTMLAnchorElement;
  Object.assign(get, { href: 'https://github.com/UtshaBasak/Prohori/blob/main/docs/APP.md', target: '_blank', rel: 'noreferrer' });
  const how = make('p', `${t('step.how')} `);
  how.append(get, '.');
  const copy = button(t('step.copy'), async () => {
    await navigator.clipboard.writeText(COMMAND);
    copy.textContent = t('step.copied');
  }, 'quiet');
  const line = make('p');
  line.append(make('code', COMMAND), ' ', copy);
  return [make('p', t('step.wait')), how, make('p', t('step.terminal'), 'muted'), line];
}

function ready(): Node[] {
  const go = button(t('done.do'), async () => {
    await chrome.storage.session.set({ asked: '203.0.113.7' });
    location.href = 'card.html';
  });
  const leave = button(t('leave'), async () => {
    said.textContent = (await prohori.leave()) ? t('left') : t('left.away');
    await look();
  }, 'quiet');
  return [make('p', t('done')), go, make('span', ' '), leave];
}

async function look(): Promise<void> {
  const now = await prohori.state();
  if (now === state) return; // nothing is drawn again under somebody's hands
  state = now;
  byId('sign').textContent = now === 'away' ? '…' : '✓';
  connect.hidden = now === 'away' || now === 'ready';
  running.replaceChildren(...(now === 'away' ? away() : now === 'ready' ? ready() : []));
}

/** Firefox leaves it to the person whether an extension may talk to an address. */
async function allowed(): Promise<boolean> {
  return chrome.permissions.request({ origins: ['http://127.0.0.1/*'] }).catch(() => true);
}

byId('form').addEventListener('submit', (event) => {
  event.preventDefault();
  const code = field.value.replace(/\s/g, '');
  if (!/^\d{6}$/.test(code)) {
    said.textContent = t('code.bad');
    return;
  }
  void (async () => {
    if (!(await allowed())) {
      said.textContent = t('allow');
      return;
    }
    try {
      await chrome.storage.local.set({ token: await prohori.pair(code) });
      said.textContent = '';
      field.value = '';
      await look();
    } catch (error) {
      const wrong = error instanceof TroubleError && error.trouble === 'failed';
      said.textContent = wrong ? t('code.wrong') : t('away');
    }
  })();
});
byId('open').addEventListener('click', () => void chrome.tabs.create({ url: `${BASE}/connect` }));

fill();
document.title = t('setup');
await look();
setInterval(() => void look(), 3000);
