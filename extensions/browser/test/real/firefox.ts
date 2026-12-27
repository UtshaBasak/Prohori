// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The extension in a real Firefox, and the real `prohori ui` on this computer (`npm run build` first).
// Playwright cannot load an extension into Firefox, so this speaks to Mozilla's own geckodriver.

import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';

const DRIVER = 'http://127.0.0.1:4455';
const ID = 'prohori@utshabasak.github.io';
const UUID = '6f0f3c52-8f0e-4b0e-9d63-0f6f8f1a7c11'; // otherwise Firefox makes one up at each start
const ELEMENT = 'element-6066-11e4-a52e-4f735466cecf'; // how WebDriver names an element
const home = mkdtempSync(join(tmpdir(), 'prohori-firefox-'));
const env = { ...process.env, LOCALAPPDATA: home, XDG_CONFIG_HOME: home, XDG_CACHE_HOME: home, PYTHONUTF8: '1' };
const programs: ChildProcess[] = [];
let session = '';

async function ask(method: string, path: string, body?: object): Promise<any> {
  const answer = await fetch(`${DRIVER}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : null,
  });
  const { value } = await answer.json() as { value: any };
  if (!answer.ok) throw new Error(`${method} ${path}: ${value.error}: ${value.message}`);
  return value;
}

const go = (url: string) => ask('POST', `/session/${session}/url`, { url });

/** Try until it works, for up to 20 seconds. */
async function until<T>(what: string, look: () => Promise<T>): Promise<T> {
  let last: unknown;
  for (let i = 0; i < 80; i += 1) {
    try {
      return await look();
    } catch (error) {
      last = error;
      await wait(250);
    }
  }
  throw new Error(`${what} did not come: ${String(last)}\n${await text().catch(String)}`);
}

async function find(using: string, value: string): Promise<string> {
  const element = (await ask('POST', `/session/${session}/element`, { using, value }))[ELEMENT];
  assert.ok(await ask('GET', `/session/${session}/element/${element}/displayed`), `${value} is hidden`);
  return element;
}

async function text(): Promise<string> {
  const body = (await ask('POST', `/session/${session}/element`, { using: 'css selector', value: 'body' }))[ELEMENT];
  return ask('GET', `/session/${session}/element/${body}/text`);
}

async function click(using: string, value: string): Promise<void> {
  const element = await until(value, () => find(using, value));
  await ask('POST', `/session/${session}/element/${element}/click`, {});
}

async function type(css: string, words: string): Promise<void> {
  const element = await until(css, () => find('css selector', css));
  await ask('POST', `/session/${session}/element/${element}/clear`, {});
  await ask('POST', `/session/${session}/element/${element}/value`, { text: words });
}

const says = (words: string) => until(`"${words}"`, async () => assert.ok((await text()).includes(words)));

/** `prohori ui` with the incidents of the sample log; its link with the key. */
async function prohori(): Promise<string> {
  const demo = join(home, 'reports');
  const log = resolve('../../samples/logs/account-takeover.jsonl');
  await new Promise((done) => spawn('prohori', ['triage', log, '--out', demo], { env, stdio: 'ignore' }).on('close', done));
  const running = spawn('prohori', ['ui', demo, '--no-open'], { env });
  programs.push(running);
  return new Promise((done, fail) => {
    let said = '';
    const hear = (part: Buffer) => {
      said += part.toString();
      const link = /http:\/\/127\.0\.0\.1:8737\/open\?\S+/.exec(said);
      if (link) done(link[0]);
    };
    running.stdout.on('data', hear);
    running.stderr.on('data', hear);
    running.on('close', () => fail(new Error(said)));
  });
}

before(async () => {
  programs.push(spawn('geckodriver', ['--port', '4455', '--allow-system-access'], { stdio: 'ignore' }));
  await until('geckodriver', () => ask('GET', '/status'));
  const made = await ask('POST', '/session', {
    capabilities: {
      alwaysMatch: {
        browserName: 'firefox',
        'moz:firefoxOptions': {
          args: ['-headless'],
          ...(process.env['FIREFOX'] ? { binary: process.env['FIREFOX'] } : {}),
          prefs: { 'extensions.webextensions.uuids': JSON.stringify({ [ID]: UUID }) },
        },
      },
    },
  });
  session = made.sessionId;
  console.log(`Firefox ${made.capabilities.browserVersion}`);
  const found = await ask('POST', `/session/${session}/moz/addon/install`, { path: resolve('dist/firefox'), temporary: true });
  assert.equal(found, ID);
});

after(async () => {
  if (session) await ask('DELETE', `/session/${session}`).catch(() => undefined);
  for (const program of programs) program.kill();
});

test('from the first page to an answer', { timeout: 180_000 }, async () => {
  const setup = `moz-extension://${UUID}/setup.html`;
  await go(setup);
  await says('Waiting for Prohori');

  const link = await prohori();
  await until('the field for the code', () => find('css selector', '#code')); // by itself
  await go(link);
  await go('http://127.0.0.1:8737/connect');
  await click('xpath', '//button[normalize-space()="Show a code"]');
  const shown = await until('the code', () => find('css selector', '.code strong'));
  const code: string = await ask('GET', `/session/${session}/element/${shown}/text`);
  assert.match(code.replace(/\D/g, ''), /^\d{6}$/);

  await go(setup);
  await type('#code', code);
  await click('css selector', '#form button[type=submit]');
  await says('Connected. Try it');
  await click('xpath', '//button[contains(., "203.0.113.7")]');
  await says('Likely malicious');
  await says('412 times');

  await go(`moz-extension://${UUID}/card.html`);
  await type('input[type=text], input:not([type])', 'https://paypa1.com/login');
  await click('css selector', 'button[type=submit]');
  await says('Do not open it');

  await go(setup);
  await click('xpath', '//button[contains(., "End the connection")]');
  await says('The connection has ended');
  await go('http://127.0.0.1:8737/connect');
  assert.ok(!(await text()).includes('Extension in Firefox'));
});
