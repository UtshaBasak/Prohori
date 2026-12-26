// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The extension in a real Chromium, and the real `prohori ui` on this computer.

import { type ChildProcess, spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { AxeBuilder } from '@axe-core/playwright';
import { type BrowserContext, chromium, expect, type Page, test } from '@playwright/test';

const home = mkdtempSync(join(tmpdir(), 'prohori-browser-'));
const env = { ...process.env, LOCALAPPDATA: home, XDG_CONFIG_HOME: home, XDG_CACHE_HOME: home, PYTHONUTF8: '1' };
let browser: BrowserContext;
let base = '';
let running: ChildProcess | undefined;

/** `prohori ui` with the incidents of the sample log; its link with the key. */
async function start(): Promise<string> {
  const demo = join(home, 'reports');
  const log = resolve('../../samples/logs/account-takeover.jsonl');
  const made = spawn('prohori', ['triage', log, '--out', demo], { env, stdio: 'ignore' });
  await new Promise((done) => made.on('close', done));
  running = spawn('prohori', ['ui', demo, '--no-open'], { env });
  return new Promise((done, fail) => {
    let said = '';
    const hear = (part: Buffer) => {
      said += part.toString();
      const link = /http:\/\/127\.0\.0\.1:8737\/open\?\S+/.exec(said);
      if (link) done(link[0]);
    };
    running!.stdout!.on('data', hear);
    running!.stderr!.on('data', hear);
    running!.on('close', () => fail(new Error(said)));
  });
}

async function good(page: Page): Promise<void> {
  const found = await new AxeBuilder({ page }).analyze();
  expect(found.violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
}

async function check(page: Page, what: string): Promise<void> {
  await page.getByLabel('Address or link').fill(what);
  await page.keyboard.press('Enter');
}

test.beforeAll(async () => {
  const extension = resolve('dist/chrome');
  browser = await chromium.launchPersistentContext(join(home, 'profile'), {
    channel: 'chromium',
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  const worker = browser.serviceWorkers()[0] ?? (await browser.waitForEvent('serviceworker'));
  base = worker.url().replace(/background\.js$/, '');
});

test.afterAll(async () => {
  await browser?.close();
  running?.kill();
});

test('from the first page to an answer', async () => {
  const setup = await browser.newPage();
  await setup.goto(`${base}setup.html`);
  await expect(setup.getByText('Waiting for Prohori')).toBeVisible();
  await good(setup);

  const card = await browser.newPage();
  await card.goto(`${base}card.html`);
  await check(card, '203.0.113.7');
  await expect(card.getByText('not connected to Prohori yet')).toBeVisible();

  const link = await start();
  await expect(setup.getByLabel('Six digits')).toBeVisible({ timeout: 15_000 }); // by itself
  await good(setup);
  await setup.getByLabel('Six digits').fill('000 000');
  await setup.keyboard.press('Enter');
  await expect(setup.getByText(/That code is wrong|Connected/)).toBeVisible();

  const prohori = await browser.newPage();
  await prohori.goto(link);
  await prohori.goto('http://127.0.0.1:8737/connect');
  await prohori.getByRole('button', { name: 'Show a code' }).click();
  const code = await prohori.locator('.code strong').innerText();
  await setup.getByLabel('Six digits').fill(code);
  await setup.getByRole('button', { name: 'Connect', exact: true }).click();
  await expect(setup.getByText('Connected. Try it')).toBeVisible();
  await good(setup);

  await setup.getByRole('button', { name: 'Check 203.0.113.7' }).click();
  await expect(setup.getByRole('heading', { name: 'Likely malicious' })).toBeVisible();
  await expect(setup.getByText('412 times')).toBeVisible();
  await expect(setup.getByText('In your logs')).toBeVisible();
  await good(setup);

  await check(card, 'https://paypa1.com/login');
  await expect(card.getByRole('heading', { name: 'Do not open it' })).toBeVisible();
  await expect(card.getByText('paypal.com')).toBeVisible();
  await good(card);
  await check(card, '192.168.1.20');
  await expect(card.getByRole('heading', { name: 'inside your own network' })).toBeVisible();
  await check(card, 'https://example.com');
  await expect(card.getByRole('heading', { name: 'Nothing odd found' })).toBeVisible();
  await good(card);
  await check(card, 'hello');
  await expect(card.getByText('neither an address nor a link')).toBeVisible();

  running!.kill();
  await new Promise((done) => running!.on('close', done));
  await check(card, '203.0.113.7');
  await expect(card.getByText('does not run on this computer')).toBeVisible();
  await good(card);
});

test('both pages in the dark and on a narrow screen', async () => {
  const page = await browser.newPage();
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.setViewportSize({ width: 320, height: 600 });
  for (const name of ['card.html', 'setup.html']) {
    await page.goto(base + name);
    await good(page);
    const wide = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(wide, name).toBe(false);
  }
});
