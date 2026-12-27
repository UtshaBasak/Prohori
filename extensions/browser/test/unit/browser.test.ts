// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

import { BASE, Prohori, TroubleError } from '../../src/prohori.ts';
import { clicked, saysAnother, thingOf } from '../../src/thing.ts';

const read = (name: string) => readFileSync(new URL(`../../${name}`, import.meta.url), 'utf8');

test('what somebody marked is an address, a link or nothing', () => {
  const cases: [string, string | undefined][] = [
    [' 203.0.113.7 ', 'address 203.0.113.7'],
    ['[2001:db8::1]', 'address 2001:db8::1'],
    ['Failed login from 203.0.113.7 port 22', 'address 203.0.113.7'],
    ['https://example.com/a?b=203.0.113.7', 'link https://example.com/a?b=203.0.113.7'],
    ['javascript:alert(1)', 'link javascript:alert(1)'],
    ['go to paypa1.com/login now', 'link https://paypa1.com/login'],
    ['example.com:8080/x', 'link https://example.com:8080/x'],
    ['paypal.com: sign in at https://paypa1-login.example/x', 'link https://paypa1-login.example/x'],
    ['Visit https://evil.example/login now', 'link https://evil.example/login'],
    ['Go to evil.example.', 'link https://evil.example'],
    ['(see "https://evil.example/a?b=1").', 'link https://evil.example/a?b=1'],
    ['hello world', undefined],
    ['', undefined],
    ['me@example.com', undefined],
  ];
  for (const [text, wanted] of cases) {
    const thing = thingOf(text);
    assert.equal(thing && `${thing.kind} ${thing.value}`, wanted, text);
  }
});

test('a link is judged by where it leads, not by its text', () => {
  const target = 'https://paypa1-login.example/x';
  assert.equal(clicked('www.paypal.com', target), target);
  assert.equal(clicked('click here', target), target);
  assert.equal(clicked('', target), target);
  assert.equal(clicked('203.0.113.7', 'https://example.com/wiki'), '203.0.113.7');
  assert.equal(clicked('www.paypal.com', undefined), 'www.paypal.com');
  const says = (marked: string) => saysAnother(marked, 'www.evil.example', 'evil.example');
  assert.equal(says('www.paypal.com'), 'www.paypal.com');
  assert.equal(says('https://paypal.com/login'), 'paypal.com');
  for (const honest of ['click here', 'evil.example', 'shop.evil.example/x', 'report.pdf', 'Node.js', '203.0.113.7', '']) {
    assert.equal(says(honest), undefined, honest);
  }
  assert.equal(saysAnother('www.paypal.com', '', ''), undefined);
});

function answering(status: number, body: unknown, token = 'secret') {
  const asked: { url: string; init: RequestInit }[] = [];
  let kept = token;
  const keep = { token: async () => kept, forget: async () => void (kept = '') };
  const prohori = new Prohori(keep, async (url, init) => {
    asked.push({ url: String(url), init: init! });
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
  });
  return { prohori, asked, kept: () => kept };
}

test('it is asked on this computer only, with the token in a header', async () => {
  const { prohori, asked } = answering(200, { host: 'x' });
  await prohori.link('https://example.com/?a=b');
  await prohori.address('2001:db8::1');
  assert.ok(asked.every(({ url }) => url.startsWith(`${BASE}/api/v1/`)));
  assert.equal(asked[0]!.url, `${BASE}/api/v1/link`); // the link itself stands in no address
  for (const { init } of asked) {
    assert.equal((init.headers as Record<string, string>)['Authorization'], 'Bearer secret');
    assert.deepEqual([init.credentials, init.redirect], ['omit', 'error']);
  }
});

test('a connection ends on both sides', async () => {
  const told = answering(200, { ended: true });
  assert.equal(await told.prohori.leave(), true);
  assert.equal(told.asked[0]!.url, `${BASE}/api/v1/leave`);
  assert.equal(told.asked[0]!.init.method, 'POST');
  assert.equal(told.kept(), '');
  assert.equal(await answering(401, { error: 'no' }).prohori.leave(), true); // it had ended before
  const away = answering(200, '<html>');
  assert.equal(await away.prohori.leave(), false);
  assert.equal(away.kept(), '');
});

test('each trouble has its name', async () => {
  const is = (trouble: string) => (error: unknown) => error instanceof TroubleError && error.trouble === trouble;
  const refused = answering(401, { error: 'no' });
  await assert.rejects(refused.prohori.link('x'), is('stranger'));
  assert.equal(refused.kept(), ''); // a token that ended is forgotten
  await assert.rejects(answering(200, {}, '').prohori.link('x'), is('stranger'));
  await assert.rejects(answering(503, { error: 'busy' }).prohori.link('x'), /busy/);
  await assert.rejects(answering(200, '<html>').prohori.link('x'), is('away'));
  await assert.rejects(answering(500, 'null').prohori.link('x'), is('failed'));
  const gone = new Prohori({ token: async () => 'x', forget: async () => undefined }, () => Promise.reject(new TypeError()));
  await assert.rejects(gone.link('x'), is('away'));
  assert.equal(await gone.state(), 'away');
  assert.equal(await answering(200, {}).prohori.state(), 'ready');
});

test('no more is asked for than the guide says', () => {
  const manifest = JSON.parse(read('manifest.json'));
  assert.deepEqual(manifest.permissions, ['activeTab', 'contextMenus', 'storage']);
  assert.deepEqual(manifest.host_permissions, ['http://127.0.0.1/*']);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.match(manifest.content_security_policy.extension_pages, /^default-src 'none'; script-src 'self';.*connect-src http:\/\/127\.0\.0\.1:8737;/);
});

test('no answer is ever read as HTML, and every text is used', () => {
  const code = readdirSync(new URL('../../src', import.meta.url)).filter((f) => f.endsWith('.ts')).map((f) => read(`src/${f}`)).join('\n');
  assert.ok(!/innerHTML|outerHTML|insertAdjacent|document\.write|eval\(/.test(code));
  const pages = read('static/card.html') + read('static/setup.html') + code;
  for (const key of Object.keys(JSON.parse(read('src/messages.json')))) {
    const made = /^(todo\.)?link\.(bad|odd|fine)$/.test(key);
    assert.ok(made || pages.includes(`'${key}'`) || pages.includes(`"${key}"`), key);
  }
});
