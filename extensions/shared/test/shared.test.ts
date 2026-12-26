// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { addressesIn, isAddress, kindOf } from '../address.ts';
import { say } from '../messages.ts';
import english from '../messages.en.json' with { type: 'json' };
import { type Report, tell } from '../verdict.ts';

function report(value: string, ...data: Record<string, unknown>[]): Report {
  return { indicator: { value, enrichment: data.map((d) => ({ provider: 'x', data: d })) }, public: true };
}

test('addresses are found where they stand, and nothing else', () => {
  const line = 'src:203.0.113.7:22 to [2001:db8::1] v1.2.3.4.5 999.1.1.1 at 12:30:45, ::1.';
  assert.deepEqual(addressesIn(line).map((f) => f.value), ['203.0.113.7', '2001:db8::1', '::1']);
  for (const { value, start } of addressesIn(line)) assert.equal(line.slice(start, start + value.length), value);
});

test('what is an address', () => {
  for (const good of ['0.0.0.0', '255.255.255.255', '::', '1::', 'fe80::1', '1:2:3:4:5:6:7:8', '::ffff:192.0.2.1'])
    assert.ok(isAddress(good), good);
  for (const bad of ['', '1.2.3', '256.1.1.1', ':::', '1::2::3', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '12345::', 'g::'])
    assert.ok(!isAddress(bad), bad);
});

test('a long line takes no long time', () => {
  const begun = performance.now();
  addressesIn(':'.repeat(50_000) + '1.'.repeat(50_000));
  assert.ok(performance.now() - begun < 2000);
});

test('own, example and public addresses', () => {
  for (const own of ['10.0.0.5', '192.168.1.1', '172.20.0.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '::1', 'fd00::1', 'fe80::1'])
    assert.equal(kindOf(own), 'own', own);
  for (const example of ['192.0.2.1', '198.51.100.9', '203.0.113.7', '2001:db8::1']) assert.equal(kindOf(example), 'example');
  for (const other of ['8.8.8.8', '172.32.0.1', '100.128.0.1', '2606:4700::1111']) assert.equal(kindOf(other), 'public');
});

test('the verdict comes first and says what to do', () => {
  const told = tell(report('203.0.113.7', { abuse_score: 97, reports: 412, malicious: 9, as_org: 'Example', country: 'NL' }), false);
  assert.equal(told.title, 'Likely malicious');
  assert.match(told.why[0]!, /412 times.*97 out of 100/);
  assert.match(told.why.join(' '), /Example in NL.*manuals/);
  assert.match(told.todo, /block it/);
});

test('the other verdicts', () => {
  const of = (value: string, ...data: Record<string, unknown>[]) => tell(report(value, ...data), false).verdict;
  assert.equal(of('8.8.8.8', { abuse_score: 0, reports: 3, malicious: 0 }), 'fine');
  assert.match(tell(report('8.8.8.8', { abuse_score: 0, reports: 3 }), false).why[0]!, /3 times/);
  assert.match(tell(report('8.8.8.8', { abuse_score: 0, reports: 0 }), false).why[0]!, /Nobody/);
  assert.equal(of('8.8.8.8', { abuse_score: 12, reports: 1 }), 'unclear');
  assert.equal(of('8.8.8.8', { abuse_score: 0, is_tor: true }), 'unclear');
  assert.equal(of('8.8.8.8', { listed_in: 'Feodo' }), 'bad');
  assert.equal(of('8.8.8.8', { country: 'US' }), 'unknown');
  assert.equal(of('10.0.0.5', { abuse_score: 100 }), 'own');
  assert.match(tell(report('8.8.8.8'), false).why[0]!, /offline/);
  assert.match(tell(report('8.8.8.8'), true).why[0]!, /no answer/);
});

test('odd data is no verdict', () => {
  const told = tell(report('8.8.8.8', { abuse_score: '97', malicious: null, as_org: 7, country: 'x'.repeat(999) }), true);
  assert.equal(told.verdict, 'unknown');
  assert.ok(told.why.every((w) => w.length < 300));
});

test('every text can be filled in', () => {
  assert.equal(say('label.address', { address: '{x}' }), 'Address {x}');
  assert.equal(say('label.address'), 'Address {address}');
  for (const text of Object.values(english)) assert.ok(!/abuse_score|API|CLI|JSON/.test(text), text);
});
