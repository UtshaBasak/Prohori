// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { findings, Lines, readIncidents, same } from '../../src/findings.ts';

const alert = (id: string, severity: string, event_ids: string[]) => ({
  id, detector_id: 'PRH-X-001', title: id, severity, event_ids, explanation: 'why', first_seen: '',
});

test('a line is known again whatever its spaces and the order of its keys', () => {
  assert.equal(same(' {"b": 1, "a": [1, {"d": "é", "c": null}]} '), same('{"a":[1,{"c":null,"d":"\\u00e9"}],"b":1}'));
  assert.notEqual(same('{"a": 1}'), same('{"a": "1"}'));
  assert.equal(same('{no json'), '{no json');
});

test('events lead to the lines of the log, equal ones in their order', () => {
  const lines = new Lines('one\r\ntwo\ntwo\n\nthree', ['a', 'b', 'c', 'z']);
  for (const [id, raw] of [['a', 'two'], ['x', 'one'], ['b', 'two'], ['c', 'other']]) lines.read(JSON.stringify({ id, raw }));
  lines.read('');
  assert.deepEqual(lines.of(['b', 'a', 'a', 'c', 'z']), [1, 2]);
});

test('the most serious finding comes first', () => {
  const text = JSON.stringify({
    id: 'INC-1', title: 'T', severity: 'high', recommended_actions: ['Do it.'],
    alerts: [alert('low', 'low', []), alert('odd', 'terrible', []), alert('worst', 'critical', ['a'])],
  });
  const lines = new Lines('x\ny', ['a']);
  lines.read('{"id":"a","raw":"y"}');
  const all = findings(readIncidents(`${text}\n\n`), lines);
  assert.deepEqual(all.map((f) => [f.id, f.level]), [['worst', 'critical'], ['odd', 'medium'], ['low', 'low']]);
  assert.deepEqual([all[0]!.lines, all[0]!.todo], [[1], ['Do it.']]);
});
