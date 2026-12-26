// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { delimiter, join, resolve } from 'node:path';
import { test } from 'node:test';

import { candidates, find, installer, run, SlowError } from '../../src/cli.ts';

const home = resolve('/home/me');
const folder = resolve('.');

test('only whole paths are looked at, the chosen one first', () => {
  const variables = { PATH: ['', '.', 'bin', join(home, 'tools')].join(delimiter) };
  const found = candidates({ platform: process.platform, home, variables });
  assert.equal(found[0], join(home, 'tools', process.platform === 'win32' ? 'prohori.exe' : 'prohori'));
  assert.ok(found.every((f) => resolve(f) === f));
  assert.deepEqual(candidates({ platform: 'linux', home, variables, chosen: 'prohori' }), []);
  assert.deepEqual(candidates({ platform: 'linux', home, variables, chosen: home }), [home]);
});

test('a folder of the workspace counts only when it is trusted', () => {
  const work = resolve('/work');
  const places = { platform: 'linux', home, variables: { PATH: '' } };
  assert.ok(!candidates(places).some((f) => f.startsWith(work)));
  assert.equal(candidates({ ...places, trusted: [work] }).at(-1), join(work, '.venv', 'bin', 'prohori'));
});

test('nothing is found where nothing is', async () => {
  assert.equal(await find({ platform: 'linux', home, variables: {} , chosen: join(home, 'none') }), undefined);
});

test('a program is run with its words and its input, without a shell', async () => {
  const script = 'process.stdin.pipe(process.stdout); console.log(process.argv[1]); process.exitCode = 3';
  const done = await run(process.execPath, ['-e', script, '$(x) "a" & b'], { folder, input: 'text\n' });
  assert.equal(done.code, 3);
  assert.deepEqual(done.out.trim().split('\n').sort(), ['$(x) "a" & b', 'text']);
  const lines: string[] = [];
  await run(process.execPath, ['-e', 'console.log("a\\nb"); process.stdout.write("c")'], { folder, line: (l) => lines.push(l) });
  assert.deepEqual(lines, ['a', 'b', 'c']);
});

test('one that hangs is ended, one that is not there is a mistake', async () => {
  await assert.rejects(run(process.execPath, ['-e', 'setInterval(() => {}, 1e3)'], { folder, seconds: 0.5 }), SlowError);
  await assert.rejects(run(join(home, 'none'), [], { folder }), /ENOENT/);
});

test('the best tool installs it', () => {
  assert.match(installer((x) => x === 'pipx' || x === 'uv')!, /^pipx/);
  assert.match(installer((x) => x === 'uv')!, /^uv tool/);
  assert.match(installer((x) => x === 'python')!, /^python -m pip install --user/);
  assert.equal(installer(() => false), undefined);
});

test('every text of the manifest is there, and no more is asked for than needed', () => {
  const read = (name: string) => readFileSync(new URL(`../../${name}`, import.meta.url), 'utf8');
  const manifest = read('package.json');
  const texts = JSON.parse(read('package.nls.json')) as Record<string, string>;
  const used = [...manifest.matchAll(/"%([\w.]+)%"/g)].map((m) => m[1]!);
  assert.deepEqual([...new Set(used)].sort(), Object.keys(texts).sort());
  const settings = JSON.parse(manifest).contributes.configuration.properties;
  // A folder somebody sends must not be able to go online or to choose the program.
  assert.equal(settings['prohori.online'].default, false);
  assert.equal(settings['prohori.online'].scope, 'machine');
  assert.equal(settings['prohori.program'].scope, 'machine');
  assert.ok(!/fetch\(|node:https?|node:net/.test(read('src/extension.ts') + read('src/cli.ts')));
});
