// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// What Firefox would refuse or warn about, read from the built extension (`npm run build` first).
// Mozilla's own checker runs when the extension is handed in there; its npm package brings parts
// with known weaknesses that have no working repair, so it is not installed here (ADR-0207).
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const HOME = new URL('../../dist/firefox/', import.meta.url);
const read = (name: string) => readFileSync(new URL(name, HOME), 'utf8');
const files = readdirSync(HOME, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => entry.name);
const manifest = JSON.parse(read('manifest.json'));

test('the manifest holds only what Firefox knows', () => {
  assert.deepEqual(Object.keys(manifest).sort(), [
    'action', 'background', 'browser_specific_settings', 'content_security_policy', 'default_locale',
    'description', 'homepage_url', 'host_permissions', 'icons', 'incognito', 'manifest_version', 'name',
    'permissions', 'version',
  ]);
  assert.equal(manifest.manifest_version, 3);
  assert.match(manifest.version, /^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){0,3}$/);
  assert.deepEqual(manifest.background, { scripts: ['background.js'], type: 'module' }); // no service worker in Firefox
  assert.ok(['spanning', 'not_allowed'].includes(manifest.incognito)); // "split" is Chrome's
  const { gecko } = manifest.browser_specific_settings;
  assert.match(gecko.id, /^[a-z0-9-._]+@[a-z0-9-._]+$/i);
  assert.ok(Number.parseInt(gecko.strict_min_version, 10) >= 142); // since then it knows the next line
  assert.deepEqual(gecko.data_collection_permissions, { required: ['none'] });
});

test('every file the manifest and the pages name is there', () => {
  const named = [
    ...manifest.background.scripts, manifest.action.default_popup,
    ...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon),
  ] as string[];
  for (const page of files.filter((name) => name.endsWith('.html')))
    for (const [, target] of read(page).matchAll(/<(?:script|link|img)\b[^>]*?\b(?:src|href)="([^"]+)"/g)) named.push(target!);
  assert.ok(named.length > 8);
  for (const name of named) assert.ok(existsSync(new URL(name, HOME)), name);
});

test('each picture has the size it is said to have', () => {
  for (const [size, name] of Object.entries({ ...manifest.icons, ...manifest.action.default_icon })) {
    const bytes = readFileSync(new URL(String(name), HOME));
    assert.equal(bytes.toString('latin1', 1, 4), 'PNG');
    assert.deepEqual([bytes.readUInt32BE(16), bytes.readUInt32BE(20)], [Number(size), Number(size)], String(name));
  }
});

test('each language has the words of the manifest', () => {
  const wanted = [...JSON.stringify(manifest).matchAll(/__MSG_(\w+)__/g)].map((found) => found[1]!);
  const languages = readdirSync(new URL('_locales/', HOME));
  assert.ok(wanted.length > 0 && languages.includes(manifest.default_locale));
  for (const language of languages) {
    const words = JSON.parse(read(`_locales/${language}/messages.json`));
    for (const key of wanted) assert.ok(words[key]?.message, `${language}: ${key}`);
  }
});

test('nothing runs that is not in the package', () => {
  for (const page of files.filter((name) => name.endsWith('.html'))) {
    const html = read(page);
    assert.doesNotMatch(html, /<script\b(?![^>]*\bsrc=)/i, `${page}: script in the page`);
    assert.doesNotMatch(html, /\s(?:on[a-z]+|style)\s*=|javascript:|<(?:iframe|object|embed|base)\b/i, page);
    assert.doesNotMatch(html, /<(?:script|link|img)\b[^>]*?\b(?:src|href)="(?:[a-z]+:|\/\/)/i, `${page}: from elsewhere`);
  }
  for (const name of files.filter((file) => file.endsWith('.js')))
    assert.doesNotMatch(
      read(name),
      /\beval\s*\(|\bnew Function\b|\bFunction\s*\(|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\bimport\s*\(|importScripts|set(?:Timeout|Interval)\s*\(\s*["'`]/,
      name,
    );
  assert.deepEqual([...new Set(files.map((name) => name.split('.').at(-1)))].sort(), ['LICENSE', 'css', 'html', 'js', 'json', 'png']);
});
