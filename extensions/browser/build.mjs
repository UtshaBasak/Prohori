// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Makes dist/chrome and dist/firefox: one code, two manifests.

import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';

import { build } from 'esbuild';

const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
for (const browser of ['chrome', 'firefox']) {
  const out = `dist/${browser}`;
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync('static', out, { recursive: true });
  cpSync('LICENSE', `${out}/LICENSE`);
  const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
  manifest.version = version;
  if (browser === 'chrome') {
    manifest.background = { service_worker: 'background.js', type: 'module' };
    manifest.minimum_chrome_version = '127';
  } else {
    manifest.background = { scripts: ['background.js'], type: 'module' };
    manifest.browser_specific_settings = {
      gecko: { id: 'prohori@utshabasak.github.io', strict_min_version: '142.0', data_collection_permissions: { required: ['none'] } },
    };
  }
  writeFileSync(`${out}/manifest.json`, `${JSON.stringify(manifest, null, 2)}\n`);
  await build({
    entryPoints: ['src/background.ts', 'src/card.ts', 'src/setup.ts'],
    outdir: out,
    bundle: true,
    format: 'esm',
    target: ['chrome127', 'firefox142'],
    legalComments: 'inline',
  });
}
