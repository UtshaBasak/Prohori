// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Starts a VS Code of its own and runs test/host/suite.ts in it.

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { runTests } from '@vscode/test-electron';
import { build } from 'esbuild';

const root = resolve(import.meta.dirname, '../..');
const suite = join(root, 'dist', 'suite.cjs');
await build({ entryPoints: [join(import.meta.dirname, 'suite.ts')], outfile: suite, bundle: true, platform: 'node', format: 'cjs', external: ['vscode'] });
const own = mkdtempSync(join(tmpdir(), 'prohori-vscode-'));
await runTests({
  // An installed one, if named; otherwise the newest is downloaded.
  ...(process.env['VSCODE_PATH'] ? { vscodeExecutablePath: process.env['VSCODE_PATH'] } : { version: 'stable' }),
  extensionDevelopmentPath: root,
  extensionTestsPath: suite,
  launchArgs: ['--disable-extensions', '--user-data-dir', own],
});
