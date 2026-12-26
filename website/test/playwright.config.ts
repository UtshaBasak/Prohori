// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  reporter: 'list',
  use: { channel: 'chromium', baseURL: 'http://127.0.0.1:8799/' },
  webServer: {
    command: 'python -m http.server 8799 --bind 127.0.0.1 --directory ../../build/website/site',
    url: 'http://127.0.0.1:8799/',
    stderr: 'ignore',
  },
});
