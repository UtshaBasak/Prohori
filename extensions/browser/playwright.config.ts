// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
import { defineConfig } from '@playwright/test';

export default defineConfig({ testDir: 'test/real', timeout: 90_000, workers: 1, retries: 0, reporter: 'list' });
