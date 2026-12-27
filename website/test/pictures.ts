// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Takes the website's pictures of the app, on a made-up PC. By hand, when the app looks different:
//   uv run --all-extras python scripts/app_on_a_made_up_pc.py      (prints a link)
//   cd website/test && node pictures.ts LINK

import { chromium } from '@playwright/test';

const link = process.argv[2];
if (!link) throw new Error('The link of scripts/app_on_a_made_up_pc.py is missing.');
const out = '../pages/assets/app';
const browser = await chromium.launch({ channel: 'chromium' });
for (const colorScheme of ['light', 'dark'] as const) {
  const context = await browser.newContext({ colorScheme, viewport: { width: 760, height: 680 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  const keep = async (name: string, height: number) => {
    await page.setViewportSize({ width: 760, height });
    await page.screenshot({ path: `${out}/${name}-${colorScheme}.webp`, type: 'webp', quality: 88, animations: 'disabled' });
  };
  await page.goto(link);
  await keep('home', 430);
  await page.goto(new URL('/tool/link', link).href);
  await page.locator('main input[type=text], main input:not([type])').first().fill('http://paypal.com.secure-login.example/confirm');
  await page.locator('main button[type=submit]').first().click();
  await page.waitForTimeout(6000);
  await page.goto(new URL('/tool/link', link).href);
  await keep('link', 424);
  await page.goto(new URL('/help', link).href);
  await keep('help', 620);
  await page.goto(new URL('/learn', link).href);
  await keep('learn', 470);
  await page.goto(new URL('/pc', link).href);
  await keep('pc', 524);
  await context.close();
}
await browser.close();
