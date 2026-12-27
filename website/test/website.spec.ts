// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The built website in a real browser.

import { AxeBuilder } from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

const PAGES = ['', 'guide/', 'guide/install/', 'guide/first-day/', 'guide/what-it-says/', 'guide/attacked/', 'guide/words/', 'demo/', 'demo/explore/', 'reference/AS_INSTALLED/', 'python/'];

for (const colorScheme of ['light', 'dark'] as const) {
  for (const path of PAGES) {
    test(`/${path} can be used by everybody (${colorScheme})`, async ({ page }) => {
      const elsewhere: string[] = [];
      const problems: string[] = [];
      page.on('request', (r) => {
        if (!r.url().startsWith('http://127.0.0.1:8799/') && !/^(data|blob):/.test(r.url())) elsewhere.push(r.url());
      });
      page.on('console', (m) => {
        // A report in a frame runs nothing, on purpose.
        if (m.type() === 'error' && !m.text().includes('sandboxed')) problems.push(m.text());
      });
      await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await page.setViewportSize({ width: 360, height: 740 });
      await page.goto(path);
      if (path === 'demo/explore/') await expect(page.getByLabel('Incident')).toBeVisible();
      const found = await new AxeBuilder({ page }).exclude('iframe').analyze();
      const serious = found.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
      expect(serious.map((v) => `${v.id}: ${v.nodes.map((n) => n.html.slice(0, 140)).join(' | ')}`)).toEqual([]);
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(wide).toBeLessThanOrEqual(0);
      expect([elsewhere, problems]).toEqual([[], []]);
    });
  }
}

test('an incident can be explored, and a word can be searched', async ({ page }) => {
  await page.goto('demo/explore/');
  await expect(page.getByRole('heading', { name: 'What to do' })).toBeVisible();
  const first = await page.locator('#explore h2').innerText();
  await page.getByLabel('Incident').selectOption('1');
  await expect(page.locator('#explore h2')).not.toHaveText(first);
  expect(await page.locator('#explore ol li').count()).toBeGreaterThan(0);
  await page.goto('');
  await page.keyboard.press('/');
  await page.keyboard.type('ransomware');
  await expect(page.locator('.md-search-result__item').first()).toBeVisible();
});
