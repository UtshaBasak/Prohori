// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The menu of the right mouse button, and the badge on the icon. It keeps nothing but the last question.

import { keep } from './page.ts';
import { Prohori } from './prohori.ts';
import { clicked, thingOf } from './thing.ts';

chrome.runtime.onInstalled.addListener(({ reason }) => {
  chrome.contextMenus.create({
    id: 'check',
    title: chrome.i18n.getMessage('menu'),
    contexts: ['selection', 'link'],
  });
  if (reason === 'install') void chrome.tabs.create({ url: chrome.runtime.getURL('setup.html') });
});

chrome.contextMenus.onClicked.addListener((click) => {
  const marked = click.selectionText?.trim() ?? '';
  const text = clicked(marked, click.linkUrl);
  const asked = chrome.storage.session.set({ asked: text, marked: text === marked ? '' : marked });
  // The browser opens the card only right after the click, so nothing is waited for before.
  void chrome.action.openPopup().catch(async () => {
    await asked;
    await chrome.tabs.create({ url: chrome.runtime.getURL('card.html') });
  });
  void badge(text);
});

async function badge(text: string): Promise<void> {
  const thing = thingOf(text);
  let serious = false;
  if (thing?.kind === 'link') {
    serious = await new Prohori(keep).link(thing.value).then((r) => r.serious, () => false);
  }
  await chrome.action.setBadgeBackgroundColor({ color: '#b42318' });
  await chrome.action.setBadgeText({ text: serious ? '!' : '' });
}
