// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Small helpers of the pages. Everything becomes text; no answer is ever read as HTML.

import texts from './messages.json' with { type: 'json' };

export type Text = keyof typeof texts;

export function t(key: Text, values: Record<string, string> = {}): string {
  return texts[key].replace(/\{(\w+)\}/g, (whole, name: string) => values[name] ?? whole);
}

export function make(tag: string, text = '', kind = ''): HTMLElement {
  const made = document.createElement(tag);
  made.textContent = text;
  if (kind) made.className = kind;
  return made;
}

export function button(text: string, act: () => unknown, kind = ''): HTMLElement {
  const made = make('button', text, kind);
  (made as HTMLButtonElement).type = 'button';
  made.addEventListener('click', () => void act());
  return made;
}

export function byId<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

/** The texts of the page itself, named in `data-text`. */
export function fill(): void {
  for (const part of document.querySelectorAll<HTMLElement>('[data-text]')) part.textContent = t(part.dataset['text'] as Text);
}

export const keep = {
  token: async (): Promise<string> => String((await chrome.storage.local.get('token'))['token'] ?? ''),
  forget: (): Promise<void> => chrome.storage.local.remove('token'),
};

export const GUIDE = 'https://github.com/UtshaBasak/Prohori/blob/main/docs/EXTENSIONS.md#browsers';
