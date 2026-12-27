// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The texts, from a file for each language, so that a translation is a file and not code.

import english from './messages.en.json' with { type: 'json' };

export type Key = keyof typeof english;

/** The text for `key`, with `{name}` filled in. */
export function say(key: Key, values: Record<string, string | number> = {}): string {
  return english[key].replace(/\{(\w+)\}/g, (whole, name: string) => String(values[name] ?? whole));
}
