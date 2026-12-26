// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Runs inside VS Code, with the real program `prohori` on the PATH.

import assert from 'node:assert/strict';
import * as vscode from 'vscode';

import type { Api } from '../../src/extension.ts';

const UNTIL = 60_000;

async function until<T>(what: string, look: () => T | undefined | false): Promise<T> {
  const end = Date.now() + UNTIL;
  for (;;) {
    const found = look();
    if (found) return found;
    if (Date.now() > end) throw new Error(`not in time: ${what}`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

async function hover(page: vscode.Uri, place: vscode.Position): Promise<string> {
  const found = await vscode.commands.executeCommand<vscode.Hover[]>('vscode.executeHoverProvider', page, place);
  const texts = found.flatMap((h) => h.contents.map((c) => (typeof c === 'string' ? c : c.value)));
  return texts.join('\n').replace(/&nbsp;/g, ' ');
}

export async function run(): Promise<void> {
  const extension = vscode.extensions.getExtension<Api>('utshabasak.prohori')!;
  const api = await extension.activate();
  assert.ok(await api.ready(), 'prohori is on the PATH');

  void vscode.commands.executeCommand('prohori.trySample');
  const found = await until('findings of the sample', () => (api.findings().length > 0 ? api.findings() : undefined));
  assert.equal(found[0]!.level, 'critical');
  assert.ok(found.every((f) => f.lines.length > 0), 'every finding has its lines');
  const document = await until('the sample is open', () => vscode.window.activeTextEditor?.document);
  const marks = await until('marks', () => {
    const all = vscode.languages.getDiagnostics(document.uri).filter((d) => d.source === 'Prohori');
    return all.length > 0 && all;
  });
  assert.match(marks.map((m) => m.message).join(), /Critical: Successful sign-in after many failures/);

  const line = marks[0]!.range.start.line;
  const place = new vscode.Position(line, document.lineAt(line).text.indexOf('203.0.113.7') + 2);
  assert.match(await hover(document.uri, place), /Likely malicious[^]*412 times[^]*What should I do/);

  const home = await vscode.workspace.openTextDocument({ language: 'log', content: 'from 10.0.0.5' });
  assert.match(await hover(home.uri, new vscode.Position(0, 7)), /own network/);

  await vscode.commands.executeCommand('prohori.explain', found[0]);
  const page = vscode.Uri.from({ scheme: 'prohori', path: '/Explained.md', query: found[0]!.id });
  assert.match((await vscode.workspace.openTextDocument(page)).getText(), /What to do now/);
  console.log('the extension works in VS Code');
}
