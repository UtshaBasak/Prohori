// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Prohori in VS Code. It runs the program `prohori` on this PC and makes no network calls itself.

import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readdir } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, delimiter, join } from 'node:path';
import * as vscode from 'vscode';

import { addressesIn, isAddress, kindOf } from '../../shared/address.ts';
import { type Key, say } from '../../shared/messages.ts';
import { type Report, type Told, tell } from '../../shared/verdict.ts';
import { find, installer, run, SlowError } from './cli.ts';
import { type Finding, findings, type Level, LEVELS, Lines, readIncidents } from './findings.ts';
import texts from './messages.json' with { type: 'json' };

const GUIDE = 'https://github.com/UtshaBasak/Prohori/blob/main/docs/EXTENSIONS.md';
const LARGEST = 100 * 1024 * 1024;
const MOST_LINES = 200;
const SELECTOR: vscode.DocumentSelector = [{ language: 'log' }, { pattern: '**/*.{log,json,jsonl,txt,csv,xml}' }];

function t(key: keyof typeof texts, values: Record<string, string | number> = {}): string {
  return texts[key].replace(/\{(\w+)\}/g, (whole, name: string) => String(values[name] ?? whole));
}

function level(value: Level): string {
  return say(`level.${value}` as Key);
}

/** Text of a log or of an answer is shown as text, never as a link, a picture or a command. */
function add(page: vscode.MarkdownString, ...lines: string[]): vscode.MarkdownString {
  for (const line of lines) page.appendText(line).appendMarkdown('\n\n');
  return page;
}

export interface Api {
  findings(): Finding[];
  ready(): Promise<boolean>;
}

class Prohori implements vscode.TreeDataProvider<Finding>, vscode.HoverProvider, vscode.TextDocumentContentProvider {
  private program: string | undefined;
  private found: Finding[] = [];
  private checked: vscode.TextDocument | undefined;
  private readonly known = new Map<string, Told>();
  private readonly marks = vscode.languages.createDiagnosticCollection('prohori');
  private readonly bar = vscode.window.createStatusBarItem('prohori.state', vscode.StatusBarAlignment.Right);
  private readonly changed = new vscode.EventEmitter<void>();
  private readonly rewritten = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChangeTreeData = this.changed.event;
  readonly onDidChange = this.rewritten.event;

  constructor(private readonly context: vscode.ExtensionContext) {
    this.bar.name = 'Prohori';
    context.subscriptions.push(this.marks, this.bar, this.changed, this.rewritten);
  }

  private get online(): boolean {
    return vscode.workspace.getConfiguration('prohori').get('online', false);
  }

  private get folder(): string {
    return this.context.globalStorageUri.fsPath;
  }

  // ------------------------------------------------------------------ is it there?

  async look(): Promise<boolean> {
    await mkdir(this.folder, { recursive: true });
    const folders = vscode.workspace.workspaceFolders ?? [];
    this.program = await find({
      platform: process.platform,
      home: homedir(),
      variables: process.env,
      chosen: vscode.workspace.getConfiguration('prohori').get('program', ''),
      trusted: vscode.workspace.isTrusted ? folders.filter((f) => f.uri.scheme === 'file').map((f) => f.uri.fsPath) : [],
    });
    const state = this.program ? (this.online ? 'online' : 'ready') : 'missing';
    this.bar.text = `$(${this.program ? 'shield' : 'warning'}) ${t(state)}`;
    this.bar.tooltip = t(`${state}.tip`);
    this.bar.accessibilityInformation = { label: `${t(state)}. ${t(`${state}.tip`)}` };
    this.bar.command = this.program ? 'prohori.start' : 'prohori.install';
    this.bar.show();
    this.known.clear();
    await vscode.commands.executeCommand('setContext', 'prohori.ready', this.program !== undefined);
    return this.program !== undefined;
  }

  private async needed(): Promise<string | undefined> {
    if (this.program ?? (await this.look())) return this.program;
    const chosen = await vscode.window.showWarningMessage(t('missing.say'), t('missing.do'));
    if (chosen) await this.install();
    return undefined;
  }

  async install(): Promise<void> {
    const folders = (process.env['PATH'] ?? '').split(delimiter).filter(Boolean);
    const endings = process.platform === 'win32' ? ['.exe', '.cmd', '.bat'] : [''];
    // What Windows puts there under the name python only opens its shop.
    const real = folders.filter((f) => !/\\WindowsApps\\?$/i.test(f));
    const command = installer((tool) => real.some((f) => endings.some((e) => existsSync(join(f, tool + e)))));
    if (!command) {
      const open = await vscode.window.showWarningMessage(t('install.none'), t('install.page'));
      if (open) await vscode.env.openExternal(vscode.Uri.parse(`${GUIDE}#get-prohori`));
      return;
    }
    const ask = { modal: true, detail: t('install.ask', { command }) };
    if (!(await vscode.window.showInformationMessage(t('missing.say'), ask, t('install.do')))) return;
    const terminal = vscode.window.createTerminal({ name: 'Prohori', cwd: homedir() });
    terminal.show();
    terminal.sendText(command);
    if (await vscode.window.showInformationMessage(t('install.wait'), t('install.again'))) await this.look();
  }

  // ------------------------------------------------------------------ checking a log

  async check(chosen?: vscode.Uri): Promise<void> {
    const document = chosen ? await vscode.workspace.openTextDocument(chosen) : vscode.window.activeTextEditor?.document;
    if (!document) {
      if (await vscode.window.showInformationMessage(t('nolog'), t('nolog.do'))) await this.sample();
      return;
    }
    const program = await this.needed();
    if (!program) return;
    const name = basename(document.fileName);
    const text = document.getText();
    if (Buffer.byteLength(text) > LARGEST) {
      void vscode.window.showWarningMessage(t('large', { name }));
      return;
    }
    const where = { location: vscode.ProgressLocation.Notification, title: t('checking') };
    try {
      const good = await vscode.window.withProgress(where, () => this.read(program, document, text));
      if (!good) {
        const more = await vscode.window.showWarningMessage(t('unread', { name }), t('unread.do'));
        if (more) await vscode.env.openExternal(vscode.Uri.parse(`${GUIDE}#which-files-work`));
        return;
      }
    } catch (error) {
      await this.failed(error, () => this.check(document.uri));
      return;
    }
    const count = this.found.length;
    if (count === 0) {
      void vscode.window.showInformationMessage(t('none', { name }));
      return;
    }
    const what = t(count === 1 ? 'found.one' : 'found.many', { count, name });
    void vscode.window.showWarningMessage(what, t('found.do')).then((show) => {
      if (show) void vscode.commands.executeCommand('prohori.findings.focus');
    });
  }

  /** Whether it could be read as a log; what was found is shown then. */
  private async read(program: string, document: vscode.TextDocument, text: string): Promise<boolean> {
    // A saved file is read where it is, so that its name and date help to understand it.
    const saved = document.uri.scheme === 'file' && !document.isDirty;
    const words = ['-f', 'json', '--', saved ? document.uri.fsPath : '-'];
    const options = { folder: this.folder, ...(saved ? {} : { input: text }) };
    const incidents = await run(program, ['incidents', ...words], options);
    if (incidents.code !== 0 && incidents.code !== 3) {
      if (incidents.code === 1 || /detect the log format/.test(incidents.error.replace(/\s+/g, ' '))) return false;
      throw new Error(incidents.error.trim().split('\n').pop() ?? '');
    }
    const all = readIncidents(incidents.out);
    const lines = new Lines(text, all.flatMap((i) => i.alerts.flatMap((a) => a.event_ids)));
    if (all.length) await run(program, ['parse', ...words], { ...options, line: (l) => lines.read(l) });
    this.found = findings(all, lines);
    this.checked = document;
    this.marks.clear();
    this.marks.set(document.uri, this.found.flatMap((f) => this.marksOf(document, f)));
    await vscode.commands.executeCommand('setContext', 'prohori.found', this.found.length > 0);
    this.changed.fire();
    return true;
  }

  private marksOf(document: vscode.TextDocument, finding: Finding): vscode.Diagnostic[] {
    const strong = finding.level === 'critical' || finding.level === 'high';
    const kind = strong ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
    return finding.lines.filter((l) => l < document.lineCount).slice(0, MOST_LINES).map((line) => {
      const mark = new vscode.Diagnostic(document.lineAt(line).range, `${level(finding.level)}: ${finding.title}`, kind);
      mark.source = 'Prohori';
      mark.code = finding.rule;
      return mark;
    });
  }

  private async failed(error: unknown, again: () => Promise<void>): Promise<void> {
    const why = error instanceof Error ? error.message.slice(0, 300) : '';
    const text = error instanceof SlowError ? t('slow') : t('failed', { why });
    this.program = undefined; // it may have been taken away: look again
    if (await vscode.window.showErrorMessage(text, t('failed.do'))) await again();
  }

  async sample(): Promise<void> {
    const file = vscode.Uri.joinPath(this.context.extensionUri, 'samples', 'break-in.jsonl');
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(file));
    await this.check(file);
    await vscode.commands.executeCommand('prohori.findings.focus');
  }

  async report(): Promise<void> {
    const document = this.checked;
    const program = await this.needed();
    if (!program) return;
    if (!document || !this.found.length) {
      void vscode.window.showInformationMessage(t('report.none'));
      return;
    }
    const folder = join(this.folder, 'reports', randomUUID());
    try {
      await mkdir(folder, { recursive: true });
      const words = ['triage', '-o', folder, '-f', 'html', '--', '-'];
      const done = await run(program, words, { folder: this.folder, input: document.getText() });
      if (done.code !== 0 && done.code !== 3) throw new Error(done.error.trim().split('\n').pop());
    } catch (error) {
      await this.failed(error, () => this.report());
      return;
    }
    const files = (await readdir(folder)).filter((f) => f.endsWith('.html'));
    const file = files.length > 1 ? await vscode.window.showQuickPick(files, { title: t('report.pick') }) : files[0];
    if (file && (await vscode.window.showInformationMessage(t('report.done'), t('report.open'))))
      await vscode.env.openExternal(vscode.Uri.file(join(folder, file)));
  }

  // ------------------------------------------------------------------ the list

  getChildren(parent?: Finding): Finding[] {
    return parent ? [] : this.found;
  }

  getTreeItem(finding: Finding): vscode.TreeItem {
    const item = new vscode.TreeItem(`${level(finding.level)}: ${finding.title}`);
    const line = finding.lines.at(-1);
    item.id = finding.id;
    item.contextValue = 'finding';
    item.iconPath = new vscode.ThemeIcon(LEVELS.indexOf(finding.level) < 2 ? 'warning' : 'info');
    if (line !== undefined) item.description = t('line', { line: line + 1 });
    item.tooltip = finding.explanation;
    if (line !== undefined && this.checked) {
      const selection = new vscode.Range(line, 0, line, 0);
      item.command = { command: 'vscode.open', title: item.description as string, arguments: [this.checked.uri, { selection }] };
    }
    return item;
  }

  async explain(finding?: Finding): Promise<void> {
    if (!finding) return;
    const page = vscode.Uri.from({ scheme: 'prohori', path: '/Explained.md', query: finding.id });
    this.rewritten.fire(page);
    await vscode.commands.executeCommand('markdown.showPreview', page);
  }

  provideTextDocumentContent(page: vscode.Uri): string {
    const finding = this.found.find((f) => f.id === page.query);
    if (!finding) return '';
    const text = new vscode.MarkdownString();
    text.appendMarkdown('# ');
    add(text, `${level(finding.level)}: ${finding.title}`);
    text.appendMarkdown(`## ${say('label.found')}\n\n`);
    add(text, finding.explanation);
    if (finding.lines.length) add(text, finding.lines.slice(0, 20).map((l) => t('line', { line: l + 1 })).join(', '));
    text.appendMarkdown(`## ${t('steps')}\n\n`);
    for (const step of finding.todo) add(text.appendMarkdown('- '), step);
    add(text, t('honest'));
    return text.value;
  }

  // ------------------------------------------------------------------ addresses

  async ask(address: string): Promise<Told> {
    const known = this.known.get(address);
    if (known) return known;
    let report: Report = { indicator: { value: address, enrichment: [] }, public: false };
    const program = this.program ?? ((await this.look()) ? this.program : undefined);
    if (program && kindOf(address) !== 'own') {
      const words = ['enrich', '-f', 'json', ...(this.online ? [] : ['--offline']), '--', address];
      const done = await run(program, words, { folder: this.folder, seconds: 30 });
      if (done.code !== 0) throw new Error(done.error.trim().split('\n').pop());
      report = JSON.parse(done.out) as Report;
    }
    const told = tell(report, this.online);
    if (this.known.size > 500) this.known.clear();
    if (program) this.known.set(address, told);
    return told;
  }

  async provideHover(document: vscode.TextDocument, position: vscode.Position): Promise<vscode.Hover | undefined> {
    if (!vscode.workspace.getConfiguration('prohori').get('hover', true)) return undefined;
    const line = document.lineAt(position.line).text.slice(0, 20_000);
    const at = addressesIn(line).find((a) => a.start <= position.character && position.character <= a.start + a.value.length);
    if (!at) return undefined;
    const page = new vscode.MarkdownString();
    try {
      if (!this.program) add(page, t('missing.say'));
      else {
        const told = await this.ask(at.value);
        page.appendMarkdown('**');
        page.appendText(told.title).appendMarkdown('**\n\n');
        add(page, ...told.why).appendMarkdown(`**${say('label.todo')}**\n\n`);
        add(page, told.todo);
      }
    } catch (error) {
      add(page, t('failed', { why: error instanceof Error ? error.message : '' }));
    }
    return new vscode.Hover(page, new vscode.Range(position.line, at.start, position.line, at.start + at.value.length));
  }

  async address(): Promise<void> {
    if (!(await this.needed())) return;
    const validateInput = (text: string) => (isAddress(text.trim()) ? undefined : t('address.bad'));
    const typed = await vscode.window.showInputBox({ prompt: t('address.ask'), validateInput });
    if (!typed) return;
    try {
      const told = await this.ask(typed.trim());
      const detail = [...told.why, `${say('label.todo')} ${told.todo}`].join('\n\n');
      await vscode.window.showInformationMessage(`${told.address}: ${told.title}`, { modal: true, detail });
    } catch (error) {
      await this.failed(error, () => this.address());
    }
  }
}

export async function activate(context: vscode.ExtensionContext): Promise<Api> {
  const prohori = new Prohori(context);
  const start = () =>
    vscode.commands.executeCommand('workbench.action.openWalkthrough', `${context.extension.id}#start`, false);
  const commands: Record<string, (...given: never[]) => unknown> = {
    checkLog: (file?: vscode.Uri) => prohori.check(file),
    checkAddress: () => prohori.address(),
    trySample: () => prohori.sample(),
    report: () => prohori.report(),
    explain: (finding?: Finding) => prohori.explain(finding),
    install: () => prohori.install(),
    start,
  };
  for (const [name, act] of Object.entries(commands))
    context.subscriptions.push(vscode.commands.registerCommand(`prohori.${name}`, act));
  context.subscriptions.push(
    vscode.window.registerTreeDataProvider('prohori.findings', prohori),
    vscode.languages.registerHoverProvider(SELECTOR, prohori),
    vscode.workspace.registerTextDocumentContentProvider('prohori', prohori),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('prohori')) void prohori.look();
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => void prohori.look()),
  );
  await prohori.look();
  if (!context.globalState.get('welcomed')) {
    await context.globalState.update('welcomed', true);
    void start();
  }
  return { findings: () => prohori.getChildren(), ready: () => prohori.look() };
}
