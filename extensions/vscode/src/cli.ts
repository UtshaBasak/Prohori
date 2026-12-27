// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Finding the program `prohori`, and running it. No shell is involved, and the folder it runs in is
// the extension's own: a file such as .env in the user's project has no say.

import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { access } from 'node:fs/promises';
import { delimiter, isAbsolute, join } from 'node:path';

export type Variables = Record<string, string | undefined>;

export interface Places {
  platform: string;
  home: string;
  variables: Variables;
  /** What the user set; it comes first. */
  chosen?: string;
  /** Folders of the workspace, only if the user trusts it. */
  trusted?: string[];
}

/** Where the program may be, the likeliest first. Only whole paths: never the current folder. */
export function candidates({ platform, home, variables, chosen, trusted = [] }: Places): string[] {
  if (chosen) return isAbsolute(chosen) ? [chosen] : [];
  const windows = platform === 'win32';
  const name = windows ? 'prohori.exe' : 'prohori';
  const path = (variables['PATH'] ?? variables['Path'] ?? '').split(delimiter);
  const folders = path.map((p) => p.replace(/^"|"$/g, '')).filter((p) => isAbsolute(p));
  folders.push(join(home, '.local', 'bin'));
  if (windows) {
    const programs = variables['ProgramFiles'] ?? variables['PROGRAMFILES'] ?? 'C:\\Program Files';
    folders.push(join(programs, 'Prohori App'), join(home, 'scoop', 'shims'));
  }
  if (platform === 'darwin') {
    folders.push('/Applications/Prohori.app/Contents/MacOS', '/opt/homebrew/bin', '/usr/local/bin');
  }
  for (const folder of trusted) folders.push(join(folder, '.venv', windows ? 'Scripts' : 'bin'));
  return [...new Set(folders.map((folder) => join(folder, name)))];
}

export async function find(places: Places): Promise<string | undefined> {
  for (const file of candidates(places)) {
    try {
      await access(file, constants.X_OK);
      return file;
    } catch {
      // not there; the next one
    }
  }
  return undefined;
}

export interface Ran {
  code: number;
  out: string;
  error: string;
}

export class SlowError extends Error {}

export interface Run {
  folder: string;
  input?: string;
  seconds?: number;
  /** Each line of the answer, instead of keeping it: for large answers. */
  line?: (text: string) => void;
}

const MOST = 200 * 1024 * 1024;

/** Run `program` with `words`; rejects if it cannot be started or takes too long. */
export function run(program: string, words: string[], options: Run): Promise<Ran> {
  return new Promise((resolve, reject) => {
    const child = spawn(program, words, {
      cwd: options.folder,
      windowsHide: true,
      env: { ...process.env, NO_COLOR: '1', PYTHONUTF8: '1' },
    });
    let out = '';
    let error = '';
    let size = 0;
    const timer = setTimeout(() => {
      child.kill();
      reject(new SlowError());
    }, (options.seconds ?? 120) * 1000);
    child.stdout.setEncoding('utf8').on('data', (part: string) => {
      size += part.length;
      if (size > MOST) child.kill();
      out += part;
      if (!options.line) return;
      const lines = out.split('\n');
      out = lines.pop() ?? '';
      lines.forEach(options.line);
    });
    child.stderr.setEncoding('utf8').on('data', (part: string) => {
      error = (error + part).slice(-4000);
    });
    child.on('error', (problem) => {
      clearTimeout(timer);
      reject(problem);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (options.line && out) options.line(out);
      resolve({ code: code ?? 1, out: options.line ? '' : out, error });
    });
    child.stdin.on('error', () => undefined); // it ended before it read everything
    child.stdin.end(options.input ?? '');
  });
}

/** The command that installs Prohori, with the best tool there is. */
export function installer(has: (tool: string) => boolean): string | undefined {
  if (has('pipx')) return 'pipx install "prohori[endpoint,ui]"';
  if (has('uv')) return 'uv tool install "prohori[endpoint,ui]"';
  const python = ['python3', 'python'].find(has);
  return python && `${python} -m pip install --user "prohori[endpoint,ui]"`;
}
