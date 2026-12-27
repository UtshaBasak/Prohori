// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Prohori on this computer: whether it runs, whether this browser is connected, and its answers.
// Every request of the extension goes to this one address.

import type { Report } from '../../shared/verdict.ts';

export const BASE = 'http://127.0.0.1:8737';

export type Trouble = 'away' | 'stranger' | 'failed';

/** `away`: nobody answers. `stranger`: Prohori answers, but this browser is not connected. */
export class TroubleError extends Error {
  readonly trouble: Trouble;

  constructor(trouble: Trouble, text = '') {
    super(text);
    this.trouble = trouble;
  }
}

export interface Incident {
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  what_happened: string[];
  what_to_do: string[];
}

export interface Incidents {
  total: number;
  incidents: Incident[];
}

export interface LinkReport {
  host: string;
  site: string;
  serious: boolean;
  findings: { level: string; kind: string; reason: string }[];
}

export interface Keep {
  token(): Promise<string>;
  forget(): Promise<void>;
}

export class Prohori {
  private readonly keep: Keep;
  private readonly ask: typeof fetch;

  constructor(keep: Keep, ask: typeof fetch = (...given) => fetch(...given)) {
    this.keep = keep;
    this.ask = ask;
  }

  private async send<T>(path: string, token: string, body?: object): Promise<T> {
    const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
    if (body) headers['Content-Type'] = 'application/json';
    let answer: Response;
    let found: unknown;
    try {
      answer = await this.ask(BASE + path, {
        method: body ? 'POST' : 'GET',
        headers,
        ...(body ? { body: JSON.stringify(body) } : {}),
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(30_000),
      });
      found = await answer.json();
    } catch {
      throw new TroubleError('away');
    }
    if (answer.ok) return found as T;
    const text = String((found as { error?: unknown } | null)?.error ?? '').slice(0, 300);
    throw new TroubleError(answer.status === 401 ? 'stranger' : 'failed', text);
  }

  private async asked<T>(path: string, body?: object): Promise<T> {
    const token = await this.keep.token();
    if (!token) throw new TroubleError('stranger');
    try {
      return await this.send<T>(path, token, body);
    } catch (error) {
      if (error instanceof TroubleError && error.trouble === 'stranger') await this.keep.forget();
      throw error;
    }
  }

  /** Whether Prohori runs and knows this browser. */
  async state(): Promise<'ready' | Trouble> {
    try {
      await this.send('/api/v1/status', await this.keep.token());
      return 'ready';
    } catch (error) {
      return error instanceof TroubleError ? error.trouble : 'failed';
    }
  }

  online(): Promise<{ online: boolean }> {
    return this.asked('/api/v1/status');
  }

  address(ip: string): Promise<Report> {
    return this.asked(`/api/v1/enrich/${encodeURIComponent(ip)}`);
  }

  incidents(ip: string): Promise<Incidents> {
    return this.asked(`/api/v1/incidents?ip=${encodeURIComponent(ip)}`);
  }

  link(url: string): Promise<LinkReport> {
    return this.asked('/api/v1/link', { url });
  }

  /** End the connection on Prohori's side, too; false if nobody answered. */
  async leave(): Promise<boolean> {
    const token = await this.keep.token();
    const told = await this.send('/api/v1/leave', token, {}).then(() => true, (error: unknown) => error instanceof TroubleError && error.trouble === 'stranger');
    await this.keep.forget();
    return told;
  }

  async pair(code: string): Promise<string> {
    return (await this.send<{ token: string }>('/api/v1/pair', '', { code })).token;
  }
}
