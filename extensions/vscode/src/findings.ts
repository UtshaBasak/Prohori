// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// What `prohori incidents` says about a log, and the lines of the log it speaks of.

export type Level = 'low' | 'medium' | 'high' | 'critical';
export const LEVELS: Level[] = ['critical', 'high', 'medium', 'low'];

interface Alert {
  id: string;
  detector_id: string;
  title: string;
  severity: Level;
  event_ids: string[];
  explanation: string;
  first_seen: string;
}

interface Incident {
  id: string;
  title: string;
  severity: Level;
  alerts: Alert[];
  recommended_actions: string[];
}

export interface Finding {
  id: string;
  rule: string;
  title: string;
  level: Level;
  explanation: string;
  /** Lines of the log, counted from 0. */
  lines: number[];
  incident: string;
  todo: string[];
}

export function readIncidents(text: string): Incident[] {
  return text.split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l) as Incident);
}

/** The same JSON whatever its spaces and the order of its keys. */
function plain(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(plain).join()}]`;
  if (value && typeof value === 'object') {
    const pairs = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1));
    return `{${pairs.map(([k, v]) => `${JSON.stringify(k)}:${plain(v)}`).join()}}`;
  }
  return JSON.stringify(value);
}

export function same(line: string): string {
  const text = line.trim();
  if (!text.startsWith('{')) return text;
  try {
    return plain(JSON.parse(text));
  } catch {
    return text;
  }
}

/** For each wanted event the line of the log it was read from, as far as there is one. */
export class Lines {
  private readonly places = new Map<string, number[]>();
  private readonly found = new Map<string, number>();
  private readonly wanted: Set<string>;

  constructor(log: string, wanted: Iterable<string>) {
    this.wanted = new Set(wanted);
    if (this.wanted.size === 0) return;
    log.split(/\r?\n/).forEach((line, number) => {
      const key = same(line);
      if (!key) return;
      const before = this.places.get(key);
      if (before) before.push(number);
      else this.places.set(key, [number]);
    });
  }

  /** One line of `prohori parse -f json`. Equal lines of the log are used up in their order. */
  read(text: string): void {
    if (!text.trim()) return;
    const event = JSON.parse(text) as { id: string; raw: string };
    const places = this.places.get(same(event.raw ?? ''));
    const place = places && (places.length > 1 ? places.shift() : places[0]);
    if (place !== undefined && this.wanted.has(event.id)) this.found.set(event.id, place);
  }

  of(events: string[]): number[] {
    const lines = events.map((e) => this.found.get(e)).filter((l): l is number => l !== undefined);
    return [...new Set(lines)].sort((a, b) => a - b);
  }
}

export function findings(incidents: Incident[], lines: Lines): Finding[] {
  const all = incidents.flatMap((incident) =>
    incident.alerts.map((alert) => ({
      id: alert.id,
      rule: alert.detector_id,
      title: alert.title,
      level: LEVELS.includes(alert.severity) ? alert.severity : ('medium' as Level),
      explanation: alert.explanation,
      lines: lines.of(alert.event_ids),
      incident: incident.title,
      todo: incident.recommended_actions,
    })),
  );
  return all.sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || (a.lines[0] ?? 0) - (b.lines[0] ?? 0));
}
