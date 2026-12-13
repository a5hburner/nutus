import fs from 'node:fs';
import { ensureNutusDir, nutusFile } from '../paths.ts';

export type ActivityEntry = {
  ts: string;
  source: 'gateway' | 'claude-code' | 'dashboard' | 'scan';
  server?: string;
  tool?: string;
  category?: string;
  /** What Nutus decided, or what happened (e.g. quarantined, warned). */
  outcome: 'allowed' | 'approved' | 'denied' | 'blocked' | 'timed-out' | 'no-approver' | 'quarantined' | 'warned' | 'changed' | 'info';
  reason?: string;
  args?: string;
};

const MAX_BYTES = 5 * 1024 * 1024;

export function activityPath(): string {
  return nutusFile('activity.jsonl');
}

/**
 * Appends one line. Each write is a single small append, which is atomic on local
 * filesystems, so the gateway processes and the daemon can share the file.
 * Logging must never break an agent's work, so errors are swallowed.
 */
export function logActivity(entry: Omit<ActivityEntry, 'ts'>): void {
  try {
    ensureNutusDir();
    const file = activityPath();
    try {
      if (fs.statSync(file).size > MAX_BYTES) fs.renameSync(file, `${file}.1`);
    } catch {
      // no file yet
    }
    fs.appendFileSync(file, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`, { mode: 0o600 });
  } catch {
    // ignore
  }
}

/** The newest `limit` entries, newest first. */
export function readActivity(limit = 100): ActivityEntry[] {
  let text: string;
  try {
    text = fs.readFileSync(activityPath(), 'utf8');
  } catch {
    return [];
  }
  const lines = text.split('\n').filter(Boolean).slice(-limit);
  const out: ActivityEntry[] = [];
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      out.push(JSON.parse(lines[i] as string) as ActivityEntry);
    } catch {
      // skip a torn line
    }
  }
  return out;
}

/** Every entry since a time, oldest first, including the rotated file. For audit exports. */
export function readActivitySince(sinceMs: number): ActivityEntry[] {
  const out: ActivityEntry[] = [];
  for (const file of [`${activityPath()}.1`, activityPath()]) {
    let text: string;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    for (const line of text.split('\n')) {
      if (!line) continue;
      try {
        const e = JSON.parse(line) as ActivityEntry;
        if (Date.parse(e.ts) >= sinceMs) out.push(e);
      } catch {
        // skip a torn line
      }
    }
  }
  return out;
}

const CSV_COLUMNS: (keyof ActivityEntry)[] = ['ts', 'source', 'server', 'tool', 'category', 'outcome', 'reason', 'args'];

/** RFC 4180 CSV. Cells that a spreadsheet would run as a formula are prefixed with ' to keep them as text. */
export function activityToCsv(entries: ActivityEntry[]): string {
  const cell = (v: unknown) => {
    let s = v === undefined || v === null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const header = ['time', 'source', 'server', 'tool', 'kind', 'outcome', 'reason', 'arguments'].join(',');
  return [header, ...entries.map((e) => CSV_COLUMNS.map((c) => cell(e[c])).join(','))].join('\r\n') + '\r\n';
}
