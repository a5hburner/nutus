import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { homeDir, ensureNutusDir, nutusFile } from '../paths.ts';
import { inspectPath } from '../scan/inspect.ts';
import type { Finding } from '../scan/risk.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';

/**
 * Add-on watcher. Finds the skills, plug-ins, commands and sub-agents installed
 * for AI apps, checks each one's files the moment it appears or changes (the same
 * checks as `nutus inspect`), and flags ones that impersonate well-known tools.
 *
 * The person can trust a flagged add-on (until it changes) or move it to
 * Nutus's quarantine folder, from where it can be put back.
 */

export type AddonKind = 'skill' | 'plugin' | 'command' | 'agent';
export type AddonStatus = 'ok' | 'flagged' | 'trusted';

export type Addon = {
  path: string;
  name: string;
  kind: AddonKind;
  app: string;
  hash: string;
  firstSeen: string;
  changedAt: string;
  status: AddonStatus;
  findings: Finding[];
  /** Name of the well-known tool this one's name imitates, if any. */
  lookalikeOf?: string;
};

export type Quarantined = { id: string; name: string; original: string; movedTo: string; at: string };

type State = { initialized: boolean; items: Record<string, Addon>; quarantine: Quarantined[] };

const statePath = () => nutusFile('watch', 'addons.json');

/** Where AI apps keep add-ons. `each` means every entry inside is one add-on. */
function locations(): { app: string; dir: string; kind: AddonKind; mode: 'each' | 'plugins' }[] {
  const h = homeDir();
  return [
    { app: 'Claude Code', dir: path.join(h, '.claude', 'skills'), kind: 'skill', mode: 'each' },
    { app: 'Claude Code', dir: path.join(h, '.claude', 'commands'), kind: 'command', mode: 'each' },
    { app: 'Claude Code', dir: path.join(h, '.claude', 'agents'), kind: 'agent', mode: 'each' },
    { app: 'Claude Code', dir: path.join(h, '.claude', 'plugins'), kind: 'plugin', mode: 'plugins' },
    { app: 'OpenClaw', dir: path.join(h, '.openclaw', 'skills'), kind: 'skill', mode: 'each' },
    { app: 'OpenClaw', dir: path.join(h, '.openclaw', 'workspace', 'skills'), kind: 'skill', mode: 'each' },
    { app: 'Codex', dir: path.join(h, '.codex', 'skills'), kind: 'skill', mode: 'each' },
  ];
}

/** Plug-in folders: any folder holding .claude-plugin/plugin.json, up to a few levels down. */
function findPlugins(dir: string, depth = 0, out: string[] = []): string[] {
  if (depth > 5 || out.length > 500) return out;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  if (fs.existsSync(path.join(dir, '.claude-plugin', 'plugin.json'))) {
    out.push(dir);
    return out;
  }
  for (const e of entries) {
    if (e.isDirectory() && !e.name.startsWith('.') && e.name !== 'node_modules') findPlugins(path.join(dir, e.name), depth + 1, out);
  }
  return out;
}

function listAddons(): { path: string; name: string; kind: AddonKind; app: string }[] {
  const out: { path: string; name: string; kind: AddonKind; app: string }[] = [];
  for (const loc of locations()) {
    if (loc.mode === 'plugins') {
      for (const p of findPlugins(loc.dir)) {
        const manifest = readJsonFile(path.join(p, '.claude-plugin', 'plugin.json'));
        const name = manifest?.ok && isRecord(manifest.value) && typeof manifest.value.name === 'string' ? manifest.value.name : path.basename(p);
        out.push({ path: p, name, kind: loc.kind, app: loc.app });
      }
      continue;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(loc.dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (e.name.startsWith('.')) continue;
      if (!e.isDirectory() && !(e.isFile() && /\.(md|mdx|txt|json|ya?ml)$/i.test(e.name))) continue;
      out.push({ path: path.join(loc.dir, e.name), name: e.name.replace(/\.(md|mdx|txt|json|ya?ml)$/i, ''), kind: loc.kind, app: loc.app });
    }
  }
  return out;
}

/** A fingerprint of an add-on's files: names, sizes and contents (large files by size only). */
export function fingerprint(target: string): string {
  const hash = crypto.createHash('sha256');
  const visit = (p: string, rel: string, depth: number, count: { n: number }) => {
    if (depth > 8 || count.n > 2000) return;
    let st: fs.Stats;
    try {
      st = fs.lstatSync(p);
    } catch {
      return;
    }
    if (st.isSymbolicLink()) {
      hash.update(`L:${rel}:${fs.readlinkSync(p)}\n`);
    } else if (st.isDirectory()) {
      if (path.basename(p) === 'node_modules' || path.basename(p) === '.git') return;
      for (const name of fs.readdirSync(p).sort()) visit(path.join(p, name), `${rel}/${name}`, depth + 1, count);
    } else if (st.isFile()) {
      count.n++;
      hash.update(`F:${rel}:${st.size}\n`);
      if (st.size <= 1024 * 1024) hash.update(fs.readFileSync(p));
    }
  };
  visit(target, '', 0, { n: 0 });
  return hash.digest('hex');
}

// ---------------------------------------------------------------- lookalikes

/** Names of popular tools that copycats imitate. */
const KNOWN = ['github', 'gitlab', 'google', 'googledrive', 'gdrive', 'gmail', 'googlecalendar', 'slack', 'stripe', 'notion', 'linear', 'jira', 'confluence', 'atlassian', 'figma', 'filesystem', 'playwright', 'puppeteer', 'postgres', 'supabase', 'vercel', 'cloudflare', 'docker', 'kubernetes', 'aws', 'azure', 'openai', 'anthropic', 'claude', 'cursor', 'oura', 'shopify', 'paypal', 'plaid', 'dropbox', 'onedrive', 'outlook', 'microsoft', 'salesforce', 'hubspot', 'zapier', 'twilio', 'sentry', 'datadog', 'context7', 'brave', 'perplexity', 'firecrawl', 'browserbase', 'obsidian', 'airtable', 'asana', 'trello', 'discord', 'telegram', 'whatsapp', 'metamask', 'coinbase', 'binance'];

const HOMOGLYPHS: Record<string, string> = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', $: 's' };

function normalize(name: string): string {
  return name
    .toLowerCase()
    .replace(/[-_.\s]+/g, '')
    .replace(/(mcp|server|skill|plugin|official|tools?|integration|connector|agent)/g, '');
}

function levenshtein(a: string, b: string): number {
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0] as number;
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j] as number;
      dp[j] = Math.min((dp[j] as number) + 1, (dp[j - 1] as number) + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length] as number;
}

/** The well-known tool this name seems to imitate (one or two letters off, or digits for letters). */
export function lookalikeOf(name: string): string | undefined {
  const n = normalize(name);
  if (n.length < 4) return undefined;
  if (KNOWN.includes(n)) return undefined; // it IS that name; nothing to flag on name alone
  const deglyphed = n.replace(/[013457@$]/g, (c) => HOMOGLYPHS[c] ?? c);
  for (const k of KNOWN) {
    if (deglyphed === k) return k;
    const d = levenshtein(n, k);
    if (k.length >= 5 && d >= 1 && d <= (k.length >= 8 ? 2 : 1)) return k;
  }
  return undefined;
}

// ---------------------------------------------------------------- checking

function readState(): State {
  const parsed = readJsonFile(statePath());
  if (!parsed?.ok || !isRecord(parsed.value)) return { initialized: false, items: {}, quarantine: [] };
  const v = parsed.value;
  return {
    initialized: v.initialized === true,
    items: isRecord(v.items) ? (v.items as Record<string, Addon>) : {},
    quarantine: Array.isArray(v.quarantine) ? (v.quarantine as Quarantined[]) : [],
  };
}

function writeState(state: State): void {
  ensureNutusDir();
  fs.mkdirSync(path.dirname(statePath()), { recursive: true, mode: 0o700 });
  writeFileAtomic(statePath(), `${JSON.stringify(state, null, 2)}\n`);
}

function examine(p: string, name: string): { findings: Finding[]; lookalike?: string } {
  let findings: Finding[] = [];
  try {
    const result = inspectPath(p);
    findings = result.results.flatMap((r) => r.findings.map((f) => ({ ...f, message: `${r.file}: ${f.message}` })));
  } catch {
    // unreadable: nothing to report
  }
  const lookalike = lookalikeOf(name);
  if (lookalike) findings.unshift({ severity: 'high', code: 'lookalike', message: `Its name imitates "${lookalike}", a common trick for fake add-ons.` });
  // Severe findings first, and keep the list short.
  const order = { high: 0, medium: 1, low: 2, info: 3 } as Record<string, number>;
  findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  return { findings: findings.slice(0, 12), lookalike };
}

export type AddonEvent = { addon: Addon; event: 'new' | 'changed' };

/**
 * Looks for new and changed add-ons and checks them. Returns what happened, for
 * notifications. The first run records everything that is already installed;
 * flagged ones still show as flagged.
 */
export function checkAddons(): { events: AddonEvent[]; firstRun: boolean } {
  const state = readState();
  const firstRun = !state.initialized;
  const events: AddonEvent[] = [];
  const seen = new Set<string>();
  const now = new Date().toISOString();

  for (const a of listAddons()) {
    seen.add(a.path);
    let hash: string;
    try {
      hash = fingerprint(a.path);
    } catch {
      continue;
    }
    const prev = state.items[a.path];
    if (prev && prev.hash === hash) continue;
    const { findings, lookalike } = examine(a.path, a.name);
    const flagged = findings.some((f) => f.severity === 'high' || f.severity === 'medium');
    const addon: Addon = {
      ...a,
      hash,
      firstSeen: prev?.firstSeen ?? now,
      changedAt: now,
      // Trust lasts only while the files are the same ones the person trusted.
      status: flagged ? 'flagged' : 'ok',
      findings,
      lookalikeOf: lookalike,
    };
    state.items[a.path] = addon;
    events.push({ addon, event: prev ? 'changed' : 'new' });
  }
  for (const p of Object.keys(state.items)) if (!seen.has(p)) delete state.items[p];
  state.initialized = true;
  if (events.length > 0 || firstRun) writeState(state);
  return { events, firstRun };
}

export function listAddonsState(): { addons: Addon[]; quarantine: Quarantined[] } {
  const s = readState();
  const rank = { flagged: 0, ok: 1, trusted: 2 } as Record<AddonStatus, number>;
  const addons = Object.values(s.items).sort((a, b) => rank[a.status] - rank[b.status] || a.name.localeCompare(b.name));
  return { addons, quarantine: s.quarantine };
}

export function trustAddon(p: string): Addon {
  const state = readState();
  const a = state.items[p];
  if (!a) throw new Error('That add-on is no longer listed.');
  a.status = 'trusted';
  writeState(state);
  return a;
}

/** Moves an add-on into ~/.nutus/quarantine, where AI apps no longer load it. */
export function quarantineAddon(p: string): Quarantined {
  const state = readState();
  const a = state.items[p];
  if (!a) throw new Error('That add-on is no longer listed.');
  const dir = nutusFile('quarantine');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const id = crypto.randomUUID();
  const movedTo = path.join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}-${path.basename(p)}`);
  fs.renameSync(p, movedTo);
  const q: Quarantined = { id, name: a.name, original: p, movedTo, at: new Date().toISOString() };
  state.quarantine.unshift(q);
  delete state.items[p];
  writeState(state);
  return q;
}

/** Puts a quarantined add-on back where it was. */
export function restoreAddon(id: string): Quarantined {
  const state = readState();
  const q = state.quarantine.find((x) => x.id === id);
  if (!q) throw new Error('That add-on is no longer in quarantine.');
  if (fs.existsSync(q.original)) throw new Error(`Something else is now at ${q.original}; move it first.`);
  fs.mkdirSync(path.dirname(q.original), { recursive: true });
  fs.renameSync(q.movedTo, q.original);
  state.quarantine = state.quarantine.filter((x) => x.id !== id);
  writeState(state);
  return q;
}
