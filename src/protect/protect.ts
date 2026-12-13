import { acceptCurrentConfig } from '../watch/configs.ts';
import fs from 'node:fs';
import path from 'node:path';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { knownClientConfigs, scanClient, type ServerEntry } from '../scan/clients.ts';
import { unwrapLaunch, wrapLaunch, type Launch } from '../gateway/wrapping.ts';
import { isRecord, readJsonFile, redactArgs, writeFileAtomic } from '../util.ts';
import { registerRemoteServer, resolveLocalUrl } from '../gateway/httpGateway.ts';

/**
 * Rewrites AI apps' tool-server settings so each local server starts through
 * `nutus wrap`. Plans first (nothing written), backs up every file before
 * changing it, writes atomically, and can be undone with `unprotect`.
 */

export type Change = {
  client: string;
  file: string;
  serversPath: string[];
  server: string;
  before: Launch;
  after: Launch;
  /** Set for online servers: the address the AI app uses, before and after. */
  url?: { key: 'url' | 'serverUrl'; before: string; after: string };
};
export type Skip = { client: string; server?: string; file: string; why: string };
export type Plan = { changes: Change[]; skipped: Skip[] };

function matchesClient(entry: { client: string }, filter?: string[]): boolean {
  if (!filter || filter.length === 0) return true;
  const c = entry.client.toLowerCase();
  return filter.some((f) => c.startsWith(f.toLowerCase()));
}

export type PlanOptions = { clients?: string[]; undo?: boolean; nodePath: string; nutusBin: string; cwd?: string; includeRemote?: boolean; gatewayPort?: number };

export function planProtect(options: PlanOptions): Plan {
  const changes: Change[] = [];
  const skipped: Skip[] = [];
  for (const cfg of knownClientConfigs(undefined, options.cwd)) {
    if (!matchesClient(cfg, options.clients)) continue;
    const scan = scanClient(cfg);
    if (!scan.found) continue;
    if (scan.error) {
      skipped.push({ client: cfg.client, file: cfg.file, why: scan.error });
      continue;
    }
    if (scan.hadComments && scan.servers.length > 0) {
      skipped.push({ client: cfg.client, file: cfg.file, why: 'File has comments that rewriting would lose. Wrap servers by hand (see README).' });
      continue;
    }
    for (const s of scan.servers) {
      const plan = planOne(s, options);
      if (!plan) continue;
      if ('why' in plan) skipped.push(plan);
      else changes.push(plan);
    }
  }
  return { changes, skipped };
}

const NO_LAUNCH: Launch = { command: '', args: [] };

function planOne(s: ServerEntry, options: PlanOptions): Change | Skip | null {
  if (s.transport === 'remote' || !s.command) {
    const url = s.url ?? '';
    const key = s.urlKey ?? 'url';
    const behind = resolveLocalUrl(url);
    if (options.undo) {
      return behind ? { client: s.client, file: s.file, serversPath: s.serversPath, server: s.name, before: NO_LAUNCH, after: NO_LAUNCH, url: { key, before: url, after: behind.url } } : null;
    }
    if (behind) return null; // already protected
    if (!options.includeRemote) {
      return { client: s.client, server: s.name, file: s.file, why: 'Runs online. Add --include-remote to route it through Nutus (not for servers that need an OAuth sign-in).' };
    }
    if (!/^https?:\/\//i.test(url)) return { client: s.client, server: s.name, file: s.file, why: 'Its address is not a web address.' };
    const local = registerRemoteServer(s.name, url, options.gatewayPort ?? 7803);
    return { client: s.client, file: s.file, serversPath: s.serversPath, server: s.name, before: NO_LAUNCH, after: NO_LAUNCH, url: { key, before: url, after: local } };
  }
  const current: Launch = { command: s.command, args: s.args };
  const { wrapped, inner } = unwrapLaunch(current);
  if (options.undo) {
    return wrapped ? { client: s.client, file: s.file, serversPath: s.serversPath, server: s.name, before: current, after: inner } : null;
  }
  if (wrapped) return null;
  return {
    client: s.client,
    file: s.file,
    serversPath: s.serversPath,
    server: s.name,
    before: current,
    after: wrapLaunch(current, s.name, options.nodePath, options.nutusBin),
  };
}

export function describeChange(c: Change): { now: string; after: string } {
  if (c.url) return { now: redactArgs([c.url.before])[0] as string, after: c.url.after.replace(/\/mcp\/.+$/, '/mcp/…') };
  return { now: describeLaunch(c.before), after: describeLaunch(c.after) };
}

export function describeLaunch(l: Launch): string {
  return redactArgs([l.command, ...l.args]).join(' ');
}

/** Applies a plan. Returns the backup files written, one per changed settings file. */
export function applyPlan(plan: Plan): string[] {
  const byFile = new Map<string, Change[]>();
  for (const c of plan.changes) byFile.set(c.file, [...(byFile.get(c.file) ?? []), c]);
  const backups: string[] = [];
  ensureNutusDir();
  const backupDir = nutusFile('backups');
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });

  for (const [file, changes] of byFile) {
    const parsed = readJsonFile(file);
    if (!parsed?.ok || !isRecord(parsed.value)) throw new Error(`${file} changed or became unreadable; nothing written to it.`);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backup = path.join(backupDir, `${path.basename(path.dirname(file))}-${path.basename(file)}.${stamp}.bak`);
    fs.copyFileSync(file, backup);
    fs.chmodSync(backup, 0o600);
    backups.push(backup);

    const root = parsed.value;
    for (const c of changes) {
      let node: unknown = root;
      for (const k of c.serversPath) node = isRecord(node) ? node[k] : undefined;
      const entry = isRecord(node) ? node[c.server] : undefined;
      if (c.url) {
        if (!isRecord(entry) || entry[c.url.key] !== c.url.before) {
          throw new Error(`${c.server} in ${file} changed since the plan was made; nothing written to this file.`);
        }
        entry[c.url.key] = c.url.after;
        continue;
      }
      if (!isRecord(entry) || entry.command !== c.before.command) {
        throw new Error(`${c.server} in ${file} changed since the plan was made; nothing written to this file.`);
      }
      entry.command = c.after.command;
      entry.args = c.after.args;
    }
    writeFileAtomic(file, `${JSON.stringify(root, null, 2)}\n`);
    acceptCurrentConfig(file); // Nutus made this change; don't raise a settings alert for it
  }
  return backups;
}
