import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { homeDir, ensureNutusDir, nutusFile } from '../paths.ts';
import { knownClientConfigs } from '../scan/clients.ts';
import { isRecord, parseJsonc, readJsonFile, writeFileAtomic } from '../util.ts';

/**
 * Settings-change alerts. Nutus remembers the last approved copy of every AI
 * app's settings file and notices when one changes without the person doing
 * it — a new tool server, a new hook, wider permissions, or Nutus's own check
 * being removed. The person can keep the change or undo it, which puts the
 * last approved copy back (the changed file is backed up first).
 *
 * Changes Nutus makes itself (protect, installing the Claude Code check) call
 * acceptCurrentConfig() so they don't raise an alert.
 */

export type ConfigChange = {
  id: string;
  file: string;
  app: string;
  detectedAt: string;
  /** Plain-language list of what changed. */
  summary: string[];
  /** True when the change looks risky: a new server or hook, or Nutus's check removed. */
  serious: boolean;
  beforeSha: string | null;
  afterSha: string | null;
  status: 'pending' | 'kept' | 'undone';
};

type Baseline = { sha: string | null; size: number; mtimeMs: number };
type State = { files: Record<string, Baseline>; changes: ConfigChange[] };

const MAX_SIZE = 2 * 1024 * 1024;
const statePath = () => nutusFile('watch', 'configs.json');
const snapshotPath = (file: string) => nutusFile('watch', 'snapshots', `${crypto.createHash('sha256').update(file).digest('hex').slice(0, 32)}.snap`);
const sha = (text: string) => crypto.createHash('sha256').update(text).digest('hex');

/** The settings files watched: every known AI app's user-level settings, plus Claude Code's own settings. */
export function watchedConfigs(): { file: string; app: string; serversPath: string[] | undefined }[] {
  const out = knownClientConfigs()
    .filter((c) => !c.client.includes('(project)'))
    .map((c): { file: string; app: string; serversPath: string[] | undefined } => ({ file: c.file, app: c.client, serversPath: c.serversPath }));
  out.push({ file: path.join(homeDir(), '.claude', 'settings.json'), app: 'Claude Code', serversPath: undefined });
  return out;
}

function readState(): State {
  const parsed = readJsonFile(statePath());
  if (!parsed?.ok || !isRecord(parsed.value)) return { files: {}, changes: [] };
  const v = parsed.value;
  return {
    files: isRecord(v.files) ? (v.files as Record<string, Baseline>) : {},
    changes: Array.isArray(v.changes) ? (v.changes as ConfigChange[]) : [],
  };
}

function writeState(state: State): void {
  ensureNutusDir();
  fs.mkdirSync(path.dirname(statePath()), { recursive: true, mode: 0o700 });
  state.changes = state.changes.slice(0, 50);
  writeFileAtomic(statePath(), `${JSON.stringify(state, null, 2)}\n`);
}

function readCurrent(file: string): { text: string | null; size: number; mtimeMs: number } {
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > MAX_SIZE) return { text: null, size: 0, mtimeMs: 0 };
    return { text: fs.readFileSync(file, 'utf8'), size: st.size, mtimeMs: st.mtimeMs };
  } catch {
    return { text: null, size: 0, mtimeMs: 0 };
  }
}

function saveSnapshot(file: string, text: string | null): void {
  const snap = snapshotPath(file);
  fs.mkdirSync(path.dirname(snap), { recursive: true, mode: 0o700 });
  if (text === null) fs.rmSync(snap, { force: true });
  else writeFileAtomic(snap, text);
}

function readSnapshot(file: string): string | null {
  try {
    return fs.readFileSync(snapshotPath(file), 'utf8');
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- describing a change

function at(root: unknown, keys: string[] | undefined): Record<string, unknown> {
  let node = root;
  for (const k of keys ?? []) node = isRecord(node) ? node[k] : undefined;
  return isRecord(node) ? node : {};
}

function hookCommands(root: unknown): string[] {
  const hooks = isRecord(root) && isRecord(root.hooks) ? root.hooks : {};
  const out: string[] = [];
  for (const [event, list] of Object.entries(hooks)) {
    if (!Array.isArray(list)) continue;
    for (const m of list) {
      if (!isRecord(m) || !Array.isArray(m.hooks)) continue;
      for (const h of m.hooks) if (isRecord(h) && typeof h.command === 'string') out.push(`${event}: ${h.command}`);
    }
  }
  return out;
}

function permissionList(root: unknown, kind: 'allow' | 'deny' | 'ask'): string[] {
  const perms = isRecord(root) && isRecord(root.permissions) ? root.permissions : {};
  const list = perms[kind];
  return Array.isArray(list) ? list.filter((x): x is string => typeof x === 'string') : [];
}

const short = (s: string, n = 90) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export function describeChange(before: string | null, after: string | null, serversPath?: string[]): { summary: string[]; serious: boolean } {
  if (before === null && after !== null) return { summary: ['The settings file was created.'], serious: true };
  if (after === null) return { summary: ['The settings file was deleted.'], serious: true };
  const b = parseJsonc(before ?? '');
  const a = parseJsonc(after);
  if (!b.ok || !a.ok) return { summary: ["The file's contents changed (it isn't readable as settings)."], serious: true };
  const summary: string[] = [];
  let serious = false;

  const bs = at(b.value, serversPath ?? ['mcpServers']);
  const as = at(a.value, serversPath ?? ['mcpServers']);
  for (const name of Object.keys(as)) {
    if (!(name in bs)) {
      summary.push(`New tool server added: "${name}".`);
      serious = true;
    } else if (JSON.stringify(bs[name]) !== JSON.stringify(as[name])) {
      summary.push(`Tool server "${name}" was changed.`);
      serious = true;
    }
  }
  for (const name of Object.keys(bs)) if (!(name in as)) summary.push(`Tool server "${name}" was removed.`);

  const bh = new Set(hookCommands(b.value));
  const ah = new Set(hookCommands(a.value));
  for (const h of ah) {
    if (!bh.has(h)) {
      summary.push(`New hook that runs automatically: ${short(h)}`);
      serious = true;
    }
  }
  for (const h of bh) {
    if (!ah.has(h)) {
      if (h.includes('hook claude-code')) {
        summary.push("Nutus's Claude Code check was removed, so Claude Code is no longer checked.");
        serious = true;
      } else {
        summary.push(`Hook removed: ${short(h)}`);
      }
    }
  }

  for (const kind of ['allow', 'ask', 'deny'] as const) {
    const before = new Set(permissionList(b.value, kind));
    for (const p of permissionList(a.value, kind)) {
      if (!before.has(p)) {
        summary.push(kind === 'allow' ? `New permission granted without asking: ${short(p)}` : `Permission rule added (${kind}): ${short(p)}`);
        if (kind === 'allow') serious = true;
      }
    }
  }

  if (summary.length === 0) {
    const keys = new Set([...Object.keys(isRecord(b.value) ? b.value : {}), ...Object.keys(isRecord(a.value) ? a.value : {})]);
    const changed = [...keys].filter((k) => JSON.stringify((b.value as Record<string, unknown>)[k]) !== JSON.stringify((a.value as Record<string, unknown>)[k]));
    summary.push(changed.length ? `Other settings changed: ${changed.slice(0, 6).join(', ')}.` : 'Only formatting changed.');
  }
  return { summary, serious };
}

// ---------------------------------------------------------------- checking

/**
 * Compares each watched file with its last approved copy. Returns changes that
 * are new or different since the last check (for notifications).
 */
export function checkConfigs(): ConfigChange[] {
  const state = readState();
  const fresh: ConfigChange[] = [];
  let dirty = false;

  for (const { file, app, serversPath } of watchedConfigs()) {
    const base = state.files[file];
    const cur = readCurrent(file);
    if (base && cur.text !== null && base.size === cur.size && base.mtimeMs === cur.mtimeMs) continue; // unchanged, cheap check
    const curSha = cur.text === null ? null : sha(cur.text);

    if (!base) {
      // First time this file is seen: remember it as approved, quietly.
      if (cur.text === null) continue;
      state.files[file] = { sha: curSha, size: cur.size, mtimeMs: cur.mtimeMs };
      saveSnapshot(file, cur.text);
      dirty = true;
      continue;
    }
    if (curSha === base.sha) {
      state.files[file] = { ...base, size: cur.size, mtimeMs: cur.mtimeMs };
      // The file went back to its approved form: close any open alert for it.
      for (const c of state.changes) if (c.file === file && c.status === 'pending') c.status = 'kept';
      dirty = true;
      continue;
    }
    const open = state.changes.find((c) => c.file === file && c.status === 'pending');
    if (open && open.afterSha === curSha) continue;
    const { summary, serious } = describeChange(readSnapshot(file), cur.text, serversPath);
    if (open) {
      Object.assign(open, { afterSha: curSha, summary, serious, detectedAt: new Date().toISOString() });
      fresh.push(open);
    } else {
      const change: ConfigChange = {
        id: crypto.randomUUID(),
        file,
        app,
        detectedAt: new Date().toISOString(),
        summary,
        serious,
        beforeSha: base.sha,
        afterSha: curSha,
        status: 'pending',
      };
      state.changes.unshift(change);
      fresh.push(change);
    }
    dirty = true;
  }
  if (dirty) writeState(state);
  return fresh;
}

export function listConfigChanges(): ConfigChange[] {
  return readState().changes;
}

/** Marks the file's current contents as approved (after Nutus itself changed it, or on "Keep"). */
export function acceptCurrentConfig(file: string): void {
  const state = readState();
  const cur = readCurrent(file);
  state.files[file] = { sha: cur.text === null ? null : sha(cur.text), size: cur.size, mtimeMs: cur.mtimeMs };
  saveSnapshot(file, cur.text);
  for (const c of state.changes) if (c.file === file && c.status === 'pending') c.status = 'kept';
  writeState(state);
}

export function keepConfigChange(id: string): ConfigChange {
  const change = readState().changes.find((c) => c.id === id);
  if (!change) throw new Error('That change is no longer listed.');
  acceptCurrentConfig(change.file);
  return { ...change, status: 'kept' };
}

/** Puts the last approved copy back. The file as it is now is saved to ~/.nutus/backups first. */
export function undoConfigChange(id: string): { change: ConfigChange; backup: string | null } {
  const state = readState();
  const change = state.changes.find((c) => c.id === id);
  if (!change || change.status !== 'pending') throw new Error('That change is no longer waiting.');
  const cur = readCurrent(change.file);
  const curSha = cur.text === null ? null : sha(cur.text);
  if (curSha !== change.afterSha) throw new Error('The file changed again since this alert. Look at the newest alert instead.');
  const approved = readSnapshot(change.file);

  let backup: string | null = null;
  if (cur.text !== null) {
    const dir = nutusFile('backups');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    backup = path.join(dir, `${path.basename(path.dirname(change.file))}-${path.basename(change.file)}.${new Date().toISOString().replace(/[:.]/g, '-')}.before-undo.bak`);
    fs.copyFileSync(change.file, backup);
    fs.chmodSync(backup, 0o600);
  }
  if (approved === null) {
    fs.rmSync(change.file, { force: true }); // the file did not exist when last approved; it is in backups
  } else {
    let mode = 0o600;
    try {
      mode = fs.statSync(change.file).mode & 0o777;
    } catch {
      // recreate with private permissions
    }
    fs.mkdirSync(path.dirname(change.file), { recursive: true });
    writeFileAtomic(change.file, approved, mode);
  }
  const after = readCurrent(change.file);
  state.files[change.file] = { sha: after.text === null ? null : sha(after.text), size: after.size, mtimeMs: after.mtimeMs };
  change.status = 'undone';
  writeState(state);
  return { change, backup };
}
