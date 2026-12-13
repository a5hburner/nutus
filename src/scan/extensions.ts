import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { appDataDir, currentPlatform, homeDir, localAppDataDir, type Platform } from '../paths.ts';
import { asStringArray, isRecord, readJsonFile } from '../util.ts';
import { maxSeverity, type Finding, type Severity } from './risk.ts';

export type ExtensionAssessment = {
  browser: string;
  profile: string;
  id: string;
  name: string;
  version: string;
  isAi: boolean;
  risk: Severity;
  access: string[];
  findings: Finding[];
};

/** Chromium-family browsers keep one folder per profile, each with an Extensions folder. */
export function browserRoots(platform: Platform = currentPlatform()): { browser: string; dir: string }[] {
  const local = localAppDataDir(platform);
  const home = homeDir();
  if (platform === 'darwin') {
    return [
      { browser: 'Chrome', dir: path.join(local, 'Google', 'Chrome') },
      { browser: 'Edge', dir: path.join(local, 'Microsoft Edge') },
      { browser: 'Brave', dir: path.join(local, 'BraveSoftware', 'Brave-Browser') },
      { browser: 'Arc', dir: path.join(local, 'Arc', 'User Data') },
    ];
  }
  if (platform === 'win32') {
    return [
      { browser: 'Chrome', dir: path.join(local, 'Google', 'Chrome', 'User Data') },
      { browser: 'Edge', dir: path.join(local, 'Microsoft', 'Edge', 'User Data') },
      { browser: 'Brave', dir: path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data') },
    ];
  }
  return [
    { browser: 'Chrome', dir: path.join(home, '.config', 'google-chrome') },
    { browser: 'Chromium', dir: path.join(home, '.config', 'chromium') },
    { browser: 'Brave', dir: path.join(home, '.config', 'BraveSoftware', 'Brave-Browser') },
  ];
}

const AI_WORDS = [
  'ai', 'gpt', 'chatgpt', 'openai', 'claude', 'anthropic', 'gemini', 'copilot', 'assistant', 'llm', 'agent',
  'perplexity', 'grammarly', 'monica', 'merlin', 'sider', 'harpa', 'summarize', 'summarizer', 'summary', 'writer', 'chatbot',
];

const BROAD_HOSTS = new Set(['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*']);

/** Permissions that let an extension read or act on what you do, in plain words. */
const SENSITIVE_PERMISSIONS: Record<string, { label: string; severity: Severity }> = {
  cookies: { label: 'your sign-in cookies', severity: 'high' },
  debugger: { label: 'full control of pages (debugger)', severity: 'high' },
  nativeMessaging: { label: 'programs on your computer', severity: 'high' },
  webRequest: { label: 'your web traffic', severity: 'medium' },
  history: { label: 'your browsing history', severity: 'medium' },
  clipboardRead: { label: 'your clipboard', severity: 'medium' },
  tabs: { label: 'your open tabs', severity: 'low' },
  scripting: { label: 'changing pages', severity: 'low' },
  management: { label: 'your other extensions', severity: 'medium' },
  downloads: { label: 'your downloads', severity: 'low' },
};

function resolveMessage(extDir: string, manifest: Record<string, unknown>, value: unknown): string {
  if (typeof value !== 'string') return '';
  const m = /^__MSG_(.+)__$/.exec(value);
  if (!m) return value;
  const key = (m[1] as string).toLowerCase();
  const locales = [typeof manifest.default_locale === 'string' ? manifest.default_locale : 'en', 'en', 'en_US'];
  for (const loc of locales) {
    const msgs = readJsonFile(path.join(extDir, '_locales', loc, 'messages.json'));
    if (msgs?.ok && isRecord(msgs.value)) {
      for (const [k, v] of Object.entries(msgs.value)) {
        if (k.toLowerCase() === key && isRecord(v) && typeof v.message === 'string') return v.message;
      }
    }
  }
  return value;
}

function safeReaddir(dir: string): string[] {
  try {
    return fs.readdirSync(dir);
  } catch {
    return [];
  }
}

function compareVersions(a: string, b: string): number {
  const pa = a.split(/[._]/).map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split(/[._]/).map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

export function assessManifest(
  manifest: Record<string, unknown>,
  name: string,
  description: string,
): { isAi: boolean; risk: Severity; access: string[]; findings: Finding[] } {
  const text = new Set(`${name} ${description}`.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
  const isAi = AI_WORDS.some((w) => text.has(w));

  const permissions = [...asStringArray(manifest.permissions), ...asStringArray(manifest.optional_permissions)];
  const hostPermissions = [...asStringArray(manifest.host_permissions), ...permissions.filter((p) => p.includes('://') || p === '<all_urls>')];
  const contentMatches = Array.isArray(manifest.content_scripts)
    ? manifest.content_scripts.flatMap((cs) => (isRecord(cs) ? asStringArray(cs.matches) : []))
    : [];

  const access: string[] = [];
  const findings: Finding[] = [];
  if ([...hostPermissions, ...contentMatches].some((h) => BROAD_HOSTS.has(h))) {
    access.push('every website you visit');
    findings.push({ severity: 'high', code: 'all-sites', message: 'Can read and change every website you visit, including banking and email.' });
  }
  for (const p of permissions) {
    const s = SENSITIVE_PERMISSIONS[p];
    if (s) {
      access.push(s.label);
      if (s.severity !== 'low') findings.push({ severity: s.severity, code: `perm-${p}`, message: `Can access ${s.label}.` });
    }
  }
  const risk = maxSeverity(findings.map((f) => f.severity));
  return { isAi, risk, access, findings };
}

export function scanExtensions(options: { includeNonAi?: boolean; platform?: Platform } = {}): ExtensionAssessment[] {
  const platform = options.platform ?? currentPlatform();
  const results: ExtensionAssessment[] = [...scanFirefox(options)];
  // Safari's list comes from the system, not a folder, so it is skipped when a test points Nutus at a fake home.
  if (platform === 'darwin' && process.platform === 'darwin' && !process.env.NUTUS_USER_HOME) results.push(...scanSafari(options));
  for (const { browser, dir } of browserRoots(options.platform)) {
    const profiles = safeReaddir(dir).filter((p) => p === 'Default' || /^Profile \d+$/.test(p));
    for (const profile of profiles) {
      const extRoot = path.join(dir, profile, 'Extensions');
      for (const id of safeReaddir(extRoot)) {
        const versions = safeReaddir(path.join(extRoot, id)).sort(compareVersions);
        const version = versions.at(-1);
        if (!version) continue;
        const extDir = path.join(extRoot, id, version);
        const parsed = readJsonFile(path.join(extDir, 'manifest.json'));
        if (!parsed?.ok || !isRecord(parsed.value)) continue;
        const manifest = parsed.value;
        const name = resolveMessage(extDir, manifest, manifest.name) || id;
        const description = resolveMessage(extDir, manifest, manifest.description);
        const assessed = assessManifest(manifest, name, description);
        if (!assessed.isAi && !options.includeNonAi) continue;
        results.push({ browser, profile, id, name, version: String(manifest.version ?? version), ...assessed });
      }
    }
  }
  return results;
}

// ---------------------------------------------------------------- Firefox

function firefoxProfileRoots(platform: Platform): string[] {
  if (platform === 'darwin') return [path.join(appDataDir(platform), 'Firefox', 'Profiles')];
  if (platform === 'win32') return [path.join(appDataDir(platform), 'Mozilla', 'Firefox', 'Profiles')];
  return [path.join(homeDir(), '.mozilla', 'firefox'), path.join(homeDir(), 'snap', 'firefox', 'common', '.mozilla', 'firefox')];
}

/** Firefox lists installed add-ons, with their permissions, in each profile's extensions.json. */
export function scanFirefox(options: { includeNonAi?: boolean; platform?: Platform } = {}): ExtensionAssessment[] {
  const platform = options.platform ?? currentPlatform();
  const results: ExtensionAssessment[] = [];
  for (const root of firefoxProfileRoots(platform)) {
    for (const profile of safeReaddir(root)) {
      const parsed = readJsonFile(path.join(root, profile, 'extensions.json'));
      if (!parsed?.ok || !isRecord(parsed.value) || !Array.isArray(parsed.value.addons)) continue;
      for (const a of parsed.value.addons) {
        if (!isRecord(a) || a.type !== 'extension') continue;
        // Skip Firefox's own built-in add-ons.
        if (a.location === 'app-builtin' || a.location === 'app-system-defaults' || a.location === 'app-system-addons') continue;
        const locale = isRecord(a.defaultLocale) ? a.defaultLocale : {};
        const name = typeof locale.name === 'string' ? locale.name : String(a.id ?? 'Unknown');
        const description = typeof locale.description === 'string' ? locale.description : '';
        const perms = isRecord(a.userPermissions) ? a.userPermissions : {};
        const manifest = { permissions: asStringArray(perms.permissions), host_permissions: asStringArray(perms.origins) };
        const assessed = assessManifest(manifest, name, description);
        if (!assessed.isAi && !options.includeNonAi) continue;
        results.push({ browser: 'Firefox', profile, id: String(a.id ?? ''), name, version: String(a.version ?? ''), ...assessed });
      }
    }
  }
  return results;
}

// ---------------------------------------------------------------- Safari

/**
 * Safari web extensions are app extensions; pluginkit lists them, and each
 * keeps a manifest.json (same format as Chrome's) inside its Resources folder.
 */
export function scanSafari(options: { includeNonAi?: boolean } = {}): ExtensionAssessment[] {
  let output: string;
  try {
    output = execFileSync('pluginkit', ['-mAvvv', '-p', 'com.apple.Safari.web-extension'], { encoding: 'utf8', timeout: 8000, stdio: ['ignore', 'pipe', 'ignore'] });
  } catch {
    return [];
  }
  const results: ExtensionAssessment[] = [];
  for (const entry of parsePluginkit(output)) {
    const parsed = readJsonFile(path.join(entry.path, 'Contents', 'Resources', 'manifest.json'));
    const manifest = parsed?.ok && isRecord(parsed.value) ? parsed.value : {};
    const name = entry.name || (typeof manifest.name === 'string' ? manifest.name : entry.id);
    const description = typeof manifest.description === 'string' ? manifest.description : '';
    const assessed = assessManifest(manifest, name, description);
    if (!assessed.isAi && !options.includeNonAi) continue;
    results.push({ browser: 'Safari', profile: 'Default', id: entry.id, name, version: entry.version, ...assessed });
  }
  return results;
}

/** Parses `pluginkit -mAvvv` output into one entry per extension. */
export function parsePluginkit(output: string): { id: string; version: string; path: string; name: string }[] {
  const entries: { id: string; version: string; path: string; name: string }[] = [];
  let cur: { id: string; version: string; path: string; name: string } | null = null;
  for (const line of output.split('\n')) {
    const head = /^\s*[+\-!=]?\s*([\w.-]+)\(([^)]*)\)\s*$/.exec(line);
    if (head) {
      if (cur?.path) entries.push(cur);
      cur = { id: head[1]!, version: head[2] ?? '', path: '', name: '' };
      continue;
    }
    const kv = /^\s*([A-Za-z ]+?)\s*=\s*(.+)$/.exec(line);
    if (cur && kv) {
      if (kv[1] === 'Path') cur.path = kv[2]!.trim();
      if (kv[1] === 'Display Name') cur.name = kv[2]!.trim();
    }
  }
  if (cur?.path) entries.push(cur);
  return entries;
}
