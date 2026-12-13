import path from 'node:path';
import { homeDir } from '../paths.ts';
import { unwrapLaunch } from '../gateway/wrapping.ts';
import { resolveLocalUrl } from '../gateway/httpGateway.ts';
import { looksLikeSecretName, redactArgs } from '../util.ts';
import type { ServerEntry } from './clients.ts';

export type Capability = 'money' | 'messages' | 'files' | 'code' | 'browser' | 'data';
export type Severity = 'high' | 'medium' | 'low';
export type Finding = { severity: Severity; code: string; message: string };

export type ServerAssessment = {
  client: string;
  file: string;
  name: string;
  transport: 'stdio' | 'remote';
  launch: string;
  protected: boolean;
  disabled: boolean;
  capabilities: Capability[];
  risk: Severity;
  findings: Finding[];
  credentialNames: string[];
};

const CAPABILITY_WORDS: Record<Capability, string[]> = {
  money: ['stripe', 'paypal', 'plaid', 'square', 'payment', 'payments', 'bank', 'banking', 'invoice', 'billing', 'shopify', 'coinbase', 'wallet', 'crypto', 'quickbooks', 'xero', 'brex', 'ramp'],
  messages: ['gmail', 'email', 'mail', 'smtp', 'slack', 'discord', 'teams', 'twilio', 'sms', 'whatsapp', 'telegram', 'outlook', 'twitter', 'linkedin', 'imessage'],
  files: ['filesystem', 'fs', 'files', 'drive', 'gdrive', 'dropbox', 'onedrive', 'box', 's3', 'sharepoint'],
  code: ['shell', 'terminal', 'exec', 'command', 'commander', 'docker', 'kubernetes', 'kubectl', 'ssh', 'git', 'python', 'repl', 'sandbox'],
  browser: ['puppeteer', 'playwright', 'browser', 'chrome', 'selenium', 'fetch', 'scrape', 'scraper', 'firecrawl', 'browserbase'],
  data: ['postgres', 'postgresql', 'mysql', 'sqlite', 'mongo', 'mongodb', 'supabase', 'database', 'db', 'salesforce', 'hubspot', 'notion', 'airtable', 'jira', 'linear', 'github', 'gitlab', 'bigquery', 'snowflake'],
};

const CAPABILITY_RISK: Record<Capability, Severity> = {
  money: 'high',
  code: 'high',
  messages: 'medium',
  files: 'medium',
  browser: 'medium',
  data: 'medium',
};

const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx', 'pipx']);
const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2 };

export function maxSeverity(values: Severity[]): Severity {
  return values.reduce<Severity>((a, b) => (SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a), 'low');
}

function words(text: string): Set<string> {
  return new Set(text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
}

/** The package a runner like `npx -y @scope/pkg@1.2.3` starts, or null. */
export function runnerPackage(command: string, args: string[]): string | null {
  if (!RUNNERS.has(path.basename(command).replace(/\.(cmd|exe)$/i, ''))) return null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === '--from' || a === '-p' || a === '--package') return args[i + 1] ?? null;
    if (!a.startsWith('-')) return a;
  }
  return null;
}

export function isPinned(pkg: string): boolean {
  // @scope/name@1.2.3, name@1.2.3, name==1.2.3 (uvx). A tag like @latest is not a pin.
  const version = pkg.startsWith('@') ? pkg.slice(1).split('@')[1] : pkg.split('@')[1] ?? pkg.split('==')[1];
  return typeof version === 'string' && /^\d/.test(version);
}

export function assessServer(entry: ServerEntry): ServerAssessment {
  const unwrapped = entry.command ? unwrapLaunch({ command: entry.command, args: entry.args }) : null;
  const command = unwrapped?.inner.command ?? entry.command ?? '';
  const args = unwrapped?.inner.args ?? entry.args;
  const findings: Finding[] = [];
  const behind = entry.url ? resolveLocalUrl(entry.url) : null;
  const realUrl = behind?.url ?? entry.url;

  const haystack = words([entry.name, path.basename(command), ...args, realUrl ?? ''].join(' '));
  const capabilities = (Object.keys(CAPABILITY_WORDS) as Capability[]).filter((cap) =>
    CAPABILITY_WORDS[cap].some((w) => haystack.has(w)),
  );

  if (entry.transport === 'remote' && realUrl) {
    let parsed: URL | null = null;
    try {
      parsed = new URL(realUrl);
    } catch {
      findings.push({ severity: 'medium', code: 'bad-url', message: 'The server address is not a valid URL.' });
    }
    if (parsed) {
      const local = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
      if (parsed.protocol === 'http:' && !local) {
        findings.push({ severity: 'high', code: 'unencrypted', message: `Talks to ${parsed.host} without encryption (http).` });
      }
      if (!local && !behind) {
        findings.push({
          severity: 'low',
          code: 'remote',
          message: `Runs online at ${parsed.host}. Route it through Nutus with "nutus protect --include-remote" so its actions can be paused.`,
        });
      }
    }
  }

  if (entry.command) {
    const pkg = runnerPackage(command, args);
    if (pkg && !isPinned(pkg)) {
      findings.push({
        severity: 'medium',
        code: 'unpinned',
        message: `Downloads the newest "${pkg}" each time it starts, so a bad update would run automatically. Pin a version.`,
      });
    }
    const joined = [command, ...args].join(' ');
    if (/\b(curl|wget|iwr|invoke-webrequest)\b[^|]*\|\s*(sh|bash|zsh|python|node|iex)\b/i.test(joined)) {
      findings.push({ severity: 'high', code: 'pipe-to-shell', message: 'Downloads a script and runs it straight away.' });
    }
    if (/^sudo$/.test(path.basename(command)) || args.includes('sudo')) {
      findings.push({ severity: 'high', code: 'sudo', message: 'Runs with administrator rights.' });
    }
    if (path.basename(command) === 'docker' && (args.includes('--privileged') || args.some((a) => /^\/:/.test(a) || a === '/var/run/docker.sock:/var/run/docker.sock'))) {
      findings.push({ severity: 'high', code: 'docker-host', message: 'The container can reach the whole computer.' });
    }
    if (capabilities.includes('files')) {
      const home = homeDir();
      const broad = args.filter((a) => a === '/' || a === '~' || a === home || a === `${home}/` || /^[A-Z]:\\?$/i.test(a));
      if (broad.length > 0) {
        findings.push({ severity: 'high', code: 'broad-files', message: `Can read and change every file under ${broad.join(', ')}.` });
      }
    }
  }

  const credentialNames = entry.envNames.filter(looksLikeSecretName);
  if (credentialNames.length > 0) {
    findings.push({
      severity: 'low',
      code: 'credentials',
      message: `Holds credentials (${credentialNames.join(', ')}). Anything that controls this server can use them.`,
    });
  }

  const risk = maxSeverity([...capabilities.map((c) => CAPABILITY_RISK[c]), ...findings.map((f) => f.severity)]);
  return {
    client: entry.client,
    file: entry.file,
    name: entry.name,
    transport: entry.transport,
    launch: (entry.transport === 'remote' ? redactArgs([realUrl ?? '']) : redactArgs([command, ...args])).join(' '),
    protected: unwrapped?.wrapped ?? Boolean(behind),
    disabled: entry.disabled,
    capabilities,
    risk,
    findings,
    credentialNames,
  };
}
