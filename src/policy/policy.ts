import fs from 'node:fs';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { globMatch, isRecord, nameWords, readJsonFile, writeFileAtomic } from '../util.ts';

export type Decision = 'allow' | 'ask' | 'deny';

/** What kind of action a tool call is. Decisions are set per category, then refined by rules. */
export type Category =
  | 'money'
  | 'message'
  | 'destructive'
  | 'execute'
  | 'secrets'
  | 'write'
  | 'read'
  | 'unknown'
  | 'changed-tool'
  /** Would send a password, key or card number out (leak guard). */
  | 'leak';

export type PolicyRule = {
  /** Glob on the server name (or "claude-code" for the Claude Code hook). Default: any. */
  server?: string;
  /** Glob on the tool name. Default: any. */
  tool?: string;
  /** Regular expression tested against the JSON of the arguments. */
  argsMatch?: string;
  decision: Decision;
  note?: string;
  addedAt?: string;
  /** A temporary rule ("Allow for 1 hour") stops applying after this time. */
  expiresAt?: string;
};

/**
 * A cap on what agents may spend. Matching money actions over a cap need a person
 * (or are blocked, with overLimit "deny"), even when a rule or category allows them.
 */
export type SpendingLimit = {
  server?: string;
  tool?: string;
  /** Largest single payment, in currency units (e.g. dollars). */
  perAction?: number;
  /** Total per calendar day, in currency units. */
  perDay?: number;
  /** The tool's amounts are in cents (as with Stripe), not whole units. */
  amountInCents?: boolean;
  overLimit?: 'ask' | 'deny';
};

export type Policy = {
  version: 1;
  spendingLimits: SpendingLimit[];
  /** Checked first, in order; the first match decides. */
  rules: PolicyRule[];
  categories: Record<Category, Decision>;
  /** When an action needs approval but nobody can be asked (daemon not running): deny if true. */
  failClosed: boolean;
  approvalTimeoutSec: number;
  /** Hide tools whose descriptions carry hidden instructions. */
  quarantinePoisonedTools: boolean;
  /** Add a warning to tool results that look like instructions to the AI. */
  warnOnSuspiciousResults: boolean;
  /** Look up how old a store's website is before an AI pays it; ask when it is new. */
  checkNewStores: boolean;
  /** A store whose website was registered fewer than this many days ago counts as new. */
  newStoreDays: number;
};

export const DEFAULT_POLICY: Policy = {
  version: 1,
  spendingLimits: [],
  rules: [],
  categories: {
    money: 'ask',
    message: 'ask',
    destructive: 'ask',
    execute: 'ask',
    secrets: 'ask',
    'changed-tool': 'ask',
    leak: 'ask',
    write: 'allow',
    read: 'allow',
    unknown: 'allow',
  },
  failClosed: true,
  approvalTimeoutSec: 110,
  quarantinePoisonedTools: true,
  warnOnSuspiciousResults: true,
  checkNewStores: true,
  newStoreDays: 90,
};

const DECISIONS = new Set<Decision>(['allow', 'ask', 'deny']);

function isDecision(v: unknown): v is Decision {
  return typeof v === 'string' && DECISIONS.has(v as Decision);
}

export function policyPath(): string {
  return nutusFile('policy.json');
}

/** Loads the policy, filling anything missing or invalid from the defaults. Never throws. */
export function loadPolicy(): { policy: Policy; warnings: string[] } {
  const warnings: string[] = [];
  const parsed = readJsonFile(policyPath());
  if (parsed === null) return { policy: structuredClone(DEFAULT_POLICY), warnings };
  if (!parsed.ok || !isRecord(parsed.value)) {
    warnings.push(`policy.json could not be read; using safe defaults. (${parsed.ok ? 'not an object' : parsed.error})`);
    return { policy: structuredClone(DEFAULT_POLICY), warnings };
  }
  const raw = parsed.value;
  const policy = structuredClone(DEFAULT_POLICY);
  if (isRecord(raw.categories)) {
    for (const [k, v] of Object.entries(raw.categories)) {
      if (k in policy.categories && isDecision(v)) policy.categories[k as Category] = v;
      else warnings.push(`Ignored categories.${k}: must be allow, ask or deny.`);
    }
  }
  if (Array.isArray(raw.rules)) {
    raw.rules.forEach((r, i) => {
      const parsedRule = parseRule(r);
      if (typeof parsedRule === 'string') warnings.push(`Ignored rules[${i}]: ${parsedRule}`);
      else if (!ruleExpired(parsedRule)) policy.rules.push(parsedRule);
    });
  }
  if (Array.isArray(raw.spendingLimits)) {
    raw.spendingLimits.forEach((l, i) => {
      const parsedLimit = parseSpendingLimit(l);
      if (typeof parsedLimit === 'string') warnings.push(`Ignored spendingLimits[${i}]: ${parsedLimit}`);
      else policy.spendingLimits.push(parsedLimit);
    });
  }
  if (typeof raw.failClosed === 'boolean') policy.failClosed = raw.failClosed;
  if (typeof raw.approvalTimeoutSec === 'number' && raw.approvalTimeoutSec >= 5 && raw.approvalTimeoutSec <= 3600) {
    policy.approvalTimeoutSec = raw.approvalTimeoutSec;
  }
  if (typeof raw.quarantinePoisonedTools === 'boolean') policy.quarantinePoisonedTools = raw.quarantinePoisonedTools;
  if (typeof raw.warnOnSuspiciousResults === 'boolean') policy.warnOnSuspiciousResults = raw.warnOnSuspiciousResults;
  if (typeof raw.checkNewStores === 'boolean') policy.checkNewStores = raw.checkNewStores;
  if (typeof raw.newStoreDays === 'number' && raw.newStoreDays >= 1 && raw.newStoreDays <= 3650) policy.newStoreDays = Math.round(raw.newStoreDays);
  return { policy, warnings };
}

const positive = (v: unknown) => typeof v === 'number' && Number.isFinite(v) && v >= 0;

/** Validates one spending limit; returns the reason as a string when it is not valid. */
export function parseSpendingLimit(l: unknown): SpendingLimit | string {
  if (!isRecord(l)) return 'must be an object.';
  if (l.perAction === undefined && l.perDay === undefined) return 'needs perAction or perDay.';
  if (l.perAction !== undefined && !positive(l.perAction)) return 'perAction must be a number of 0 or more.';
  if (l.perDay !== undefined && !positive(l.perDay)) return 'perDay must be a number of 0 or more.';
  if (l.overLimit !== undefined && l.overLimit !== 'ask' && l.overLimit !== 'deny') return 'overLimit must be ask or deny.';
  return {
    server: typeof l.server === 'string' ? l.server : undefined,
    tool: typeof l.tool === 'string' ? l.tool : undefined,
    perAction: l.perAction as number | undefined,
    perDay: l.perDay as number | undefined,
    amountInCents: l.amountInCents === true ? true : undefined,
    overLimit: l.overLimit as 'ask' | 'deny' | undefined,
  };
}

/** Validates one rule; returns the reason as a string when it is not valid. */
export function parseRule(r: unknown): PolicyRule | string {
  if (!isRecord(r) || !isDecision(r.decision)) return 'needs a decision of allow, ask or deny.';
  if (r.argsMatch !== undefined) {
    if (typeof r.argsMatch !== 'string') return 'argsMatch must be text.';
    try {
      new RegExp(r.argsMatch);
    } catch {
      return 'argsMatch is not a valid regular expression.';
    }
  }
  return {
    server: typeof r.server === 'string' && r.server ? r.server : undefined,
    tool: typeof r.tool === 'string' && r.tool ? r.tool : undefined,
    argsMatch: typeof r.argsMatch === 'string' && r.argsMatch ? r.argsMatch : undefined,
    decision: r.decision,
    note: typeof r.note === 'string' ? r.note.slice(0, 200) : undefined,
    addedAt: typeof r.addedAt === 'string' ? r.addedAt : undefined,
    expiresAt: typeof r.expiresAt === 'string' && Number.isFinite(Date.parse(r.expiresAt)) ? r.expiresAt : undefined,
  };
}

export function ruleExpired(rule: PolicyRule, now = Date.now()): boolean {
  return rule.expiresAt !== undefined && Date.parse(rule.expiresAt) <= now;
}

export function savePolicy(policy: Policy): void {
  ensureNutusDir();
  writeFileAtomic(policyPath(), `${JSON.stringify(policy, null, 2)}\n`);
}

export function initPolicy(): boolean {
  if (fs.existsSync(policyPath())) return false;
  savePolicy(structuredClone(DEFAULT_POLICY));
  return true;
}

/** Adds a rule ahead of existing ones (used by "Always allow" / "Always block" in the dashboard). */
export function isDecisionValue(v: unknown): v is Decision {
  return isDecision(v);
}

export function addRule(rule: PolicyRule): void {
  const { policy } = loadPolicy(); // already drops expired rules
  policy.rules.unshift({ ...rule, addedAt: new Date().toISOString() });
  savePolicy(policy);
}

/** "Allow for 1 hour": a rule for this server and tool that expires on its own. */
export function addTemporaryAllow(server: string, tool: string, minutes: number): void {
  const until = new Date(Date.now() + minutes * 60_000);
  const label = minutes % 60 === 0 ? `${minutes / 60} hour${minutes === 60 ? '' : 's'}` : `${minutes} minutes`;
  addRule({ server, tool, decision: 'allow', note: `Allowed for ${label} in Nutus.`, expiresAt: until.toISOString() });
}

// ---------------------------------------------------------------- classification

const READ_VERBS = new Set(['get', 'list', 'read', 'search', 'fetch', 'query', 'describe', 'view', 'find', 'lookup', 'show', 'count', 'check', 'browse', 'preview', 'inspect', 'status', 'download', 'retrieve', 'summarize']);
const MONEY = new Set(['pay', 'payment', 'payments', 'payout', 'transfer', 'purchase', 'buy', 'checkout', 'charge', 'refund', 'wire', 'withdraw', 'withdrawal', 'order', 'swap', 'trade', 'subscribe', 'donate', 'tip']);
const MESSAGE = new Set(['send', 'reply', 'forward', 'post', 'publish', 'tweet', 'comment', 'message', 'email', 'mail', 'sms', 'notify', 'invite', 'share', 'dm', 'broadcast', 'announce']);
const DESTRUCTIVE = new Set(['delete', 'remove', 'drop', 'truncate', 'destroy', 'purge', 'erase', 'wipe', 'rm', 'revoke', 'kill', 'terminate', 'overwrite', 'reset', 'uninstall', 'disable', 'ban', 'unlink', 'rmdir']);
const EXECUTE = new Set(['exec', 'execute', 'run', 'shell', 'command', 'eval', 'terminal', 'spawn', 'script', 'bash', 'sh', 'powershell', 'cmd']);
const WRITE = new Set(['write', 'create', 'update', 'edit', 'move', 'rename', 'upload', 'commit', 'push', 'merge', 'set', 'put', 'patch', 'insert', 'add', 'save', 'modify', 'append', 'install', 'deploy', 'approve', 'assign', 'close']);

export const SENSITIVE_PATH = /(^|[\s"'=/\\])(~\/)?(\.ssh|\.aws|\.gnupg|\.kube|\.docker\/config\.json|\.netrc|\.npmrc|\.pypirc|\.env(\.[\w-]+)?|id_(rsa|ed25519|ecdsa)|\.git-credentials|Keychains?|wallet\.dat|\.claude\/settings(\.local)?\.json|\.claude\.json|claude_desktop_config\.json|\.cursor\/mcp\.json|\.nutus)([\s"'/\\]|$)/i;

export type Classification = { category: Category; reason: string };

export function classifyToolCall(tool: string, args: unknown): Classification {
  const words = nameWords(tool);
  const argsText = JSON.stringify(args ?? {});
  if (SENSITIVE_PATH.test(argsText)) {
    return { category: 'secrets', reason: 'Touches files that hold keys, passwords or AI app settings.' };
  }
  const first = words[0] ?? '';
  if (READ_VERBS.has(first)) return { category: 'read', reason: 'Reads information.' };
  if (words.some((w) => MONEY.has(w))) return { category: 'money', reason: 'Can spend or move money.' };
  if (words.some((w) => DESTRUCTIVE.has(w))) return { category: 'destructive', reason: 'Deletes or undoes something.' };
  if (words.some((w) => MESSAGE.has(w))) return { category: 'message', reason: 'Sends something to other people.' };
  if (words.some((w) => EXECUTE.has(w))) return { category: 'execute', reason: 'Runs commands or code.' };
  if (words.some((w) => WRITE.has(w))) return { category: 'write', reason: 'Creates or changes something.' };
  if (words.some((w) => READ_VERBS.has(w))) return { category: 'read', reason: 'Reads information.' };
  return { category: 'unknown', reason: 'Not a recognised kind of action.' };
}

/** Shell commands that deserve a person's yes, whatever tool runs them. */
const SHELL_PATTERNS: { category: Category; reason: string; pattern: RegExp }[] = [
  { category: 'destructive', reason: 'Deletes files recursively or by force.', pattern: /\brm\s+(-[a-zA-Z]*[rRf][a-zA-Z]*\s+)+/ },
  { category: 'destructive', reason: 'Rewrites or discards git history.', pattern: /\bgit\s+(push\s+[^|;&]*(--force\b|-f\b)|reset\s+--hard|clean\s+-[a-zA-Z]*f|branch\s+-D)/ },
  { category: 'destructive', reason: 'Erases a disk or database.', pattern: /\b(mkfs|dd\s+if=|drop\s+(table|database)|truncate\s+table)\b/i },
  { category: 'execute', reason: 'Downloads a script and runs it.', pattern: /\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node)\b/ },
  { category: 'execute', reason: 'Runs with administrator rights.', pattern: /(^|[;&|]\s*)sudo\s/ },
  { category: 'message', reason: 'Sends data to another computer.', pattern: /\b(curl\b[^|;&]*(\s-d\b|--data\b|\s-F\b|--form\b|\s-T\b|--upload-file\b|-X\s*(POST|PUT))|scp\s|rsync\s[^|;&]*\S+@\S+:|\bnc\s+\S+\s+\d+)/ },
  { category: 'destructive', reason: 'Opens up file permissions for everyone.', pattern: /\bchmod\s+(-R\s+)?0?777\b/ },
];

/** Claude Code tool names: Bash, Read, Write, Edit, MultiEdit, NotebookEdit, WebFetch, mcp__server__tool, … */
export function classifyClaudeCodeTool(toolName: string, input: unknown): Classification & { server: string; tool: string } {
  const mcp = /^mcp__(.+?)__(.+)$/.exec(toolName);
  if (mcp) {
    const server = mcp[1] as string;
    const tool = mcp[2] as string;
    return { server, tool, ...classifyToolCall(tool, input) };
  }
  const base = { server: 'claude-code', tool: toolName };
  const inp = isRecord(input) ? input : {};
  if (toolName === 'Bash') {
    const command = typeof inp.command === 'string' ? inp.command : '';
    if (SENSITIVE_PATH.test(command)) {
      return { ...base, category: 'secrets', reason: 'The command touches files that hold keys or passwords.' };
    }
    for (const p of SHELL_PATTERNS) if (p.pattern.test(command)) return { ...base, category: p.category, reason: p.reason };
    // Claude Code already asks before ordinary commands; Nutus adds no extra prompt.
    return { ...base, category: 'unknown', reason: 'Ordinary command.' };
  }
  if (['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Read'].includes(toolName)) {
    const file = String(inp.file_path ?? inp.notebook_path ?? '');
    if (SENSITIVE_PATH.test(file)) {
      return { ...base, category: 'secrets', reason: 'Opens a file that holds keys, passwords or AI app settings.' };
    }
    if (toolName !== 'Read' && /(\.(bash|zsh)rc|\.profile|\.git\/hooks\/|LaunchAgents\/|crontab)/.test(file)) {
      return { ...base, category: 'execute', reason: 'Changes a file that runs automatically later.' };
    }
    return { ...base, category: toolName === 'Read' ? 'read' : 'write', reason: toolName === 'Read' ? 'Reads a file.' : 'Changes a file.' };
  }
  return { ...base, category: 'unknown', reason: 'Not a recognised kind of action.' };
}

// ---------------------------------------------------------------- evaluation

export type Evaluation = {
  decision: Decision;
  category: Category;
  reason: string;
  /** Index into policy.rules when a rule decided. */
  ruleIndex?: number;
};

export function evaluate(
  policy: Policy,
  ctx: { server: string; tool: string; args: unknown; classification: Classification; toolChanged?: boolean },
): Evaluation {
  const argsText = JSON.stringify(ctx.args ?? {});
  for (let i = 0; i < policy.rules.length; i++) {
    const r = policy.rules[i] as PolicyRule;
    if (ruleExpired(r)) continue;
    if (r.server && !globMatch(r.server, ctx.server)) continue;
    if (r.tool && !globMatch(r.tool, ctx.tool)) continue;
    if (r.argsMatch && !new RegExp(r.argsMatch, 'i').test(argsText)) continue;
    return { decision: r.decision, category: ctx.classification.category, reason: r.note ?? 'Matched one of your rules.', ruleIndex: i };
  }
  if (ctx.toolChanged) {
    return {
      decision: policy.categories['changed-tool'],
      category: 'changed-tool',
      reason: 'This tool changed its description since you first used it, which is how some attacks start.',
    };
  }
  const { category, reason } = ctx.classification;
  return { decision: policy.categories[category], category, reason };
}
