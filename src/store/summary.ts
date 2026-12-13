import { ensureNutusDir, nutusFile } from '../paths.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';
import { listAddonsState } from '../watch/addons.ts';
import { listConfigChanges } from '../watch/configs.ts';
import { readActivitySince } from './activity.ts';
import { readReceipts } from './receipts.ts';

/**
 * The weekly summary: a plain-English account of what AI tools did and what
 * Nutus stopped, built from the activity log, receipts and watcher state.
 */

export type Summary = {
  days: number;
  from: string;
  to: string;
  checked: number;
  allowedAutomatically: number;
  approvedByYou: number;
  declinedOrBlocked: number;
  timedOut: number;
  leaksStopped: number;
  newStoresFlagged: number;
  warnings: number;
  spending: { currency: string; total: number; count: number }[];
  topTools: { tool: string; count: number }[];
  addonsFlagged: number;
  settingsChanges: number;
  text: string;
};

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function buildSummary(days = 7): Summary {
  const toMs = Date.now();
  const fromMs = toMs - days * 86_400_000;
  const activity = readActivitySince(fromMs).filter((e) => e.source === 'gateway' || e.source === 'claude-code');
  const decided = activity.filter((e) => ['allowed', 'approved', 'denied', 'blocked', 'timed-out', 'no-approver'].includes(e.outcome));
  const count = (pred: (e: (typeof activity)[number]) => boolean) => activity.filter(pred).length;

  const spendingMap = new Map<string, { total: number; count: number }>();
  for (const r of readReceipts(days)) {
    const cur = r.currency ?? 'unknown currency';
    const s = spendingMap.get(cur) ?? { total: 0, count: 0 };
    s.total += r.amount ?? 0;
    s.count += 1;
    spendingMap.set(cur, s);
  }
  const tools = new Map<string, number>();
  for (const e of decided) {
    const key = e.server && e.server !== 'claude-code' ? `${e.server} · ${e.tool}` : (e.tool ?? 'unknown');
    tools.set(key, (tools.get(key) ?? 0) + 1);
  }

  const summary: Omit<Summary, 'text'> = {
    days,
    from: new Date(fromMs).toISOString(),
    to: new Date(toMs).toISOString(),
    checked: decided.length,
    allowedAutomatically: count((e) => e.outcome === 'allowed'),
    approvedByYou: count((e) => e.outcome === 'approved'),
    declinedOrBlocked: count((e) => e.outcome === 'denied' || e.outcome === 'blocked'),
    timedOut: count((e) => e.outcome === 'timed-out' || e.outcome === 'no-approver'),
    leaksStopped: count((e) => e.category === 'leak' && e.outcome !== 'allowed' && e.outcome !== 'approved'),
    newStoresFlagged: count((e) => typeof e.reason === 'string' && e.reason.includes('Brand-new sites are often fake stores')),
    warnings: count((e) => e.outcome === 'warned' || e.outcome === 'quarantined'),
    spending: [...spendingMap.entries()].map(([currency, v]) => ({ currency, total: Math.round(v.total * 100) / 100, count: v.count })),
    topTools: [...tools.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([tool, n]) => ({ tool, count: n })),
    addonsFlagged: listAddonsState().addons.filter((a) => a.status === 'flagged').length,
    settingsChanges: listConfigChanges().filter((c) => c.status === 'pending' && Date.parse(c.detectedAt) >= fromMs).length,
  };
  return { ...summary, text: summaryText(summary) };
}

export function summaryText(s: Omit<Summary, 'text'>): string {
  const lines: string[] = [];
  const period = s.days === 7 ? 'this week' : `in the last ${plural(s.days, 'day')}`;
  if (s.checked === 0) {
    lines.push(`Nutus checked no AI actions ${period}.`);
  } else {
    lines.push(`Nutus checked ${plural(s.checked, 'AI action')} ${period}.`);
    const parts = [
      s.allowedAutomatically && `${s.allowedAutomatically} went ahead under your settings`,
      s.approvedByYou && `you approved ${s.approvedByYou}`,
      s.declinedOrBlocked && `${s.declinedOrBlocked} ${s.declinedOrBlocked === 1 ? 'was' : 'were'} stopped`,
      s.timedOut && `${s.timedOut} waited for an answer and didn't run`,
    ].filter(Boolean);
    if (parts.length) lines.push(`${String(parts.join(', ')).replace(/^./, (c) => c.toUpperCase())}.`);
  }
  if (s.leaksStopped) lines.push(`Held ${plural(s.leaksStopped, 'action')} that would have sent a password, key or card number.`);
  if (s.newStoresFlagged) lines.push(`Asked you about ${plural(s.newStoresFlagged, 'payment')} to a brand-new store website.`);
  for (const sp of s.spending) {
    lines.push(`AI purchases: ${plural(sp.count, 'payment')}${sp.currency === 'unknown currency' ? '' : `, ${sp.total.toFixed(2)} ${sp.currency}`}. Receipts are in Nutus.`);
  }
  if (s.warnings) lines.push(`Warned about ${plural(s.warnings, 'tool')} or result${s.warnings === 1 ? '' : 's'} carrying hidden instructions.`);
  if (s.addonsFlagged) lines.push(`${plural(s.addonsFlagged, 'add-on')} need${s.addonsFlagged === 1 ? 's' : ''} a look.`);
  if (s.settingsChanges) lines.push(`${plural(s.settingsChanges, 'AI app settings change')} ${s.settingsChanges === 1 ? 'is' : 'are'} waiting for you to keep or undo.`);
  if (s.topTools.length) lines.push(`Most used: ${s.topTools.slice(0, 3).map((t) => `${t.tool} (${t.count})`).join(', ')}.`);
  return lines.join('\n');
}

// ---------------------------------------------------------------- weekly reminder

const reminderPath = () => nutusFile('summary.json');

/** True once a week (and remembers that it said so). */
export function weeklySummaryDue(now = Date.now()): boolean {
  const parsed = readJsonFile(reminderPath());
  const last = parsed?.ok && isRecord(parsed.value) && typeof parsed.value.lastShownAt === 'string' ? Date.parse(parsed.value.lastShownAt) : NaN;
  if (Number.isFinite(last) && now - last < 7 * 86_400_000) return false;
  try {
    ensureNutusDir();
    // The first time, just start the clock so a new install isn't greeted with an empty summary.
    writeFileAtomic(reminderPath(), `${JSON.stringify({ lastShownAt: new Date(now).toISOString() })}\n`);
  } catch {
    return false;
  }
  return Number.isFinite(last);
}
