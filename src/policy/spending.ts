import { ensureNutusDir, nutusFile } from '../paths.ts';
import { globMatch, isRecord, readJsonFile, writeFileAtomic } from '../util.ts';
import type { Decision, Evaluation, Policy, SpendingLimit } from './policy.ts';

/**
 * Spending limits: per-payment and per-day caps on what agents may spend.
 *
 * Amounts are read from common argument names. When a money action's amount
 * can't be read, Nutus asks a person rather than guessing. Spending is
 * counted only for actions that actually went ahead.
 */

const AMOUNT_KEYS = ['amount', 'total', 'total_amount', 'totalamount', 'price', 'cost', 'value', 'sum', 'subtotal', 'unit_amount', 'amount_cents', 'cents', 'amount_in_cents'];

/** Finds a payment amount in tool arguments. Returns it in currency units, or null. */
export function extractAmount(args: unknown, amountInCents = false): number | null {
  const search = (obj: unknown, depth: number): number | null => {
    if (!isRecord(obj) || depth > 3) return null;
    const entries = Object.entries(obj);
    for (const key of AMOUNT_KEYS) {
      const hit = entries.find(([k]) => k.toLowerCase().replace(/-/g, '_') === key);
      if (!hit) continue;
      const raw = hit[1];
      const n = typeof raw === 'number' ? raw : typeof raw === 'string' ? Number(raw.replace(/[^0-9.\-]/g, '')) : NaN;
      if (!Number.isFinite(n) || raw === '') continue;
      const cents = amountInCents || /cents/.test(key);
      return Math.abs(cents ? n / 100 : n);
    }
    for (const [, v] of entries) {
      const nested = search(v, depth + 1);
      if (nested !== null) return nested;
    }
    return null;
  };
  return search(args, 0);
}

const today = () => new Date().toISOString().slice(0, 10);
const ledgerPath = () => nutusFile('spending.json');

function limitKey(l: SpendingLimit): string {
  return `${l.server ?? '*'}|${l.tool ?? '*'}`;
}

function readLedger(): Record<string, number> {
  const parsed = readJsonFile(ledgerPath());
  if (!parsed?.ok || !isRecord(parsed.value) || parsed.value.date !== today() || !isRecord(parsed.value.spent)) return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(parsed.value.spent)) if (typeof v === 'number') out[k] = v;
  return out;
}

export function spentToday(limit: SpendingLimit): number {
  return readLedger()[limitKey(limit)] ?? 0;
}

/** Records money that was actually spent against every limit it falls under. */
export function recordSpend(charges: Charge[]): void {
  if (charges.length === 0) return;
  const spent = readLedger();
  for (const c of charges) spent[c.key] = Math.round(((spent[c.key] ?? 0) + c.amount) * 100) / 100;
  ensureNutusDir();
  writeFileAtomic(ledgerPath(), `${JSON.stringify({ date: today(), spent }, null, 2)}\n`);
}

export type Charge = { key: string; amount: number };

const RANK: Record<Decision, number> = { allow: 0, ask: 1, deny: 2 };
const stricter = (a: Decision, b: Decision): Decision => (RANK[b] > RANK[a] ? b : a);
const money = (n: number) => `$${n.toLocaleString('en-US', { minimumFractionDigits: n % 1 ? 2 : 0, maximumFractionDigits: 2 })}`;

/**
 * Applies the spending limits that match a money action. Returns the (possibly
 * stricter) evaluation and the charges to record if the action goes ahead.
 */
export function applySpendingLimits(
  policy: Policy,
  ctx: { server: string; tool: string; args: unknown },
  ev: Evaluation,
): { ev: Evaluation; charges: Charge[] } {
  if (ev.category !== 'money' || ev.decision === 'deny') return { ev, charges: [] };
  const limits = policy.spendingLimits.filter(
    (l) => (!l.server || globMatch(l.server, ctx.server)) && (!l.tool || globMatch(l.tool, ctx.tool)),
  );
  if (limits.length === 0) return { ev, charges: [] };

  let decision: Decision = ev.decision;
  const reasons: string[] = [];
  const charges: Charge[] = [];
  for (const l of limits) {
    const amount = extractAmount(ctx.args, l.amountInCents);
    if (amount === null) {
      decision = stricter(decision, 'ask');
      reasons.push('Nutus could not tell how much this spends, so it needs your OK.');
      continue;
    }
    const over = l.overLimit ?? 'ask';
    if (l.perAction !== undefined && amount > l.perAction) {
      decision = stricter(decision, over);
      reasons.push(`${money(amount)} is over your ${money(l.perAction)} per-payment limit.`);
    }
    const spent = spentToday(l);
    if (l.perDay !== undefined && spent + amount > l.perDay) {
      decision = stricter(decision, over);
      reasons.push(`${money(amount)} would go over your ${money(l.perDay)} daily limit (${money(spent)} spent today).`);
    }
    charges.push({ key: limitKey(l), amount });
  }
  if (reasons.length === 0) {
    return { ev: { ...ev, reason: `${ev.reason} Within your spending limits.` }, charges };
  }
  return { ev: { ...ev, decision, reason: reasons.join(' ') }, charges };
}
