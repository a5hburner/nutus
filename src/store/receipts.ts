import crypto from 'node:crypto';
import fs from 'node:fs';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { merchantOf, type StoreCheck } from '../detect/merchant.ts';
import { extractAmount } from '../policy/spending.ts';
import { isRecord, previewArgs } from '../util.ts';

/**
 * Receipts for purchases and payments made by AI. Each one records what was
 * approved, by whom, how much, to which store, and when: the evidence a person
 * needs if they later dispute a charge an AI made.
 *
 * A receipt means Nutus let the action through to the tool; whether the store
 * then charged is up to the store, which the receipt says.
 */

export type Receipt = {
  id: string;
  ts: string;
  source: 'gateway' | 'claude-code';
  server: string;
  tool: string;
  amount: number | null;
  currency: string | null;
  merchant: string | null;
  domain: string | null;
  /** Age of the store's website in days when it was checked. */
  storeAgeDays: number | null;
  /** Who said yes: a person in Nutus, one of their rules, or the default for this kind of action. */
  approvedBy: 'person' | 'rule' | 'default';
  reason: string;
  args: string;
};

const MAX_BYTES = 5 * 1024 * 1024;
export const receiptsPath = () => nutusFile('receipts.jsonl');

function currencyOf(args: unknown): string | null {
  const visit = (obj: unknown, depth: number): string | null => {
    if (!isRecord(obj) || depth > 3) return null;
    for (const [k, v] of Object.entries(obj)) {
      if (/^currency(_code)?$/i.test(k) && typeof v === 'string' && /^[a-z]{3}$/i.test(v.trim())) return v.trim().toUpperCase();
    }
    for (const v of Object.values(obj)) {
      const nested = visit(v, depth + 1);
      if (nested) return nested;
    }
    return null;
  };
  return visit(args, 0);
}

export function recordReceipt(input: {
  source: Receipt['source'];
  server: string;
  tool: string;
  args: unknown;
  approvedBy: Receipt['approvedBy'];
  reason: string;
  store?: StoreCheck | null;
  amountInCents?: boolean;
}): Receipt | null {
  const merchant = merchantOf(input.args);
  const receipt: Receipt = {
    id: crypto.randomUUID(),
    ts: new Date().toISOString(),
    source: input.source,
    server: input.server,
    tool: input.tool,
    amount: extractAmount(input.args, input.amountInCents),
    currency: currencyOf(input.args),
    merchant: merchant.name ?? null,
    domain: input.store?.domain ?? merchant.domain ?? null,
    storeAgeDays: input.store?.ageDays ?? null,
    approvedBy: input.approvedBy,
    reason: input.reason.slice(0, 300),
    args: previewArgs(input.args, 1000),
  };
  try {
    ensureNutusDir();
    const file = receiptsPath();
    try {
      if (fs.statSync(file).size > MAX_BYTES) fs.renameSync(file, `${file}.1`);
    } catch {
      // no file yet
    }
    fs.appendFileSync(file, `${JSON.stringify(receipt)}\n`, { mode: 0o600 });
    return receipt;
  } catch {
    return null;
  }
}

export function readReceipts(sinceDays = 3650): Receipt[] {
  const since = Date.now() - sinceDays * 86_400_000;
  let text = '';
  try {
    text = fs.readFileSync(receiptsPath(), 'utf8');
  } catch {
    return [];
  }
  const out: Receipt[] = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      const r = JSON.parse(line) as Receipt;
      if (Date.parse(r.ts) >= since) out.push(r);
    } catch {
      // skip a damaged line
    }
  }
  return out.reverse(); // newest first
}

const csvCell = (v: unknown): string => {
  let s = v === null || v === undefined ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // keep spreadsheets from running it as a formula
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function receiptsToCsv(receipts: Receipt[]): string {
  const head = ['Time', 'Amount', 'Currency', 'Store', 'Website', 'Website age (days)', 'Approved by', 'AI tool', 'Tool server', 'Why', 'Details', 'Receipt ID'];
  const rows = receipts.map((r) => [r.ts, r.amount, r.currency, r.merchant, r.domain, r.storeAgeDays, r.approvedBy, r.tool, r.server, r.reason, r.args, r.id]);
  return [head, ...rows].map((row) => row.map(csvCell).join(',')).join('\n') + '\n';
}
