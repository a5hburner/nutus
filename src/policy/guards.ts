import { checkStore, type StoreCheck } from '../detect/merchant.ts';
import { describeSecrets, findSecrets } from '../detect/secrets.ts';
import type { Category, Evaluation, Policy } from './policy.ts';

/**
 * Checks that run after the policy decided, and can only make a decision
 * stricter, never looser:
 *
 *  - leak guard: an outbound action carrying a password, key or card number
 *    needs the "leak" decision (ask by default), even if a rule allows the tool;
 *  - new-store check: a payment to a store whose website is newer than
 *    policy.newStoreDays needs a person.
 */

export type GuardResult = { ev: Evaluation; store: StoreCheck | null; leaked: string | null };

const RANK: Record<Evaluation['decision'], number> = { allow: 0, ask: 1, deny: 2 };
const stricter = (a: Evaluation['decision'], b: Evaluation['decision']) => (RANK[a] >= RANK[b] ? a : b);

/** Categories of MCP tool call that send something out of this computer. */
export function isOutboundCategory(category: Category): boolean {
  return category !== 'read' && category !== 'secrets';
}

export async function applyGuards(
  policy: Policy,
  ctx: { args: unknown; outbound: boolean; isMoney: boolean; server: string; tool: string },
  ev: Evaluation,
): Promise<GuardResult> {
  let out = ev;
  let leaked: string | null = null;
  let store: StoreCheck | null = null;

  if (ctx.outbound && out.decision !== 'deny') {
    const found = findSecrets(JSON.stringify(ctx.args ?? {}));
    if (found.length > 0) {
      leaked = describeSecrets(found);
      const decision = stricter(out.decision, policy.categories.leak);
      if (decision !== out.decision || out.category !== 'leak') {
        out = { decision, category: 'leak', reason: `It would send ${leaked} to ${ctx.server} (${ctx.tool}). Check it is meant to leave this computer.` };
      }
    }
  }

  if (ctx.isMoney && policy.checkNewStores && out.decision !== 'deny') {
    store = await checkStore(ctx.args, policy.newStoreDays);
    if (store?.isNew) {
      const age = store.ageDays === 0 ? 'today' : `${store.ageDays} day${store.ageDays === 1 ? '' : 's'} ago`;
      const note = `The store's website, ${store.domain}, was registered ${age}. Brand-new sites are often fake stores.`;
      out = { ...out, decision: stricter(out.decision, 'ask'), reason: out.decision === 'allow' ? note : `${out.reason} ${note}` };
    }
  }

  return { ev: out, store, leaked };
}

// ---------------------------------------------------------------- answers

/** A person's answer to an approval card. */
export type Choice = { decision: 'allow' | 'deny'; remember: boolean; forMinutes?: number };

/** Validates an answer from the dashboard, the Mac app, a phone or the relay. */
export function parseChoice(v: unknown): Choice | null {
  if (typeof v !== 'object' || v === null) return null;
  const o = v as Record<string, unknown>;
  if (o.decision !== 'allow' && o.decision !== 'deny') return null;
  const choice: Choice = { decision: o.decision, remember: o.remember === true };
  const m = o.forMinutes;
  if (o.decision === 'allow' && !choice.remember && typeof m === 'number' && Number.isInteger(m) && m >= 1 && m <= 24 * 60) {
    choice.forMinutes = m;
  }
  return choice;
}
