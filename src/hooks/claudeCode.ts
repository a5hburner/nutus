import { acceptCurrentConfig } from '../watch/configs.ts';
import path from 'node:path';
import { requestApproval } from '../daemon/client.ts';
import { homeDir } from '../paths.ts';
import { applyGuards, isOutboundCategory } from '../policy/guards.ts';
import { addRule, addTemporaryAllow, classifyClaudeCodeTool, evaluate, loadPolicy } from '../policy/policy.ts';
import { recordReceipt } from '../store/receipts.ts';
import { applySpendingLimits, recordSpend } from '../policy/spending.ts';
import { logActivity } from '../store/activity.ts';
import { isRecord, previewArgs, readJsonFile, writeFileAtomic } from '../util.ts';

/**
 * Claude Code PreToolUse hook. Claude Code runs it before every tool call and
 * passes the call as JSON on stdin; the hook may print a decision.
 *
 * Nutus only ever ADDS caution here: it never prints "allow", because that
 * would skip Claude Code's own permission prompts. It prints "deny" for blocked
 * actions, waits for a dashboard answer for risky ones, and falls back to
 * Claude Code's own "ask" prompt when the dashboard is not running.
 */

type HookOutput = { stdout: string; exitCode: number };

function decision(kind: 'deny' | 'ask', reason: string): HookOutput {
  return {
    exitCode: 0,
    stdout: JSON.stringify({
      hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: kind, permissionDecisionReason: reason },
    }),
  };
}

const NO_OPINION: HookOutput = { stdout: '', exitCode: 0 };

export async function runClaudeCodeHook(stdinText: string): Promise<HookOutput> {
  let event: unknown;
  try {
    event = JSON.parse(stdinText);
  } catch {
    return NO_OPINION;
  }
  if (!isRecord(event) || typeof event.tool_name !== 'string') return NO_OPINION;
  if (event.hook_event_name && event.hook_event_name !== 'PreToolUse') return NO_OPINION;

  const { policy } = loadPolicy();
  const cls = classifyClaudeCodeTool(event.tool_name, event.tool_input);
  const base = evaluate(policy, { server: cls.server, tool: cls.tool, args: event.tool_input, classification: cls });
  const spending = applySpendingLimits(policy, { server: cls.server, tool: cls.tool, args: event.tool_input }, base);
  const charges = spending.charges;
  const isMoney = cls.category === 'money';
  const { ev, store } = await applyGuards(
    policy,
    { args: event.tool_input, outbound: claudeCodeOutbound(event.tool_name, event.tool_input, cls.category), isMoney, server: cls.server, tool: cls.tool },
    spending.ev,
  );
  const receipt = (approvedBy: 'person' | 'rule' | 'default') => {
    if (isMoney) recordReceipt({ source: 'claude-code', server: cls.server, tool: cls.tool, args: event.tool_input, approvedBy, reason: ev.reason, store });
  };
  const args = previewArgs(event.tool_input);
  const entry = { source: 'claude-code' as const, server: cls.server, tool: cls.tool, category: ev.category, args };

  if (ev.decision === 'allow') {
    if (ev.category !== 'read' && ev.category !== 'unknown') logActivity({ ...entry, outcome: 'allowed', reason: ev.reason });
    recordSpend(charges);
    receipt(ev.ruleIndex !== undefined ? 'rule' : 'default');
    return NO_OPINION;
  }
  if (ev.decision === 'deny') {
    logActivity({ ...entry, outcome: 'denied', reason: ev.reason });
    return decision('deny', `Nutus policy blocks this: ${ev.reason}`);
  }

  const answer = await requestApproval(
    { source: 'claude-code', server: cls.server, tool: cls.tool, category: ev.category, reason: ev.reason, args },
    policy.approvalTimeoutSec,
  );
  if (answer.decision === 'allow') {
    if (answer.forMinutes) addTemporaryAllow(cls.server, cls.tool, answer.forMinutes);
    if (answer.remember) addRule({ server: cls.server, tool: cls.tool, decision: 'allow', note: 'Always allowed from the dashboard.' });
    logActivity({ ...entry, outcome: 'approved', reason: ev.reason });
    recordSpend(charges);
    receipt('person');
    return NO_OPINION; // Claude Code's own permission rules still apply.
  }
  if (answer.decision === 'deny') {
    if (answer.remember) addRule({ server: cls.server, tool: cls.tool, decision: 'deny', note: 'Always blocked from the dashboard.' });
    logActivity({ ...entry, outcome: 'denied', reason: 'A person declined it.' });
    return decision('deny', 'The user declined this in Nutus. Do not retry; ask the user how to proceed.');
  }
  if (answer.decision === 'timeout') {
    logActivity({ ...entry, outcome: 'timed-out', reason: ev.reason });
    return decision('deny', 'Nobody approved this in Nutus in time, so it did not run.');
  }
  logActivity({ ...entry, outcome: 'no-approver', reason: `${answer.detail} Asked in Claude Code instead.` });
  return decision('ask', `Nutus flags this: ${ev.reason}`);
}

const NETWORK_COMMAND = /\b(curl|wget|nc|ncat|scp|sftp|ftp|rsync|ssh|telnet|http|https|xh|Invoke-WebRequest|Invoke-RestMethod)\b|https?:\/\//i;

/** Whether a Claude Code tool call sends something off this computer (for the leak guard). */
export function claudeCodeOutbound(toolName: string, input: unknown, category: string): boolean {
  if (toolName.startsWith('mcp__')) return isOutboundCategory(category as Parameters<typeof isOutboundCategory>[0]);
  if (toolName === 'WebFetch' || toolName === 'WebSearch') return true;
  if (toolName === 'Bash') {
    const command = isRecord(input) && typeof input.command === 'string' ? input.command : '';
    return NETWORK_COMMAND.test(command);
  }
  return false;
}

// ---------------------------------------------------------------- installing the hook

export function claudeSettingsPath(): string {
  return path.join(homeDir(), '.claude', 'settings.json');
}

export type HookInstallPlan = { file: string; alreadyInstalled: boolean; next: Record<string, unknown> | null; error?: string };

export function planHookInstall(nodePath: string, nutusBin: string): HookInstallPlan {
  const file = claudeSettingsPath();
  const parsed = readJsonFile(file);
  if (parsed && !parsed.ok) return { file, alreadyInstalled: false, next: null, error: `Could not read ${file}: ${parsed.error}` };
  if (parsed?.ok && parsed.hadComments) return { file, alreadyInstalled: false, next: null, error: `${file} has comments; add the hook by hand (see README).` };
  const settings = parsed?.ok && isRecord(parsed.value) ? structuredClone(parsed.value) : {};
  const hooks = isRecord(settings.hooks) ? settings.hooks : {};
  const pre = Array.isArray(hooks.PreToolUse) ? hooks.PreToolUse : [];
  const installed = pre.some(
    (m) => isRecord(m) && Array.isArray(m.hooks) && m.hooks.some((h) => isRecord(h) && typeof h.command === 'string' && h.command.includes('hook claude-code')),
  );
  if (installed) return { file, alreadyInstalled: true, next: null };
  const quote = (s: string) => (/[\s"']/.test(s) ? `"${s.replace(/"/g, '\\"')}"` : s);
  pre.push({
    matcher: '*',
    hooks: [{ type: 'command', command: `${quote(nodePath)} ${quote(nutusBin)} hook claude-code`, timeout: 120 }],
  });
  settings.hooks = { ...hooks, PreToolUse: pre };
  return { file, alreadyInstalled: false, next: settings };
}

export function applyHookInstall(plan: HookInstallPlan): void {
  if (!plan.next) return;
  writeFileAtomic(plan.file, `${JSON.stringify(plan.next, null, 2)}\n`, 0o600);
  acceptCurrentConfig(plan.file);
}
