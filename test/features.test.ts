import assert from 'node:assert/strict';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { startDaemon, type DaemonHandle } from '../src/daemon/server.ts';
import { DEFAULT_POLICY, classifyToolCall, evaluate, loadPolicy, type Policy } from '../src/policy/policy.ts';
import { applySpendingLimits, extractAmount, recordSpend } from '../src/policy/spending.ts';
import { parsePluginkit, scanFirefox } from '../src/scan/extensions.ts';
import { activityToCsv, logActivity } from '../src/store/activity.ts';
import { tempHome, writeJson } from './helpers.ts';

const home = tempHome();

function money(policy: Policy, tool: string, args: unknown, server = 'shop') {
  const base = evaluate(policy, { server, tool, args, classification: classifyToolCall(tool, args) });
  return applySpendingLimits(policy, { server, tool, args }, base);
}

test('reads payment amounts from common argument names', () => {
  assert.equal(extractAmount({ amount: 12.5 }), 12.5);
  assert.equal(extractAmount({ price: '$1,299.00' }), 1299);
  assert.equal(extractAmount({ amount_cents: 2500 }), 25);
  assert.equal(extractAmount({ amount: 2500 }, true), 25);
  assert.equal(extractAmount({ order: { total: 40 } }), 40);
  assert.equal(extractAmount({ to: 'x' }), null);
});

test('spending limits: per payment, per day, unknown amounts, and deny', () => {
  const policy: Policy = {
    ...structuredClone(DEFAULT_POLICY),
    categories: { ...DEFAULT_POLICY.categories, money: 'allow' },
    spendingLimits: [{ server: 'shop', perAction: 100, perDay: 150 }],
  };
  // Within limits: money is allowed by this policy.
  const ok = money(policy, 'purchase_item', { amount: 60 });
  assert.equal(ok.ev.decision, 'allow');
  recordSpend(ok.charges);

  // Over the per-payment cap: needs a person.
  assert.equal(money(policy, 'purchase_item', { amount: 120 }).ev.decision, 'ask');
  // Within per-payment, but over the day (60 already spent).
  const day = money(policy, 'purchase_item', { amount: 95 });
  assert.equal(day.ev.decision, 'ask');
  assert.match(day.ev.reason, /daily limit \(\$60 spent today\)/);
  // Amount unknown: ask rather than guess.
  assert.equal(money(policy, 'purchase_item', { sku: 'x' }).ev.decision, 'ask');
  // Other servers are not covered by this limit.
  assert.equal(money(policy, 'purchase_item', { amount: 999 }, 'other').ev.decision, 'allow');
  // A hard limit blocks.
  policy.spendingLimits[0]!.overLimit = 'deny';
  assert.equal(money(policy, 'purchase_item', { amount: 120 }).ev.decision, 'deny');
});

test('CSV export escapes commas, quotes and spreadsheet formulas', () => {
  const csv = activityToCsv([
    { ts: '2026-12-10T10:00:00.000Z', source: 'gateway', server: 'gmail', tool: 'send_email', outcome: 'denied', reason: 'He said "no", twice', args: '=HYPERLINK("x")' },
  ]);
  const row = csv.split('\r\n')[1]!;
  assert.match(row, /"He said ""no"", twice"/);
  assert.match(row, /"'=HYPERLINK\(""x""\)"/);
});

test('finds AI add-ons in Firefox and skips built-in ones', () => {
  process.env.NUTUS_PLATFORM = 'darwin';
  writeJson(path.join(home, 'Library', 'Application Support', 'Firefox', 'Profiles', 'abc.default', 'extensions.json'), {
    addons: [
      { id: 'ai@x', type: 'extension', location: 'app-profile', version: '2.0', defaultLocale: { name: 'ChatGPT Sidebar' }, userPermissions: { permissions: ['tabs', 'cookies'], origins: ['<all_urls>'] } },
      { id: 'builtin@mozilla', type: 'extension', location: 'app-builtin', defaultLocale: { name: 'AI Chatbot' } },
      { id: 'theme@x', type: 'theme', defaultLocale: { name: 'AI Theme' } },
    ],
  });
  const found = scanFirefox();
  assert.equal(found.length, 1);
  assert.equal(found[0]!.name, 'ChatGPT Sidebar');
  assert.equal(found[0]!.risk, 'high');
  delete process.env.NUTUS_PLATFORM;
});

test('reads the Safari extension list from pluginkit output', () => {
  const sample = [
    '+    com.example.Writer.Extension(1.4)',
    '\t            Path = /Applications/AI Writer.app/Contents/PlugIns/Writer Extension.appex',
    '\t            UUID = 1234',
    '\t    Display Name = AI Writer',
    '     com.example.Other(2.0)',
    '\t            Path = /Applications/Other.app/Contents/PlugIns/Other.appex',
  ].join('\n');
  const parsed = parsePluginkit(sample);
  assert.deepEqual(parsed.map((p) => [p.id, p.version, p.name]), [['com.example.Writer.Extension', '1.4', 'AI Writer'], ['com.example.Other', '2.0', '']]);
  assert.equal(parsed[0]!.path, '/Applications/AI Writer.app/Contents/PlugIns/Writer Extension.appex');
});

let d: DaemonHandle;
before(async () => {
  d = await startDaemon({ port: 0, notify: false });
});
after(() => d.close());

async function api(method: string, p: string, body?: unknown) {
  const res = await fetch(`http://127.0.0.1:${d.port}${p}`, {
    method,
    headers: { 'x-nutus-token': d.token, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, text: await res.text(), headers: res.headers };
}

test('rules and settings can be changed through the API, with validation', async () => {
  assert.equal((await api('POST', '/api/rules', { server: 'gmail', tool: 'send_*', decision: 'allow', argsMatch: '@mycompany\\.com' })).status, 200);
  assert.equal((await api('POST', '/api/rules', { decision: 'sure' })).status, 400);
  assert.equal((await api('POST', '/api/rules', { decision: 'deny', argsMatch: '(' })).status, 400);
  assert.equal((await api('PUT', '/api/settings', { categories: { write: 'ask' }, spendingLimits: [{ perDay: 200 }], failClosed: true })).status, 200);
  assert.equal((await api('PUT', '/api/settings', { spendingLimits: [{ server: 'x' }] })).status, 400);
  assert.equal((await api('PUT', '/api/settings', { categories: { nope: 'ask' } })).status, 400);

  const { policy } = loadPolicy();
  assert.equal(policy.rules[0]?.tool, 'send_*');
  assert.equal(policy.categories.write, 'ask');
  assert.equal(policy.spendingLimits[0]?.perDay, 200);

  const state = JSON.parse((await api('GET', '/api/state')).text) as { policy: { spendingLimits: { spentToday: number }[] } };
  assert.equal(typeof state.policy.spendingLimits[0]?.spentToday, 'number');
});

test('exports the activity log as CSV and JSON', async () => {
  logActivity({ source: 'gateway', server: 'bank', tool: 'wire_transfer', outcome: 'denied', reason: 'Stopped.' });
  const csv = await api('GET', '/api/export?days=7');
  assert.equal(csv.status, 200);
  assert.match(csv.headers.get('content-type') ?? '', /text\/csv/);
  assert.match(csv.headers.get('content-disposition') ?? '', /attachment; filename="nutus-activity-/);
  assert.match(csv.text, /bank,wire_transfer/);
  const json = JSON.parse((await api('GET', '/api/export?format=json')).text) as { tool?: string }[];
  assert.ok(json.some((e) => e.tool === 'wire_transfer'));
});
