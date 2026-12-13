import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { buildReport } from '../src/scan/report.ts';
import { applyPlan, planProtect } from '../src/protect/protect.ts';
import { isPinned, runnerPackage } from '../src/scan/risk.ts';
import { parseJsonc } from '../src/util.ts';
import { tempHome, writeJson } from './helpers.ts';

process.env.NUTUS_PLATFORM = 'darwin';
const home = tempHome();
const project = path.join(home, 'project');
fs.mkdirSync(project, { recursive: true });

const claudeDesktop = path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
const cursor = path.join(home, '.cursor', 'mcp.json');

writeJson(claudeDesktop, {
  otherSetting: true,
  mcpServers: {
    filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', home] },
    stripe: { command: 'npx', args: ['-y', '@stripe/mcp@0.2.4', '--tools=all'], env: { STRIPE_SECRET_KEY: 'sk_live_do_not_print' } },
    remote: { url: 'http://tools.example.com/mcp' },
  },
});
writeJson(cursor, { mcpServers: { github: { command: 'docker', args: ['run', '-i', '--rm', 'ghcr.io/github/github-mcp-server'] } } });

const ext = path.join(home, 'Library', 'Application Support', 'Google', 'Chrome', 'Default', 'Extensions', 'abcdef', '1.2.0_0');
writeJson(path.join(ext, 'manifest.json'), {
  name: '__MSG_appName__',
  default_locale: 'en',
  version: '1.2.0',
  permissions: ['tabs', 'cookies'],
  host_permissions: ['<all_urls>'],
});
writeJson(path.join(ext, '_locales', 'en', 'messages.json'), { appName: { message: 'Super AI Summarizer' } });
writeJson(path.join(home, 'Library', 'Application Support', 'Google', 'Chrome', 'Default', 'Extensions', 'zzz', '3.0', 'manifest.json'), {
  name: 'Tab Colors',
  version: '3.0',
  permissions: ['tabs'],
});

test('finds AI apps, their tool servers and risks', () => {
  const r = buildReport({ cwd: project });
  assert.equal(r.summary.servers, 4);
  const byName = Object.fromEntries(r.servers.map((s) => [s.name, s]));

  const fsServer = byName.filesystem!;
  assert.ok(fsServer.capabilities.includes('files'));
  assert.ok(fsServer.findings.some((f) => f.code === 'unpinned'));
  assert.ok(fsServer.findings.some((f) => f.code === 'broad-files'));
  assert.equal(fsServer.risk, 'high');

  const stripe = byName.stripe!;
  assert.ok(stripe.capabilities.includes('money'));
  assert.ok(!stripe.findings.some((f) => f.code === 'unpinned'), 'pinned version is not flagged');
  assert.deepEqual(stripe.credentialNames, ['STRIPE_SECRET_KEY']);

  assert.ok(byName.remote!.findings.some((f) => f.code === 'unencrypted'));
  assert.equal(byName.github!.client, 'Cursor');
  assert.equal(r.summary.unprotected, 3);
});

test('never puts credential values in the report', () => {
  const json = JSON.stringify(buildReport({ cwd: project }));
  assert.ok(!json.includes('sk_live_do_not_print'));
});

test('finds AI browser extensions, resolving localized names, and skips the rest', () => {
  const r = buildReport({ cwd: project });
  assert.equal(r.extensions.length, 1);
  const e = r.extensions[0]!;
  assert.equal(e.name, 'Super AI Summarizer');
  assert.equal(e.risk, 'high');
  assert.ok(e.access.includes('every website you visit'));
});

test('protect plans, backs up, rewrites and undoes', () => {
  const opts = { nodePath: '/usr/local/bin/node', nutusBin: '/opt/nutus/bin/nutus.js', cwd: project };
  const plan = planProtect(opts);
  assert.equal(plan.changes.length, 3);
  assert.ok(plan.skipped.some((s) => s.server === 'remote'));

  const before = fs.readFileSync(claudeDesktop, 'utf8');
  const backups = applyPlan(plan);
  assert.equal(backups.length, 2);
  assert.equal(fs.readFileSync(backups.find((b) => b.includes('claude_desktop_config'))!, 'utf8'), before);

  const after = JSON.parse(fs.readFileSync(claudeDesktop, 'utf8'));
  assert.equal(after.otherSetting, true, 'other settings are kept');
  assert.deepEqual(after.mcpServers.stripe.args.slice(0, 5), ['/opt/nutus/bin/nutus.js', 'wrap', '--server', 'stripe', '--']);
  assert.equal(after.mcpServers.stripe.env.STRIPE_SECRET_KEY, 'sk_live_do_not_print', 'env is untouched');
  assert.equal(buildReport({ cwd: project }).summary.unprotected, 0);
  assert.equal(planProtect(opts).changes.length, 0, 'running again changes nothing');

  applyPlan(planProtect({ ...opts, undo: true }));
  assert.deepEqual(JSON.parse(fs.readFileSync(claudeDesktop, 'utf8')).mcpServers, JSON.parse(before).mcpServers);
});

test('package pinning and JSONC parsing', () => {
  assert.equal(runnerPackage('npx', ['-y', '@scope/pkg@1.0.0']), '@scope/pkg@1.0.0');
  assert.equal(isPinned('@scope/pkg@1.0.0'), true);
  assert.equal(isPinned('@scope/pkg'), false);
  assert.equal(isPinned('pkg@latest'), false);
  assert.equal(isPinned('mcp-server-fetch==2025.1.1'), true);
  const parsed = parseJsonc('{\n // note\n "servers": { "a": { "url": "https://x//y" }, },\n}');
  assert.ok(parsed.ok && parsed.hadComments);
  assert.deepEqual(parsed.ok && parsed.value, { servers: { a: { url: 'https://x//y' } } });
});
