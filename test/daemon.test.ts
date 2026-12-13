import assert from 'node:assert/strict';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { startDaemon, type DaemonHandle } from '../src/daemon/server.ts';
import { daemonInfoPath } from '../src/daemon/client.ts';
import { runClaudeCodeHook } from '../src/hooks/claudeCode.ts';
import { BIN, tempHome } from './helpers.ts';

const home = tempHome();
let d: DaemonHandle;
before(async () => {
  d = await startDaemon({ port: 0, notify: false });
});
after(() => d.close());

function raw(pathname: string, headers: Record<string, string>): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: d.port, path: pathname, headers }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on('error', reject);
    req.end();
  });
}

test('API needs the token', async () => {
  assert.equal((await fetch(`http://127.0.0.1:${d.port}/api/state`)).status, 401);
  assert.equal((await fetch(`http://127.0.0.1:${d.port}/api/state`, { headers: { 'x-nutus-token': 'wrong' } })).status, 401);
  assert.equal((await fetch(`http://127.0.0.1:${d.port}/api/state`, { headers: { 'x-nutus-token': d.token } })).status, 200);
});

test('rejects other Host names (DNS rebinding) and other origins', async () => {
  assert.equal(await raw('/api/state', { host: `evil.example:${d.port}`, 'x-nutus-token': d.token }), 421);
  assert.equal(await raw('/api/state', { host: `127.0.0.1:${d.port}`, origin: 'https://evil.example', 'x-nutus-token': d.token }), 403);
});

test('serves the dashboard with a strict content security policy', async () => {
  const res = await fetch(`http://127.0.0.1:${d.port}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy') ?? '', /script-src 'self'/);
  assert.match(await res.text(), /<title>Nutus<\/title>/);
});

test('daemon address file is private to the user', () => {
  const mode = fs.statSync(daemonInfoPath()).mode & 0o777;
  assert.equal(mode, 0o600);
});

test('Claude Code hook: says nothing for safe actions, so Claude Code\'s own rules apply', async () => {
  const out = await runClaudeCodeHook(JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/repo/README.md' } }));
  assert.equal(out.stdout, '');
});

test('Claude Code hook: risky action waits for the dashboard and is denied when declined', async () => {
  const pending = runClaudeCodeHook(JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'rm -rf ./data' } }));
  let card: { id: string } | undefined;
  for (let i = 0; i < 100 && !card; i++) {
    const state = (await (await fetch(`http://127.0.0.1:${d.port}/api/state`, { headers: { 'x-nutus-token': d.token } })).json()) as { pending: { id: string }[] };
    card = state.pending[0];
    if (!card) await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(card);
  await fetch(`http://127.0.0.1:${d.port}/api/approvals/${card.id}`, {
    method: 'POST',
    headers: { 'x-nutus-token': d.token, 'content-type': 'application/json' },
    body: JSON.stringify({ decision: 'deny' }),
  });
  const out = JSON.parse((await pending).stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
});

test('Claude Code hook as a process, with no dashboard: falls back to Claude Code\'s own prompt', () => {
  const env = { ...process.env, NUTUS_HOME: path.join(home, 'other-nutus') };
  const r = spawnSync(process.execPath, [BIN, 'hook', 'claude-code'], {
    input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'mcp__stripe__create_refund', tool_input: { amount: 500 } }),
    env,
    encoding: 'utf8',
  });
  assert.equal(r.status, 0);
  const out = JSON.parse(r.stdout);
  assert.equal(out.hookSpecificOutput.permissionDecision, 'ask');
  assert.match(out.hookSpecificOutput.permissionDecisionReason, /money/);
});

test('Claude Code hook never breaks Claude Code on bad input', () => {
  const r = spawnSync(process.execPath, [BIN, 'hook', 'claude-code'], { input: 'not json', encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '');
});
