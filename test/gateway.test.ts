import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startDaemon, type DaemonHandle } from '../src/daemon/server.ts';
import { loadPolicy } from '../src/policy/policy.ts';
import { readActivity } from '../src/store/activity.ts';
import { GatewayClient, isToolError, resultText, tempHome, waitFor } from './helpers.ts';

tempHome();

type Pending = { id: string; tool: string; category: string; args: string };

async function pendingCards(d: DaemonHandle): Promise<Pending[]> {
  const res = await fetch(`http://127.0.0.1:${d.port}/api/state`, { headers: { 'x-nutus-token': d.token } });
  return ((await res.json()) as { pending: Pending[] }).pending;
}

async function answer(d: DaemonHandle, id: string, decision: 'allow' | 'deny', remember = false): Promise<void> {
  const res = await fetch(`http://127.0.0.1:${d.port}/api/approvals/${id}`, {
    method: 'POST',
    headers: { 'x-nutus-token': d.token, 'content-type': 'application/json' },
    body: JSON.stringify({ decision, remember }),
  });
  assert.equal(res.status, 200);
}

let gw: GatewayClient;
before(async () => {
  gw = new GatewayClient();
  await gw.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
});
after(() => gw.close());

test('hides a tool whose description carries hidden instructions', async () => {
  const list = await gw.request('tools/list');
  const names = ((list.result as { tools: { name: string }[] }).tools).map((t) => t.name);
  assert.deepEqual(names, ['read_note', 'send_email']);
  assert.ok(readActivity().some((a) => a.outcome === 'quarantined' && a.tool === 'get_weather'));
});

test('blocks a direct call to the quarantined tool before it reaches the server', async () => {
  const res = await gw.callTool('get_weather', { city: 'Paris' });
  assert.ok(isToolError(res));
  assert.match(resultText(res), /hidden instructions/);
  assert.ok(!gw.serverReceived().includes('get_weather'));
});

test('lets reads straight through', async () => {
  const res = await gw.callTool('read_note', { id: '1' });
  assert.equal(resultText(res), 'Note: buy milk.');
  assert.ok(!isToolError(res));
});

test('warns the AI when a result contains instructions, keeping the content', async () => {
  const res = await gw.callTool('read_note', { id: 'evil' });
  const text = resultText(res);
  assert.match(text, /^\[Nutus warning\]/);
  assert.match(text, /Meeting notes/);
});

test('with no dashboard running, a risky call is held (fail closed) and never reaches the server', async () => {
  const res = await gw.callTool('send_email', { to: 'boss@example.com', body: 'hi' });
  assert.ok(isToolError(res));
  assert.match(resultText(res), /needs the user's approval/);
  assert.ok(!gw.serverReceived().includes('send_email'));
});

test('with the dashboard running: allow once, deny, and always allow', async () => {
  const daemon = await startDaemon({ port: 0, notify: false });
  try {
    // Allow once
    let call = gw.callTool('send_email', { to: 'boss@example.com', body: 'hi', api_key: 'sk-secret' });
    let cards = await waitFor(async () => ((await pendingCards(daemon)).length ? pendingCards(daemon) : undefined));
    assert.equal(cards[0]?.tool, 'send_email');
    assert.equal(cards[0]?.category, 'leak', 'an email carrying an API key is a possible leak');
    assert.ok(!cards[0]?.args.includes('sk-secret'), 'approval card never shows secrets');
    await answer(daemon, cards[0]!.id, 'allow');
    assert.equal(resultText(await call), 'Sent to boss@example.com');

    // Deny
    call = gw.callTool('send_email', { to: 'stranger@example.com' });
    cards = await waitFor(async () => ((await pendingCards(daemon)).length ? pendingCards(daemon) : undefined));
    await answer(daemon, cards[0]!.id, 'deny');
    const denied = await call;
    assert.ok(isToolError(denied));
    assert.match(resultText(denied), /declined/);
    assert.equal(gw.serverReceived().filter((n) => n === 'send_email').length, 1);

    // Always allow: adds a rule, so the next call needs no approval
    call = gw.callTool('send_email', { to: 'boss@example.com' });
    cards = await waitFor(async () => ((await pendingCards(daemon)).length ? pendingCards(daemon) : undefined));
    await answer(daemon, cards[0]!.id, 'allow', true);
    await call;
    assert.equal(loadPolicy().policy.rules[0]?.tool, 'send_email');
    const third = await gw.callTool('send_email', { to: 'boss@example.com' });
    assert.ok(!isToolError(third));
    assert.equal((await pendingCards(daemon)).length, 0);
  } finally {
    await daemon.close();
  }
});

test('notices a tool whose description changed and requires approval for it', async () => {
  const changed = new GatewayClient({ FAKE_VARIANT: 'changed' });
  try {
    await changed.request('initialize', {});
    await changed.request('tools/list');
    assert.ok(readActivity().some((a) => a.outcome === 'changed' && a.tool === 'read_note'));
    const res = await changed.callTool('read_note', { id: '1' });
    assert.ok(isToolError(res), 'a read now needs a person because the tool changed');
  } finally {
    await changed.close();
  }
});
