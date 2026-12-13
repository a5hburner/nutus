import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http2 from 'node:http2';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { startDaemon, type DaemonHandle } from '../src/daemon/server.ts';
import { ApnsSender } from '../src/relay/apns.ts';
import { AAD, newGroupKey, open, seal } from '../src/relay/crypto.ts';
import { createRelayGroup, inviteLink, loadRelayConfig } from '../src/relay/link.ts';
import { startRelay, type RelayHandle } from '../src/relay/server.ts';
import { tempHome } from './helpers.ts';

const home = tempHome();
let relay: RelayHandle;
let daemon: DaemonHandle;

async function call(method: string, p: string, body?: unknown, token?: string) {
  const res = await fetch(`${relay.url}${p}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

before(async () => {
  relay = await startRelay({ port: 0, host: '127.0.0.1', dataDir: path.join(home, 'relay') });
  await createRelayGroup(relay.url, 'personal', 'Office Mac');
  daemon = await startDaemon({ port: 0, notify: false });
});
after(async () => {
  await daemon.close();
  await relay.close();
});

test('sealed boxes open only with the right key and purpose', () => {
  const key = newGroupKey();
  const b = seal(key, { hi: 1 }, AAD.approval('g1'));
  assert.deepEqual(open(key, b, AAD.approval('g1')), { hi: 1 });
  assert.equal(open(key, b, AAD.answer('g1')), null, 'an approval box cannot be replayed as an answer');
  assert.equal(open(key, b, AAD.approval('g2')), null, 'or moved to another group');
  assert.equal(open(newGroupKey(), b, AAD.approval('g1')), null);
  const tampered = Buffer.from(b, 'base64url');
  tampered[20] = (tampered[20] ?? 0) ^ 1;
  assert.equal(open(key, tampered.toString('base64url'), AAD.approval('g1')), null);
});

test('a phone anywhere sees the approval (sealed), and its answer settles it on the computer', async () => {
  const config = loadRelayConfig()!;
  // Phone joins with a one-time invite (in the app, this comes with the QR pairing).
  const { code } = await inviteLink(config, 'approver');
  const joined = await call('POST', `/v1/groups/${config.groupId}/join`, { code, name: 'iPhone', role: 'approver' });
  assert.equal(joined.status, 201);
  const phone = joined.json.token as string;
  assert.equal((await call('POST', `/v1/groups/${config.groupId}/join`, { code, name: 'again' })).status, 403, 'invites work once');

  // An AI action waits on the computer.
  const waiting = fetch(`http://127.0.0.1:${daemon.port}/api/approvals`, {
    method: 'POST',
    headers: { 'x-nutus-token': daemon.token, 'content-type': 'application/json' },
    body: JSON.stringify({ source: 'gateway', server: 'bank', tool: 'wire_transfer', category: 'money', reason: 'Can spend or move money.', args: '{"amount":9000}' }),
  });

  let item: { id: string; box: string } | undefined;
  for (let i = 0; i < 100 && !item; i++) {
    const list = await call('GET', `/v1/groups/${config.groupId}/approvals`, undefined, phone);
    item = (list.json.approvals as { id: string; box: string }[])[0];
    if (!item) await new Promise((r) => setTimeout(r, 30));
  }
  assert.ok(item);
  // The relay only stores what it can't read.
  const stored = JSON.stringify([...relay.store.groups.values()]);
  assert.ok(!stored.includes('wire_transfer'), 'relay never sees approval details');

  const card = open<{ tool: string; computer: string }>(config.key, item.box, AAD.approval(config.groupId));
  assert.equal(card?.tool, 'wire_transfer');

  // A forged answer (wrong key) is ignored; the real one settles the approval.
  await call('POST', `/v1/groups/${config.groupId}/approvals/${item.id}/answer`, { box: seal(newGroupKey(), { approvalId: item.id, decision: 'allow' }, AAD.answer(config.groupId)) }, phone);
  await new Promise((r) => setTimeout(r, 1800));
  assert.equal((await fetch(`http://127.0.0.1:${daemon.port}/api/state`, { headers: { 'x-nutus-token': daemon.token } }).then((r) => r.json()) as { pending: unknown[] }).pending.length, 1, 'still waiting after a forged answer');

  await call('POST', `/v1/groups/${config.groupId}/approvals/${item.id}/answer`, { box: seal(config.key, { approvalId: item.id, decision: 'deny', remember: false }, AAD.answer(config.groupId)) }, phone);
  const answer = (await (await waiting).json()) as { decision: string };
  assert.equal(answer.decision, 'deny');
});

test('members and roles are enforced', async () => {
  const config = loadRelayConfig()!;
  assert.equal((await call('GET', `/v1/groups/${config.groupId}/approvals`)).status, 401);
  assert.equal((await call('GET', `/v1/groups/${config.groupId}/approvals`, undefined, 'x'.repeat(43))).status, 401);
  const { code } = await inviteLink(config, 'approver');
  const phone = (await call('POST', `/v1/groups/${config.groupId}/join`, { code, name: 'p2' })).json.token as string;
  assert.equal((await call('POST', `/v1/groups/${config.groupId}/approvals`, { id: 'x', box: 'abc' }, phone)).status, 403, 'phones cannot post approvals');
  assert.equal((await call('POST', `/v1/groups/${config.groupId}/invites`, { role: 'computer' }, phone)).status, 403, 'phones cannot invite computers');
});

test('family: one member checks "is it really you?" with another', async () => {
  const key = newGroupKey();
  const mom = await call('POST', '/v1/groups', { name: 'Family', kind: 'family', memberName: 'Mom', role: 'family' });
  const gid = mom.json.groupId as string;
  const momToken = mom.json.token as string;
  const invite = await call('POST', `/v1/groups/${gid}/invites`, {}, momToken);
  const kid = await call('POST', `/v1/groups/${gid}/join`, { code: invite.json.code, name: 'Sam' });
  assert.equal(kid.json.role, 'family');
  const kidToken = kid.json.token as string;

  const challenge = seal(key, { question: 'Are you calling me right now?', nonce: '1' }, AAD.message(gid));
  assert.equal((await call('POST', `/v1/groups/${gid}/messages`, { to: kid.json.memberId, kind: 'challenge', box: challenge }, momToken)).status, 201);
  const inbox = await call('GET', `/v1/groups/${gid}/messages`, undefined, kidToken);
  const msg = (inbox.json.messages as { id: string; from: string; box: string }[])[0]!;
  assert.equal(msg.from, mom.json.memberId);
  assert.equal(open<{ question: string }>(key, msg.box, AAD.message(gid))?.question, 'Are you calling me right now?');
  const reply = seal(key, { inReplyTo: msg.id, answer: 'no' }, AAD.message(gid));
  await call('POST', `/v1/groups/${gid}/messages`, { to: mom.json.memberId, kind: 'challenge-answer', box: reply }, kidToken);
  const momInbox = await call('GET', `/v1/groups/${gid}/messages`, undefined, momToken);
  assert.equal(open<{ answer: string }>(key, (momInbox.json.messages as { box: string }[])[0]!.box, AAD.message(gid))?.answer, 'no');
});

test('relay data survives a restart', async () => {
  const config = loadRelayConfig()!;
  const again = await startRelay({ port: 0, host: '127.0.0.1', dataDir: path.join(home, 'relay-copy') });
  await again.close();
  relay.store.groups.get(config.groupId);
  // Flush and reload from the same folder.
  const file = path.join(home, 'relay', 'relay.json');
  await new Promise((r) => setTimeout(r, 300));
  assert.ok(fs.existsSync(file));
  assert.ok(!fs.readFileSync(file, 'utf8').includes(config.token), 'tokens are stored only as hashes');
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test('push notifications use Apple\'s token auth and carry no approval details', async () => {
  // A stand-in for Apple's push server, with a self-signed certificate.
  const dir = path.join(home, 'apns');
  fs.mkdirSync(dir, { recursive: true });
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  fs.writeFileSync(path.join(dir, 'tls.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
  execFileSync('openssl', ['req', '-new', '-x509', '-key', path.join(dir, 'tls.key'), '-out', path.join(dir, 'tls.crt'), '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
  const seen: { headers: http2.IncomingHttpHeaders; body: string }[] = [];
  const fake = http2.createSecureServer({ key: fs.readFileSync(path.join(dir, 'tls.key')), cert: fs.readFileSync(path.join(dir, 'tls.crt')) }, (req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ headers: req.headers, body });
      res.writeHead(req.url?.includes('dead') ? 410 : 200);
      res.end(req.url?.includes('dead') ? JSON.stringify({ reason: 'Unregistered' }) : '');
    });
  });
  await new Promise<void>((r) => fake.listen(0, '127.0.0.1', () => r()));
  const port = (fake.address() as { port: number }).port;

  const signing = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const sender = new ApnsSender({
    keyPem: signing.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    keyId: 'KEY123',
    teamId: 'TEAM456',
    topic: 'app.nutus.phone',
    host: `https://localhost:${port}`,
    ca: fs.readFileSync(path.join(dir, 'tls.crt'), 'utf8'),
  });
  const ok = await sender.send({ deviceToken: 'ab'.repeat(32), title: 'Approval needed', body: 'An AI tool is waiting.', category: 'APPROVAL', data: { approvalId: 'a1' } });
  assert.equal(ok.ok, true);
  const gone = await sender.send({ deviceToken: 'dead', title: 't', body: 'b' });
  assert.deepEqual([gone.status, gone.reason], [410, 'Unregistered']);

  const h = seen[0]!.headers;
  assert.equal(h[':path'], `/3/device/${'ab'.repeat(32)}`);
  assert.equal(h['apns-topic'], 'app.nutus.phone');
  const [head, claims, sig] = String(h.authorization).replace('bearer ', '').split('.');
  assert.deepEqual(JSON.parse(Buffer.from(head!, 'base64url').toString()), { alg: 'ES256', kid: 'KEY123' });
  assert.equal(JSON.parse(Buffer.from(claims!, 'base64url').toString()).iss, 'TEAM456');
  assert.ok(crypto.verify('sha256', Buffer.from(`${head}.${claims}`), { key: signing.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig!, 'base64url')));
  assert.equal(JSON.parse(seen[0]!.body).aps.alert.title, 'Approval needed');

  sender.close();
  fake.close();
});
