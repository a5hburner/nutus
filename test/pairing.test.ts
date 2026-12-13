import assert from 'node:assert/strict';
import https from 'node:https';
import type { PeerCertificate } from 'node:tls';
import { after, before, test } from 'node:test';
import { startDaemon, type DaemonHandle } from '../src/daemon/server.ts';
import { tempHome } from './helpers.ts';

tempHome();
let d: DaemonHandle;
before(async () => {
  d = await startDaemon({ port: 0, notify: false, lan: true, lanPort: 0 });
});
after(() => d.close());

/** Calls the phone API the way the iPhone app does: TLS, accepting only the pinned certificate. */
function phone(method: string, path: string, opts: { token?: string; body?: unknown; fingerprint?: string } = {}): Promise<{ status: number; body: Record<string, unknown> }> {
  const pin = opts.fingerprint ?? d.lan!.fingerprint;
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port: d.lan!.port,
        path,
        method,
        headers: { 'content-type': 'application/json', ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}) },
        // Self-signed: trust comes from the pinned fingerprint, checked before any data is sent.
        rejectUnauthorized: false,
        agent: false, // a fresh connection each time, so the pin is checked on every request
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data ? JSON.parse(data) : {} }));
      },
    );
    req.on('error', reject);
    req.on('socket', (socket) => {
      socket.once('secureConnect', () => {
        const cert = (socket as import('node:tls').TLSSocket).getPeerCertificate() as PeerCertificate;
        if (cert.fingerprint256.replace(/:/g, '').toLowerCase() !== pin) {
          req.destroy(new Error('certificate does not match the pairing code'));
          return;
        }
        req.end(opts.body ? JSON.stringify(opts.body) : undefined);
      });
    });
  });
}

async function local(method: string, path: string): Promise<Record<string, unknown>> {
  const res = await fetch(`http://127.0.0.1:${d.port}${path}`, { method, headers: { 'x-nutus-token': d.token } });
  return (await res.json()) as Record<string, unknown>;
}

test('the pairing link carries address, one-time code and certificate fingerprint', async () => {
  const { link } = (await local('POST', '/api/pairing')) as { link: string };
  const u = new URL(link);
  assert.equal(u.protocol, 'nutus:');
  assert.equal(u.searchParams.get('fp'), d.lan!.fingerprint);
  assert.equal(u.searchParams.get('port'), String(d.lan!.port));
  assert.match(u.searchParams.get('code') ?? '', /^[A-Z2-9]{10}$/);
});

test('a phone refuses a computer whose certificate does not match the QR code', async () => {
  await assert.rejects(phone('GET', '/api/state', { fingerprint: 'ff'.repeat(32) }), /does not match/);
});

test('pairing: wrong code rejected, right code works once, token grants the phone API only', async () => {
  const { code } = (await local('POST', '/api/pairing')) as { code: string };
  assert.equal((await phone('POST', '/api/pair', { body: { code: 'WRONGCODE2', name: 'x' } })).status, 403);

  const paired = await phone('POST', '/api/pair', { body: { code, name: "Ama's iPhone" } });
  assert.equal(paired.status, 200);
  const token = paired.body.token as string;
  assert.ok(token.length >= 40);

  assert.equal((await phone('POST', '/api/pair', { body: { code, name: 'again' } })).status, 403, 'single use');
  assert.equal((await phone('GET', '/api/state')).status, 401, 'no token, no data');

  const state = await phone('GET', '/api/state', { token });
  assert.equal(state.status, 200);
  assert.ok(Array.isArray(state.body.pending));

  // Phones cannot request approvals, change rules or scan.
  assert.equal((await phone('POST', '/api/approvals', { token, body: { tool: 'x' } })).status, 404);
  assert.equal((await phone('POST', '/api/scan', { token })).status, 404);

  const devices = (await local('GET', '/api/devices')) as { devices: { id: string; name: string; tokenHash?: string }[] };
  assert.equal(devices.devices[0]?.name, "Ama's iPhone");
  assert.equal(devices.devices[0]?.tokenHash, undefined, 'token hashes never leave the daemon');

  await local('DELETE', `/api/devices/${devices.devices[0]!.id}`);
  assert.equal((await phone('GET', '/api/state', { token })).status, 401, 'removed phones lose access');
});

test('a phone can answer a waiting approval', async () => {
  const { code } = (await local('POST', '/api/pairing')) as { code: string };
  const token = (await phone('POST', '/api/pair', { body: { code, name: 'p' } })).body.token as string;

  const request = fetch(`http://127.0.0.1:${d.port}/api/approvals`, {
    method: 'POST',
    headers: { 'x-nutus-token': d.token, 'content-type': 'application/json' },
    body: JSON.stringify({ source: 'gateway', server: 'stripe', tool: 'create_refund', category: 'money', reason: 'Can spend or move money.', args: '{"amount":500}' }),
  });
  let id: string | undefined;
  for (let i = 0; i < 100 && !id; i++) {
    const s = await phone('GET', '/api/state', { token });
    id = (s.body.pending as { id: string }[])[0]?.id;
    if (!id) await new Promise((r) => setTimeout(r, 30));
  }
  assert.ok(id);
  assert.equal((await phone('POST', `/api/approvals/${id}`, { token, body: { decision: 'deny' } })).status, 200);
  assert.deepEqual(await (await request).json(), { decision: 'deny', remember: false });
});
