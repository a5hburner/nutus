import { parseChoice, type Choice } from '../policy/guards.ts';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureNutusDir } from '../paths.ts';
import { loadPolicy, parseRule, parseSpendingLimit, savePolicy, isDecisionValue, type Category } from '../policy/policy.ts';
import { spentToday } from '../policy/spending.ts';
import { buildReport, type ScanReport } from '../scan/report.ts';
import { activityToCsv, logActivity, readActivity, readActivitySince } from '../store/activity.ts';
import { isRecord, writeFileAtomic } from '../util.ts';
import { readReceipts, receiptsToCsv } from '../store/receipts.ts';
import { buildSummary, weeklySummaryDue } from '../store/summary.ts';
import { renderReportHtml } from '../scan/htmlReport.ts';
import { checkAddons, listAddonsState, quarantineAddon, restoreAddon, trustAddon } from '../watch/addons.ts';
import { checkConfigs, keepConfigChange, listConfigChanges, undoConfigChange } from '../watch/configs.ts';
import { daemonInfoPath, readDaemonInfo } from './client.ts';
import { startHttpGateway, type HttpGatewayHandle } from '../gateway/httpGateway.ts';
import { RelayLink, inviteLink } from '../relay/link.ts';
import { Pairing, ensureTls, findDeviceByToken, lanAddresses, loadDevices, removeDevice, touchDevice } from './devices.ts';

/**
 * The local dashboard and approval service.
 *
 * Security model: it listens on 127.0.0.1 only. Every /api call needs a random
 * token that is written to ~/.nutus/daemon.json (readable by this user only)
 * and handed to the browser in the URL fragment, which browsers never send to
 * servers. Host and Origin checks stop DNS-rebinding and cross-site requests.
 * Pages get a strict Content-Security-Policy, and the dashboard only ever writes
 * tool names and arguments (which come from untrusted servers) as text, never HTML.
 *
 * Optionally (lan: true) a second, TLS-only listener serves paired phones on the
 * local network. It accepts a deliberately small API: pair with a one-time code,
 * read pending approvals and activity, and answer an approval. It cannot request
 * approvals, change rules or run scans. See devices.ts for the pairing model.
 */

export type PendingApproval = {
  id: string;
  createdAt: string;
  source: string;
  server: string;
  tool: string;
  category: string;
  reason: string;
  args: string;
};

type Waiter = PendingApproval & { settle: (answer: Choice | null) => void };

export type DaemonOptions = {
  port?: number;
  notify?: boolean;
  writeInfo?: boolean;
  scanOnStart?: boolean;
  lan?: boolean;
  lanPort?: number;
  /** Port for the online-server gateway; false to not run it. */
  httpGatewayPort?: number | false;
  /** How often to look for new add-ons and settings changes, in ms; false to not watch. */
  watchIntervalMs?: number | false;
};
export type LanInfo = { port: number; fingerprint: string; hosts: string[] };
export type DaemonHandle = { port: number; token: string; url: string; lan: LanInfo | null; httpGatewayPort: number | null; close: () => Promise<void> };

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const STATIC: Record<string, { file: string; type: string }> = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/app.css': { file: 'app.css', type: 'text/css; charset=utf-8' },
};
const MAX_BODY = 64 * 1024;

function securityHeaders(res: http.ServerResponse): void {
  res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  if (res.headersSent || res.destroyed) return;
  securityHeaders(res);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function readBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        reject(new Error('bad json'));
      }
    });
    req.on('error', reject);
  });
}

function str(v: unknown, max: number): string {
  return typeof v === 'string' ? v.slice(0, max) : '';
}

function tokensEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/** A desktop notification so approvals are noticed even when the dashboard is not in front. */
function notify(title: string, message: string): void {
  const clean = (s: string) => s.replace(/["\\\n\r]/g, ' ').slice(0, 180);
  if (process.platform === 'darwin') {
    execFile('osascript', ['-e', `display notification "${clean(message)}" with title "${clean(title)}" sound name "Ping"`], () => {});
  } else if (process.platform === 'linux') {
    execFile('notify-send', [clean(title), clean(message)], () => {});
  }
}

export async function startDaemon(options: DaemonOptions = {}): Promise<DaemonHandle> {
  const token = crypto.randomBytes(24).toString('base64url');
  const waiters = new Map<string, Waiter>();
  let inventory: ScanReport | null = null;
  let port = 0;
  const pairing = new Pairing();
  let lanInfo: LanInfo | null = null;
  // Approvals also go (sealed) to the relay when this computer is in a relay group,
  // so paired phones can answer from anywhere.
  const relay = RelayLink.fromDisk((a) => {
    const choice = parseChoice(a);
    if (choice) waiters.get(a.approvalId)?.settle(choice);
  });

  const rescan = () => {
    inventory = buildReport();
    return inventory;
  };

  const watchState = () => {
    const { addons, quarantine } = listAddonsState();
    return {
      addons,
      quarantine,
      changes: listConfigChanges().slice(0, 20),
      receipts: readReceipts(90).slice(0, 50),
    };
  };

  /** Looks for new add-ons and settings changes; tells the person about anything risky. */
  const runWatch = () => {
    try {
      for (const c of checkConfigs()) {
        logActivity({ source: 'scan', outcome: c.serious ? 'warned' : 'changed', reason: `${c.app} settings changed: ${c.summary.join(' ')}` });
        if (c.serious && options.notify !== false) notify('Nutus: AI app settings changed', `${c.app}: ${c.summary[0] ?? 'changed'} Keep or undo it in Nutus.`);
      }
      const { events, firstRun } = checkAddons();
      const flagged = events.filter((e) => e.addon.status === 'flagged');
      for (const e of events) {
        logActivity({
          source: 'scan',
          tool: e.addon.name,
          outcome: e.addon.status === 'flagged' ? 'warned' : 'info',
          reason: `${e.event === 'new' ? 'New' : 'Changed'} ${e.addon.app} ${e.addon.kind}: ${e.addon.status === 'flagged' ? e.addon.findings.slice(0, 2).map((f) => f.message).join(' ') : 'no problems found.'}`,
        });
      }
      if (options.notify !== false && flagged.length > 0) {
        const one = flagged[0]?.addon;
        notify(
          'Nutus: add-on needs a look',
          firstRun || flagged.length > 1 ? `${flagged.length} AI add-ons have warning signs. Review them in Nutus.` : `${one?.app} ${one?.kind} "${one?.name}": ${one?.findings[0]?.message ?? 'warning signs'}`,
        );
      }
      if (options.notify !== false && weeklySummaryDue()) {
        const s = buildSummary(7);
        notify('Nutus: your week', s.text.split('\n').slice(0, 2).join(' '));
      }
    } catch (err) {
      process.stderr.write(`nutus: watcher error (${err instanceof Error ? err.message : String(err)})\n`);
    }
  };

  const publicPending = (): PendingApproval[] =>
    [...waiters.values()].map(({ settle: _settle, ...p }) => p);

  async function answerApproval(req: http.IncomingMessage, res: http.ServerResponse, id: string): Promise<void> {
    const body = await readBody(req);
    const w = waiters.get(id);
    if (!w) return sendJson(res, 404, { error: 'This request is no longer waiting.' });
    const choice = parseChoice(body);
    if (!choice) return sendJson(res, 400, { error: 'decision must be allow or deny' });
    w.settle(choice);
    sendJson(res, 200, { ok: true });
  }

  /** The small API paired phones may use. */
  async function handleDevice(req: http.IncomingMessage, res: http.ServerResponse, url: URL): Promise<void> {
    const method = req.method ?? 'GET';
    if (method === 'POST' && url.pathname === '/api/pair') {
      const body = await readBody(req);
      if (!isRecord(body)) return sendJson(res, 400, { error: 'bad request' });
      const result = pairing.pair(str(body.code, 40), str(body.name, 60));
      if ('error' in result) return sendJson(res, 403, { error: result.error });
      logActivity({ source: 'dashboard', outcome: 'info', reason: `Paired a phone: ${result.device.name}.` });
      // In a relay group, the phone also gets a one-time relay invite and the group key, over this
      // pinned connection, so it can get alerts and answer approvals away from this Wi-Fi.
      let relayJoin: Record<string, string> | undefined;
      if (relay) {
        try {
          const c = relay.configForPairing;
          const { code } = await inviteLink(c, 'approver');
          relayJoin = { url: c.url, groupId: c.groupId, groupName: c.groupName, kind: c.kind, key: c.key, code };
        } catch {
          relayJoin = undefined;
        }
      }
      sendJson(res, 200, { token: result.token, deviceId: result.device.id, computerName: os.hostname().replace(/\.local$/, ''), relay: relayJoin });
      return;
    }
    const m = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '');
    const device = m ? findDeviceByToken(m[1] as string) : null;
    if (!device) return sendJson(res, 401, { error: 'This phone is not paired, or was removed.' });
    touchDevice(device.id);

    if (method === 'GET' && url.pathname === '/api/state') {
      sendJson(res, 200, {
        computerName: os.hostname().replace(/\.local$/, ''),
        pending: publicPending(),
        activity: readActivity(60),
        summary: (inventory ?? rescan()).summary,
      });
      return;
    }
    const decide = /^\/api\/approvals\/([0-9a-f-]{36})$/.exec(url.pathname);
    if (method === 'POST' && decide) return answerApproval(req, res, decide[1] as string);
    sendJson(res, 404, { error: 'not found' });
  }

  async function handleApi(req: http.IncomingMessage, res: http.ServerResponse, url: URL): Promise<void> {
    const method = req.method ?? 'GET';

    if (method === 'GET' && url.pathname === '/api/state') {
      const { policy, warnings } = loadPolicy();
      sendJson(res, 200, {
        pending: publicPending(),
        relay: relay?.info ?? null,
        activity: readActivity(150),
        inventory: inventory ?? rescan(),
        watch: watchState(),
        policy: {
          categories: policy.categories,
          rules: policy.rules,
          spendingLimits: policy.spendingLimits.map((l) => ({ ...l, spentToday: spentToday(l) })),
          failClosed: policy.failClosed,
          checkNewStores: policy.checkNewStores,
          warnings,
        },
      });
      return;
    }

    if (method === 'POST' && url.pathname === '/api/scan') {
      sendJson(res, 200, rescan());
      return;
    }

    if (method === 'POST' && url.pathname === '/api/approvals') {
      const body = await readBody(req);
      if (!isRecord(body)) return sendJson(res, 400, { error: 'bad request' });
      const timeoutSec = Math.min(Math.max(Number(body.timeoutSec) || 110, 5), 3600);
      const id = crypto.randomUUID();
      const answer = await new Promise<Choice | null>((resolve) => {
        const timer = setTimeout(() => settle(null), timeoutSec * 1000);
        const settle = (a: Choice | null) => {
          clearTimeout(timer);
          waiters.delete(id);
          void relay?.retract(id);
          resolve(a);
        };
        waiters.set(id, {
          id,
          createdAt: new Date().toISOString(),
          source: str(body.source, 40) || 'gateway',
          server: str(body.server, 120),
          tool: str(body.tool, 200),
          category: str(body.category, 40),
          reason: str(body.reason, 400),
          args: str(body.args, 2000),
          settle,
        });
        const w = waiters.get(id);
        if (relay && w) {
          const { settle: _s, ...card } = w;
          void relay.publish(card, Date.now() + timeoutSec * 1000);
        }
        // The requester gave up (agent cancelled, process exited): drop the card.
        res.on('close', () => {
          if (waiters.has(id)) settle(null);
        });
        if (options.notify !== false) {
          notify('Nutus: approval needed', `${str(body.server, 60)} wants to run ${str(body.tool, 80)}`);
        }
      });
      sendJson(res, 200, answer ?? { decision: 'timeout' });
      return;
    }

    const decide = /^\/api\/approvals\/([0-9a-f-]{36})$/.exec(url.pathname);
    if (method === 'POST' && decide) return answerApproval(req, res, decide[1] as string);

    if (method === 'POST' && url.pathname === '/api/pairing') {
      if (!lanInfo) return sendJson(res, 409, { error: 'Phone pairing is off. Start Nutus with --lan.' });
      const { code, expiresAt } = pairing.open();
      const params = new URLSearchParams({
        host: lanInfo.hosts[0] ?? '127.0.0.1',
        port: String(lanInfo.port),
        code,
        fp: lanInfo.fingerprint,
        name: os.hostname().replace(/\.local$/, ''),
      });
      if (lanInfo.hosts.length > 1) params.set('alt', lanInfo.hosts.slice(1).join(','));
      sendJson(res, 200, { code, expiresAt, link: `nutus://pair?${params.toString()}` });
      return;
    }

    if (method === 'GET' && url.pathname === '/api/devices') {
      sendJson(res, 200, { lan: lanInfo, devices: loadDevices().map(({ tokenHash: _t, ...d }) => d) });
      return;
    }

    const delDevice = /^\/api\/devices\/([0-9a-f-]{36})$/.exec(url.pathname);
    if (method === 'DELETE' && delDevice) {
      if (!removeDevice(delDevice[1] as string)) return sendJson(res, 404, { error: 'no such device' });
      logActivity({ source: 'dashboard', outcome: 'info', reason: 'Removed a paired phone.' });
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === 'POST' && url.pathname === '/api/rules') {
      const parsed = parseRule(await readBody(req));
      if (typeof parsed === 'string') return sendJson(res, 400, { error: `Rule ${parsed}` });
      const { policy } = loadPolicy();
      policy.rules.unshift({ ...parsed, addedAt: new Date().toISOString() });
      savePolicy(policy);
      logActivity({ source: 'dashboard', server: parsed.server, tool: parsed.tool, outcome: 'info', reason: `Added rule: always ${parsed.decision}.` });
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'PUT' && url.pathname === '/api/settings') {
      const body = await readBody(req);
      if (!isRecord(body)) return sendJson(res, 400, { error: 'bad request' });
      const { policy } = loadPolicy();
      if (body.categories !== undefined) {
        if (!isRecord(body.categories)) return sendJson(res, 400, { error: 'categories must be an object' });
        for (const [k, v] of Object.entries(body.categories)) {
          if (!(k in policy.categories) || !isDecisionValue(v)) return sendJson(res, 400, { error: `categories.${k} must be allow, ask or deny` });
          policy.categories[k as Category] = v;
        }
      }
      if (body.spendingLimits !== undefined) {
        if (!Array.isArray(body.spendingLimits)) return sendJson(res, 400, { error: 'spendingLimits must be a list' });
        const limits = [];
        for (const [i, l] of body.spendingLimits.entries()) {
          const parsed = parseSpendingLimit(l);
          if (typeof parsed === 'string') return sendJson(res, 400, { error: `Spending limit ${i + 1} ${parsed}` });
          limits.push(parsed);
        }
        policy.spendingLimits = limits;
      }
      if (body.failClosed !== undefined) {
        if (typeof body.failClosed !== 'boolean') return sendJson(res, 400, { error: 'failClosed must be true or false' });
        policy.failClosed = body.failClosed;
      }
      if (body.checkNewStores !== undefined) {
        if (typeof body.checkNewStores !== 'boolean') return sendJson(res, 400, { error: 'checkNewStores must be true or false' });
        policy.checkNewStores = body.checkNewStores;
      }
      savePolicy(policy);
      logActivity({ source: 'dashboard', outcome: 'info', reason: 'Changed Nutus settings.' });
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'GET' && url.pathname === '/api/export') {
      const days = Math.min(Math.max(Number(url.searchParams.get('days')) || 30, 1), 3650);
      const entries = readActivitySince(Date.now() - days * 86_400_000);
      const format = url.searchParams.get('format') === 'json' ? 'json' : 'csv';
      securityHeaders(res);
      const stamp = new Date().toISOString().slice(0, 10);
      res.writeHead(200, {
        'content-type': format === 'json' ? 'application/json; charset=utf-8' : 'text/csv; charset=utf-8',
        'content-disposition': `attachment; filename="nutus-activity-${stamp}.${format}"`,
      });
      res.end(format === 'json' ? JSON.stringify(entries, null, 2) : activityToCsv(entries));
      return;
    }

    if (method === 'GET' && url.pathname === '/api/receipts') {
      const days = Math.min(Math.max(Number(url.searchParams.get('days')) || 3650, 1), 3650);
      const receipts = readReceipts(days);
      const format = url.searchParams.get('format');
      if (format !== 'csv' && format !== 'json') return sendJson(res, 200, { receipts });
      securityHeaders(res);
      res.writeHead(200, {
        'content-type': format === 'json' ? 'application/json; charset=utf-8' : 'text/csv; charset=utf-8',
        'content-disposition': `attachment; filename="nutus-ai-purchases-${new Date().toISOString().slice(0, 10)}.${format}"`,
      });
      res.end(format === 'json' ? JSON.stringify(receipts, null, 2) : receiptsToCsv(receipts));
      return;
    }

    if (method === 'GET' && url.pathname === '/api/summary') {
      const days = Math.min(Math.max(Number(url.searchParams.get('days')) || 7, 1), 365);
      return sendJson(res, 200, buildSummary(days));
    }

    if (method === 'GET' && url.pathname === '/api/report') {
      const html = renderReportHtml(rescan(), {
        preparedFor: url.searchParams.get('for')?.slice(0, 120) || undefined,
        preparedBy: url.searchParams.get('by')?.slice(0, 120) || undefined,
      });
      securityHeaders(res);
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (method === 'GET' && url.pathname === '/api/addons') return sendJson(res, 200, listAddonsState());
    if (method === 'POST' && url.pathname === '/api/addons/check') {
      runWatch();
      return sendJson(res, 200, listAddonsState());
    }
    const addonAction = /^\/api\/addons\/(trust|quarantine|restore)$/.exec(url.pathname);
    if (method === 'POST' && addonAction) {
      const body = await readBody(req);
      if (!isRecord(body)) return sendJson(res, 400, { error: 'bad request' });
      const action = addonAction[1];
      if (action === 'restore') {
        const q = restoreAddon(str(body.id, 80));
        logActivity({ source: 'dashboard', tool: q.name, outcome: 'info', reason: `Put back add-on from quarantine: ${q.original}` });
      } else {
        const target = str(body.path, 4096);
        if (!listAddonsState().addons.some((a) => a.path === target)) return sendJson(res, 404, { error: 'That add-on is no longer listed.' });
        if (action === 'trust') {
          const a = trustAddon(target);
          logActivity({ source: 'dashboard', tool: a.name, outcome: 'info', reason: 'Trusted add-on until it changes.' });
        } else {
          const q = quarantineAddon(target);
          logActivity({ source: 'dashboard', tool: q.name, outcome: 'info', reason: `Moved add-on to quarantine: ${q.movedTo}` });
        }
      }
      return sendJson(res, 200, listAddonsState());
    }

    if (method === 'GET' && url.pathname === '/api/changes') return sendJson(res, 200, { changes: listConfigChanges() });
    const changeAction = /^\/api\/changes\/([0-9a-f-]{36})$/.exec(url.pathname);
    if (method === 'POST' && changeAction) {
      const body = await readBody(req);
      const action = isRecord(body) ? body.action : undefined;
      if (action !== 'keep' && action !== 'undo') return sendJson(res, 400, { error: 'action must be keep or undo' });
      const id = changeAction[1] as string;
      if (action === 'keep') {
        const c = keepConfigChange(id);
        logActivity({ source: 'dashboard', outcome: 'info', reason: `Kept a change to ${c.app} settings.` });
        return sendJson(res, 200, { ok: true });
      }
      const { change, backup } = undoConfigChange(id);
      logActivity({ source: 'dashboard', outcome: 'info', reason: `Undid a change to ${change.app} settings.${backup ? ` The changed file was saved to ${backup}.` : ''}` });
      return sendJson(res, 200, { ok: true, backup });
    }

    const delRule = /^\/api\/rules\/(\d+)$/.exec(url.pathname);
    if (method === 'DELETE' && delRule) {
      const { policy } = loadPolicy();
      const index = Number(delRule[1]);
      if (index >= policy.rules.length) return sendJson(res, 404, { error: 'no such rule' });
      const [removed] = policy.rules.splice(index, 1);
      savePolicy(policy);
      logActivity({ source: 'dashboard', server: removed?.server, tool: removed?.tool, outcome: 'info', reason: `Removed rule: always ${removed?.decision}.` });
      sendJson(res, 200, { ok: true });
      return;
    }

    sendJson(res, 404, { error: 'not found' });
  }

  const server = http.createServer((req, res) => {
    const host = req.headers.host ?? '';
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
      res.writeHead(421).end();
      return;
    }
    const url = new URL(req.url ?? '/', `http://${host}`);

    const asset = STATIC[url.pathname];
    if (req.method === 'GET' && asset) {
      fs.readFile(path.join(PUBLIC_DIR, asset.file), (err, data) => {
        if (err) return sendJson(res, 500, { error: 'missing asset' });
        securityHeaders(res);
        res.writeHead(200, { 'content-type': asset.type });
        res.end(data);
      });
      return;
    }

    if (!url.pathname.startsWith('/api/')) return sendJson(res, 404, { error: 'not found' });
    const origin = req.headers.origin;
    if (origin && origin !== `http://127.0.0.1:${port}` && origin !== `http://localhost:${port}`) {
      return sendJson(res, 403, { error: 'forbidden origin' });
    }
    const given = req.headers['x-nutus-token'];
    if (typeof given !== 'string' || !tokensEqual(given, token)) return sendJson(res, 401, { error: 'unauthorized' });

    handleApi(req, res, url).catch((err: unknown) => {
      sendJson(res, 400, { error: err instanceof Error ? err.message : 'bad request' });
    });
  });
  // Approval requests are long-held on purpose.
  server.requestTimeout = 0;
  server.headersTimeout = 15_000;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 7801, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  port = typeof addr === 'object' && addr ? addr.port : 0;

  let lanServer: https.Server | null = null;
  if (options.lan) {
    const tls = ensureTls();
    lanServer = https.createServer({ key: tls.key, cert: tls.cert, minVersion: 'TLSv1.2' }, (req, res) => {
      const url = new URL(req.url ?? '/', 'https://nutus.local');
      handleDevice(req, res, url).catch((err: unknown) => {
        sendJson(res, 400, { error: err instanceof Error ? err.message : 'bad request' });
      });
    });
    lanServer.requestTimeout = 30_000;
    lanServer.headersTimeout = 15_000;
    const ls = lanServer;
    await new Promise<void>((resolve, reject) => {
      ls.once('error', reject);
      ls.listen(options.lanPort ?? 7802, '0.0.0.0', () => resolve());
    });
    const la = ls.address();
    lanInfo = {
      port: typeof la === 'object' && la ? la.port : 0,
      fingerprint: tls.fingerprint,
      hosts: [...lanAddresses(), os.hostname(), '127.0.0.1'],
    };
  }

  let httpGateway: HttpGatewayHandle | null = null;
  if (options.httpGatewayPort !== false && options.httpGatewayPort !== undefined) {
    try {
      httpGateway = await startHttpGateway({ port: options.httpGatewayPort });
    } catch (err) {
      process.stderr.write(`nutus: online-server gateway not started (${err instanceof Error ? err.message : String(err)})\n`);
    }
  }

  if (options.writeInfo !== false) {
    ensureNutusDir();
    writeFileAtomic(daemonInfoPath(), JSON.stringify({ port, token, pid: process.pid, startedAt: new Date().toISOString() }), 0o600);
  }
  if (options.scanOnStart) rescan();
  let watchTimer: NodeJS.Timeout | null = null;
  if (options.watchIntervalMs !== false && options.watchIntervalMs !== undefined) {
    runWatch();
    watchTimer = setInterval(runWatch, Math.max(options.watchIntervalMs, 1000));
    watchTimer.unref();
  }

  const close = async () => {
    for (const w of waiters.values()) w.settle(null);
    if (watchTimer) clearInterval(watchTimer);
    relay?.stop();
    if (options.writeInfo !== false && readDaemonInfo()?.pid === process.pid) {
      try {
        fs.unlinkSync(daemonInfoPath());
      } catch {
        // already gone
      }
    }
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await httpGateway?.close();
    if (lanServer) {
      const ls = lanServer;
      ls.closeAllConnections();
      await new Promise<void>((resolve) => ls.close(() => resolve()));
    }
  };

  return { port, token, url: `http://127.0.0.1:${port}/#token=${token}`, lan: lanInfo, httpGatewayPort: httpGateway?.port ?? null, close };
}
