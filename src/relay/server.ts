import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { isRecord } from '../util.ts';
import type { ApnsSender } from './apns.ts';

/**
 * Nutus Relay: a small online service that lets a group's devices reach each
 * other from anywhere. It powers:
 *
 *  - phone alerts and approvals away from the computer's Wi-Fi (personal groups),
 *  - several computers with shared approvers (team groups),
 *  - "Is it really you?" checks between family members' phones (family groups).
 *
 * It only ever sees sealed boxes (see crypto.ts), member names and push tokens.
 * Tokens are stored hashed. Data lives in one JSON file, which suits a single
 * small instance; swap the Store class for a database to scale out.
 */

export type Role = 'computer' | 'approver' | 'family';
export type GroupKind = 'personal' | 'team' | 'family';

type Member = { id: string; name: string; role: Role; tokenHash: string; joinedAt: string; apnsToken?: string };
type Invite = { codeHash: string; expiresAt: number; role?: Role };
type Approval = { id: string; from: string; box: string; createdAt: number; expiresAt: number; answers: { by: string; box: string; at: number }[] };
type MessageRec = { id: string; from: string; to: string; kind: string; box: string; createdAt: number };
type Group = { id: string; name: string; kind: GroupKind; createdAt: string; members: Member[]; invites: Invite[]; approvals: Approval[]; messages: MessageRec[] };

const LIMITS = { members: 50, approvals: 200, messages: 200, inviteTtlMs: 24 * 3600_000, messageTtlMs: 15 * 60_000, maxApprovalTtlMs: 3600_000, body: 64 * 1024 };
const ROLES = new Set<Role>(['computer', 'approver', 'family']);
const KINDS = new Set<GroupKind>(['personal', 'team', 'family']);

const sha = (s: string) => crypto.createHash('sha256').update(s).digest('hex');
const token = () => crypto.randomBytes(32).toString('base64url');
const shortId = () => crypto.randomBytes(9).toString('base64url');
const inviteCode = () => {
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  return [...crypto.randomBytes(12)].map((b) => alphabet[b % alphabet.length]).join('');
};
const sameHash = (a: string, b: string) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

class Store {
  groups = new Map<string, Group>();
  private file: string | null;
  private timer: NodeJS.Timeout | null = null;

  constructor(dataDir: string | null) {
    this.file = dataDir ? path.join(dataDir, 'relay.json') : null;
    if (this.file && fs.existsSync(this.file)) {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8')) as Group[];
      for (const g of raw) {
        for (const a of g.approvals) a.answers ??= [];
        this.groups.set(g.id, g);
      }
    }
  }

  save(): void {
    if (!this.file || this.timer) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.flush();
    }, 200);
  }

  flush(): void {
    if (!this.file) return;
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify([...this.groups.values()]), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  /** Drops expired invites, approvals and messages. */
  sweep(now = Date.now()): void {
    for (const g of this.groups.values()) {
      g.invites = g.invites.filter((i) => i.expiresAt > now);
      g.approvals = g.approvals.filter((a) => a.expiresAt > now);
      g.messages = g.messages.filter((m) => now - m.createdAt < LIMITS.messageTtlMs);
    }
  }
}

/** A simple per-key rate limiter: `max` events per `windowMs`. */
class RateLimiter {
  private hits = new Map<string, number[]>();
  private max: number;
  private windowMs: number;
  constructor(max: number, windowMs: number) {
    this.max = max;
    this.windowMs = windowMs;
  }
  allow(key: string): boolean {
    const now = Date.now();
    const recent = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (recent.length >= this.max) {
      this.hits.set(key, recent);
      return false;
    }
    recent.push(now);
    this.hits.set(key, recent);
    if (this.hits.size > 50_000) this.hits.clear();
    return true;
  }
}

export type RelayOptions = { port?: number; host?: string; dataDir?: string | null; tls?: { key: string; cert: string }; apns?: ApnsSender | null; trustProxy?: boolean };
export type RelayHandle = { port: number; url: string; close: () => Promise<void>; store: { groups: Map<string, Group> } };

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function startRelay(options: RelayOptions = {}): Promise<RelayHandle> {
  const store = new Store(options.dataDir ?? null);
  const openLimiter = new RateLimiter(20, 60_000);
  const memberLimiter = new RateLimiter(240, 60_000);
  const sweeper = setInterval(() => store.sweep(), 30_000);
  sweeper.unref();

  const push = (members: Member[], title: string, body: string, category: string, data: Record<string, string>) => {
    if (!options.apns) return;
    for (const m of members) {
      if (!m.apnsToken) continue;
      void options.apns.send({ deviceToken: m.apnsToken, title, body, category, threadId: data.groupId, data }).then((r) => {
        // Apple says the token is gone (app deleted): stop pushing to it.
        if (!r.ok && (r.status === 410 || r.reason === 'BadDeviceToken' || r.reason === 'Unregistered')) {
          delete m.apnsToken;
          store.save();
        }
      });
    }
  };

  function readBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => {
        size += c.length;
        if (size > LIMITS.body) {
          reject(new HttpError(413, 'Request too large.'));
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        if (chunks.length === 0) return resolve({});
        try {
          const v = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
          if (!isRecord(v)) throw new Error();
          resolve(v);
        } catch {
          reject(new HttpError(400, 'Body must be a JSON object.'));
        }
      });
      req.on('error', reject);
    });
  }

  const str = (v: unknown, max: number, field: string, required = true): string => {
    if (typeof v !== 'string' || (required && !v.trim())) {
      if (!required && v === undefined) return '';
      throw new HttpError(400, `${field} is required.`);
    }
    if (v.length > max) throw new HttpError(400, `${field} is too long.`);
    return v.trim();
  };
  const box = (v: unknown) => {
    const s = str(v, 48_000, 'box');
    if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new HttpError(400, 'box must be base64url.');
    return s;
  };

  function authenticate(req: http.IncomingMessage, g: Group): Member {
    const m = /^Bearer ([A-Za-z0-9_-]{20,})$/.exec(req.headers.authorization ?? '');
    if (!m) throw new HttpError(401, 'Sign-in token missing.');
    const hash = sha(m[1] as string);
    const member = g.members.find((x) => sameHash(x.tokenHash, hash));
    if (!member) throw new HttpError(401, 'Not a member of this group, or removed.');
    if (!memberLimiter.allow(member.id)) throw new HttpError(429, 'Too many requests; slow down.');
    return member;
  }

  const getGroup = (id: string) => {
    const g = store.groups.get(id);
    if (!g) throw new HttpError(404, 'No such group.');
    return g;
  };

  const newMember = (name: string, role: Role): { member: Member; secret: string } => {
    const secret = token();
    return { member: { id: shortId(), name, role, tokenHash: sha(secret), joinedAt: new Date().toISOString() }, secret };
  };

  async function route(req: http.IncomingMessage, url: URL, ip: string): Promise<[number, unknown]> {
    const method = req.method ?? 'GET';
    const parts = url.pathname.split('/').filter(Boolean);
    if (method === 'GET' && url.pathname === '/v1/health') return [200, { ok: true, push: Boolean(options.apns) }];
    if (parts[0] !== 'v1' || parts[1] !== 'groups') throw new HttpError(404, 'Not found.');

    // POST /v1/groups — create a group; the creator is its first member.
    if (method === 'POST' && parts.length === 2) {
      if (!openLimiter.allow(ip)) throw new HttpError(429, 'Too many requests; try again in a minute.');
      const body = await readBody(req);
      const kind = body.kind as GroupKind;
      const role = body.role as Role;
      if (!KINDS.has(kind)) throw new HttpError(400, 'kind must be personal, team or family.');
      if (!ROLES.has(role)) throw new HttpError(400, 'role must be computer, approver or family.');
      const { member, secret } = newMember(str(body.memberName, 60, 'memberName'), role);
      const group: Group = { id: shortId(), name: str(body.name, 80, 'name'), kind, createdAt: new Date().toISOString(), members: [member], invites: [], approvals: [], messages: [] };
      store.groups.set(group.id, group);
      store.save();
      return [201, { groupId: group.id, memberId: member.id, token: secret }];
    }

    const g = getGroup(parts[2] ?? '');
    const sub = parts[3];

    // POST /v1/groups/:gid/join — redeem a one-time invite code.
    if (method === 'POST' && sub === 'join' && parts.length === 4) {
      if (!openLimiter.allow(ip)) throw new HttpError(429, 'Too many requests; try again in a minute.');
      const body = await readBody(req);
      const code = str(body.code, 40, 'code').toUpperCase();
      const now = Date.now();
      const invite = g.invites.find((i) => i.expiresAt > now && sameHash(i.codeHash, sha(code)));
      if (!invite) throw new HttpError(403, 'That invite is not valid or has expired.');
      if (g.members.length >= LIMITS.members) throw new HttpError(409, 'This group is full.');
      g.invites = g.invites.filter((i) => i !== invite); // single use
      const requested = body.role as Role;
      const role: Role = invite.role ?? (ROLES.has(requested) ? requested : g.kind === 'family' ? 'family' : 'approver');
      const { member, secret } = newMember(str(body.name, 60, 'name'), role);
      g.members.push(member);
      store.save();
      return [201, { memberId: member.id, token: secret, groupName: g.name, kind: g.kind, role }];
    }

    const me = authenticate(req, g);

    if (method === 'GET' && parts.length === 3) {
      return [200, { id: g.id, name: g.name, kind: g.kind, me: me.id, members: g.members.map((m) => ({ id: m.id, name: m.name, role: m.role, canPush: Boolean(m.apnsToken) })) }];
    }

    if (method === 'POST' && sub === 'invites' && parts.length === 4) {
      const body = await readBody(req);
      const role = body.role === undefined ? undefined : (body.role as Role);
      if (role !== undefined && !ROLES.has(role)) throw new HttpError(400, 'role must be computer, approver or family.');
      if (role === 'computer' && me.role !== 'computer') throw new HttpError(403, 'Only a computer can invite another computer.');
      const code = inviteCode();
      const expiresAt = Date.now() + LIMITS.inviteTtlMs;
      g.invites.push({ codeHash: sha(code), expiresAt, role });
      store.save();
      return [201, { code, expiresAt: new Date(expiresAt).toISOString() }];
    }

    if (sub === 'members') {
      if (method === 'PUT' && parts[4] === 'me' && parts[5] === 'push') {
        const body = await readBody(req);
        const t = str(body.apnsToken, 200, 'apnsToken');
        if (!/^[0-9a-fA-F]{32,200}$/.test(t)) throw new HttpError(400, 'apnsToken must be hex.');
        me.apnsToken = t;
        store.save();
        return [200, { ok: true }];
      }
      if (method === 'DELETE' && parts.length === 5) {
        const target = g.members.find((m) => m.id === parts[4]);
        if (!target) throw new HttpError(404, 'No such member.');
        if (target.id !== me.id && me.role !== 'computer' && g.kind !== 'family') throw new HttpError(403, 'Only a computer can remove other members.');
        g.members = g.members.filter((m) => m !== target);
        if (g.members.length === 0) store.groups.delete(g.id);
        store.save();
        return [200, { ok: true }];
      }
    }

    if (sub === 'approvals') {
      const aid = parts[4];
      if (method === 'POST' && parts.length === 4) {
        if (me.role !== 'computer') throw new HttpError(403, 'Only computers post approvals.');
        const body = await readBody(req);
        if (g.approvals.length >= LIMITS.approvals) throw new HttpError(409, 'Too many open approvals.');
        const id = str(body.id, 64, 'id');
        const now = Date.now();
        const expiresAt = Math.min(Number(body.expiresAt) || now + 120_000, now + LIMITS.maxApprovalTtlMs);
        g.approvals = g.approvals.filter((a) => !(a.id === id && a.from === me.id));
        g.approvals.push({ id, from: me.id, box: box(body.box), createdAt: now, expiresAt, answers: [] });
        store.save();
        push(g.members.filter((m) => m.role === 'approver'), 'Approval needed', `An AI tool on ${me.name} is waiting for your OK.`, 'APPROVAL', { groupId: g.id, approvalId: id });
        return [201, { ok: true }];
      }
      if (method === 'GET' && parts.length === 4) {
        const now = Date.now();
        const list = me.role === 'computer' ? g.approvals.filter((a) => a.from === me.id) : g.approvals;
        // Stays listed until the computer accepts an answer and withdraws it.
        return [200, { approvals: list.filter((a) => a.expiresAt > now).map((a) => ({ id: a.id, from: a.from, box: a.box, createdAt: a.createdAt, expiresAt: a.expiresAt })) }];
      }
      if (method === 'POST' && aid && parts[5] === 'answer') {
        if (me.role !== 'approver') throw new HttpError(403, 'Only approvers answer approvals.');
        const a = g.approvals.find((x) => x.id === aid && x.expiresAt > Date.now());
        if (!a) throw new HttpError(404, 'This request is no longer waiting.');
        // Every answer is kept (up to a few): the computer accepts the first one that opens with the
        // group key, so a junk answer can't block a genuine one.
        if (a.answers.length >= 5) throw new HttpError(409, 'Too many answers to this request.');
        const body = await readBody(req);
        a.answers.push({ by: me.id, box: box(body.box), at: Date.now() });
        store.save();
        return [200, { ok: true }];
      }
      if (method === 'DELETE' && aid && parts.length === 5) {
        const before = g.approvals.length;
        g.approvals = g.approvals.filter((x) => !(x.id === aid && x.from === me.id));
        store.save();
        return [before === g.approvals.length ? 404 : 200, { ok: true }];
      }
    }

    // GET /v1/groups/:gid/answers — a computer collects answers to its approvals.
    if (method === 'GET' && sub === 'answers' && parts.length === 4) {
      if (me.role !== 'computer') throw new HttpError(403, 'Only computers collect answers.');
      const answers = g.approvals.filter((a) => a.from === me.id).flatMap((a) => a.answers.map((x) => ({ approvalId: a.id, by: x.by, box: x.box })));
      return [200, { answers }];
    }

    if (sub === 'messages') {
      if (method === 'POST' && parts.length === 4) {
        const body = await readBody(req);
        const to = g.members.find((m) => m.id === body.to);
        if (!to || to.id === me.id) throw new HttpError(400, 'to must be another member of this group.');
        const kind = str(body.kind, 30, 'kind');
        if (!/^[a-z-]+$/.test(kind)) throw new HttpError(400, 'kind must be lowercase letters.');
        if (g.messages.filter((m) => m.to === to.id).length >= LIMITS.messages) throw new HttpError(409, 'Too many waiting messages.');
        const rec: MessageRec = { id: shortId(), from: me.id, to: to.id, kind, box: box(body.box), createdAt: Date.now() };
        g.messages.push(rec);
        store.save();
        if (kind === 'challenge') push([to], 'Is it really you?', `${me.name} wants to check a call is really you. Open Nutus to answer.`, 'CHALLENGE', { groupId: g.id, messageId: rec.id });
        return [201, { id: rec.id }];
      }
      if (method === 'GET' && parts.length === 4) {
        const mine = g.messages.filter((m) => m.to === me.id && Date.now() - m.createdAt < LIMITS.messageTtlMs);
        return [200, { messages: mine.map(({ id, from, kind, box: b, createdAt }) => ({ id, from, kind, box: b, createdAt })) }];
      }
      if (method === 'DELETE' && parts.length === 5) {
        g.messages = g.messages.filter((m) => !(m.id === parts[4] && m.to === me.id));
        store.save();
        return [200, { ok: true }];
      }
    }

    throw new HttpError(404, 'Not found.');
  }

  const handler = (req: http.IncomingMessage, res: http.ServerResponse) => {
    const ip = (options.trustProxy && typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',')[0]?.trim() : req.socket.remoteAddress) ?? 'unknown';
    const url = new URL(req.url ?? '/', 'http://relay');
    route(req, url, ip)
      .then(([status, body]) => {
        res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end(JSON.stringify(body));
      })
      .catch((err: unknown) => {
        const status = err instanceof HttpError ? err.status : 500;
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof HttpError ? err.message : 'Something went wrong.' }));
      });
  };

  const server = options.tls ? https.createServer({ key: options.tls.key, cert: options.tls.cert, minVersion: 'TLSv1.2' }, handler) : http.createServer(handler);
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 8787, options.host ?? '0.0.0.0', () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    port,
    url: `${options.tls ? 'https' : 'http'}://127.0.0.1:${port}`,
    store,
    close: async () => {
      clearInterval(sweeper);
      store.flush();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      options.apns?.close();
    },
  };
}
