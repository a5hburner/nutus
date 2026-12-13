import crypto from 'node:crypto';
import http from 'node:http';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';
import { Interceptor, idKey, isRequest, isResponse, type Message } from './interceptor.ts';

/**
 * The HTTP MCP gateway, for tool servers that run online ("Streamable HTTP" transport).
 *
 * `nutus protect --include-remote` points an AI app at http://127.0.0.1:7803/mcp/<token>
 * instead of the online server. The token maps to the real address in
 * ~/.nutus/remote-servers.json. Requests are forwarded with the app's own headers
 * (so API keys keep working); tool calls are decided first, and responses, whether
 * plain JSON or a server-sent event stream, are checked on the way back.
 *
 * Not covered: servers that need an OAuth sign-in through the AI app (the sign-in
 * flow is tied to the server's real address), and the older HTTP+SSE transport.
 */

export type RemoteServer = { name: string; url: string };

const MAX_BODY = 4 * 1024 * 1024;
const HOP_BY_HOP = new Set(['host', 'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'accept-encoding', 'upgrade', 'te', 'trailer', 'proxy-authorization', 'proxy-connection', 'origin', 'referer']);

const registryPath = () => nutusFile('remote-servers.json');

export function loadRemoteServers(): Record<string, RemoteServer> {
  const parsed = readJsonFile(registryPath());
  if (!parsed?.ok || !isRecord(parsed.value)) return {};
  const out: Record<string, RemoteServer> = {};
  for (const [token, v] of Object.entries(parsed.value)) {
    if (isRecord(v) && typeof v.name === 'string' && typeof v.url === 'string') out[token] = { name: v.name, url: v.url };
  }
  return out;
}

/** Registers an online server and returns the local address an AI app should use instead. */
export function registerRemoteServer(name: string, url: string, port: number): string {
  const servers = loadRemoteServers();
  let token = Object.entries(servers).find(([, s]) => s.url === url && s.name === name)?.[0];
  if (!token) {
    token = crypto.randomBytes(18).toString('base64url');
    servers[token] = { name, url };
    ensureNutusDir();
    writeFileAtomic(registryPath(), `${JSON.stringify(servers, null, 2)}\n`, 0o600);
  }
  return localUrl(token, port);
}

export const localUrl = (token: string, port: number) => `http://127.0.0.1:${port}/mcp/${token}`;

/** The online address behind a local gateway address, if it is one of ours. */
export function resolveLocalUrl(url: string): RemoteServer | null {
  const m = /^http:\/\/(?:127\.0\.0\.1|localhost):\d+\/mcp\/([A-Za-z0-9_-]+)\/?$/.exec(url);
  return m ? loadRemoteServers()[m[1] as string] ?? null : null;
}

// ---------------------------------------------------------------- server-sent events

type SseEvent = { lines: string[] };

/** Splits a server-sent event stream into whole events, keeping each event's lines as they came. */
export class SseParser {
  private buf = '';
  push(chunk: string): SseEvent[] {
    this.buf += chunk;
    const events: SseEvent[] = [];
    let m: RegExpExecArray | null;
    const sep = /\r?\n\r?\n/g;
    let last = 0;
    while ((m = sep.exec(this.buf))) {
      events.push({ lines: this.buf.slice(last, m.index).split(/\r?\n/) });
      last = m.index + m[0].length;
    }
    this.buf = this.buf.slice(last);
    return events;
  }
  flush(): SseEvent[] {
    const rest = this.buf;
    this.buf = '';
    return rest.trim() ? [{ lines: rest.split(/\r?\n/) }] : [];
  }
}

/** Rewrites an event's JSON data through `transform`, leaving everything else as it was. */
export function transformSseEvent(event: SseEvent, transform: (m: Message) => Message): string {
  const dataLines = event.lines.filter((l) => l.startsWith('data:'));
  const other = event.lines.filter((l) => !l.startsWith('data:'));
  if (dataLines.length === 0) return `${event.lines.join('\n')}\n\n`;
  const data = dataLines.map((l) => l.slice(5).replace(/^ /, '')).join('\n');
  let out = data;
  try {
    const parsed = JSON.parse(data) as unknown;
    const next = Array.isArray(parsed) ? parsed.map((m) => (isRecord(m) ? transform(m) : m)) : isRecord(parsed) ? transform(parsed) : parsed;
    out = JSON.stringify(next);
  } catch {
    // not JSON: pass through
  }
  return `${[...other, ...out.split('\n').map((l) => `data: ${l}`)].join('\n')}\n\n`;
}

// ---------------------------------------------------------------- the gateway

export type HttpGatewayHandle = { port: number; close: () => Promise<void> };

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function jsonReply(res: http.ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(body));
}

export async function startHttpGateway(options: { port?: number } = {}): Promise<HttpGatewayHandle> {
  const interceptors = new Map<string, Interceptor>();
  // Request id → method, per server, so responses (which may arrive on another stream) can be checked.
  const pendingByServer = new Map<string, Map<string, string>>();
  let port = 0;

  const forServer = (name: string) => {
    if (!interceptors.has(name)) interceptors.set(name, new Interceptor(name));
    if (!pendingByServer.has(name)) pendingByServer.set(name, new Map());
    return { interceptor: interceptors.get(name) as Interceptor, pending: pendingByServer.get(name) as Map<string, string> };
  };

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      jsonReply(res, 502, { jsonrpc: '2.0', id: null, error: { code: -32603, message: `Nutus could not reach the tool server: ${err instanceof Error ? err.message : String(err)}` } });
    });
  });

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const host = req.headers.host ?? '';
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
      res.writeHead(421).end();
      return;
    }
    // Browsers must not be able to drive this (it carries the app's credentials).
    if (req.headers.origin) {
      res.writeHead(403).end();
      return;
    }
    const m = /^\/mcp\/([A-Za-z0-9_-]+)\/?(\?.*)?$/.exec(req.url ?? '');
    const target = m ? loadRemoteServers()[m[1] as string] : undefined;
    if (!m || !target) return jsonReply(res, 404, { error: 'Unknown Nutus gateway address. Run "nutus protect --include-remote" again.' });

    const { interceptor, pending } = forServer(target.name);
    const method = req.method ?? 'GET';
    let body: Buffer | undefined;
    const charges: Parameters<Interceptor['forwarded']>[0] = [];

    if (method === 'POST') {
      body = await readBody(req);
      let parsed: unknown;
      try {
        parsed = JSON.parse(body.toString('utf8'));
      } catch {
        parsed = undefined;
      }
      const messages = Array.isArray(parsed) ? parsed : parsed === undefined ? [] : [parsed];
      const calls = messages.filter((x): x is Message => isRecord(x) && isRequest(x) && x.method === 'tools/call');
      if (Array.isArray(parsed) && calls.length > 0) {
        return jsonReply(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Nutus checks tool calls one at a time; send them unbatched.' } });
      }
      if (calls.length === 1) {
        const decision = await interceptor.decideToolCall(calls[0] as Message);
        if (decision.kind === 'reply') return jsonReply(res, 200, decision.reply);
        charges.push(...decision.charges);
      }
      for (const x of messages) if (isRecord(x) && isRequest(x)) pending.set(idKey(x.id), x.method as string);
    }

    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (!HOP_BY_HOP.has(k) && typeof v === 'string') headers[k] = v;
    }
    headers['accept-encoding'] = 'identity';
    const controller = new AbortController();
    res.on('close', () => controller.abort());
    const upstream = await fetch(target.url, { method, headers, body, signal: controller.signal, redirect: 'manual' });
    if (charges.length) interceptor.forwarded(charges);

    const outHeaders: Record<string, string> = {};
    upstream.headers.forEach((v, k) => {
      if (!HOP_BY_HOP.has(k) && k !== 'content-encoding') outHeaders[k] = v;
    });
    const contentType = upstream.headers.get('content-type') ?? '';
    const transform = (msg: Message): Message => {
      if (!isResponse(msg)) return msg;
      const reqMethod = pending.get(idKey(msg.id));
      pending.delete(idKey(msg.id));
      return interceptor.transformResponse(msg, reqMethod);
    };

    if (contentType.includes('application/json')) {
      const text = await upstream.text();
      let out = text;
      try {
        const parsed = JSON.parse(text) as unknown;
        out = JSON.stringify(Array.isArray(parsed) ? parsed.map((x) => (isRecord(x) ? transform(x) : x)) : isRecord(parsed) ? transform(parsed) : parsed);
      } catch {
        // not JSON: pass through
      }
      res.writeHead(upstream.status, outHeaders);
      res.end(out);
      return;
    }

    res.writeHead(upstream.status, outHeaders);
    if (!upstream.body) {
      res.end();
      return;
    }
    const isSse = contentType.includes('text/event-stream');
    const parser = new SseParser();
    const decoder = new TextDecoder();
    const reader = upstream.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!isSse) {
          res.write(value);
          continue;
        }
        for (const ev of parser.push(decoder.decode(value, { stream: true }))) res.write(transformSseEvent(ev, transform));
      }
      if (isSse) for (const ev of parser.flush()) res.write(transformSseEvent(ev, transform));
    } catch {
      // client or server went away
    }
    res.end();
  }

  server.requestTimeout = 0;
  server.headersTimeout = 15_000;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 7803, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    port,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
