import crypto from 'node:crypto';
import fs from 'node:fs';
import http2 from 'node:http2';

/**
 * Sends Apple push notifications (APNs) with token-based auth.
 *
 * Configure with environment variables (from an Apple Developer account):
 *   APNS_KEY_PATH  the .p8 key file     APNS_KEY_ID  its key id
 *   APNS_TEAM_ID   the team id          APNS_TOPIC   the app's bundle id (app.nutus.phone)
 *   APNS_ENV       "production" or "sandbox" (default sandbox, for development builds)
 *
 * Pushes carry no approval details: the relay can't read them. The phone app
 * fetches and decrypts the details itself when the notification arrives or is opened.
 */

export type ApnsConfig = { keyPem: string; keyId: string; teamId: string; topic: string; host: string; ca?: string };

export function apnsConfigFromEnv(env = process.env): ApnsConfig | null {
  if (!env.APNS_KEY_PATH || !env.APNS_KEY_ID || !env.APNS_TEAM_ID) return null;
  const host = env.APNS_HOST ?? (env.APNS_ENV === 'production' ? 'https://api.push.apple.com' : 'https://api.sandbox.push.apple.com');
  return {
    keyPem: fs.readFileSync(env.APNS_KEY_PATH, 'utf8'),
    keyId: env.APNS_KEY_ID,
    teamId: env.APNS_TEAM_ID,
    topic: env.APNS_TOPIC ?? 'app.nutus.phone',
    host,
    // Only for tests against a local stand-in for Apple's server.
    ca: env.APNS_TEST_CA ? fs.readFileSync(env.APNS_TEST_CA, 'utf8') : undefined,
  };
}

export type Push = { deviceToken: string; title: string; body: string; category?: string; threadId?: string; data?: Record<string, string> };
export type PushResult = { ok: boolean; status: number; reason?: string };

export class ApnsSender {
  private config: ApnsConfig;
  private jwt: { token: string; issuedAt: number } | null = null;
  private session: http2.ClientHttp2Session | null = null;

  constructor(config: ApnsConfig) {
    this.config = config;
  }

  /** Apple accepts a token for an hour; refresh it every 50 minutes. */
  private bearer(): string {
    const now = Math.floor(Date.now() / 1000);
    if (this.jwt && now - this.jwt.issuedAt < 50 * 60) return this.jwt.token;
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = `${enc({ alg: 'ES256', kid: this.config.keyId })}.${enc({ iss: this.config.teamId, iat: now })}`;
    const signature = crypto.sign('sha256', Buffer.from(unsigned), { key: this.config.keyPem, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    this.jwt = { token: `${unsigned}.${signature}`, issuedAt: now };
    return this.jwt.token;
  }

  private connect(): http2.ClientHttp2Session {
    if (this.session && !this.session.closed && !this.session.destroyed) return this.session;
    this.session = http2.connect(this.config.host, this.config.ca ? { ca: this.config.ca } : {});
    this.session.on('error', () => {
      this.session = null;
    });
    this.session.unref();
    return this.session;
  }

  send(push: Push): Promise<PushResult> {
    const payload = JSON.stringify({
      aps: {
        alert: { title: push.title, body: push.body },
        sound: 'default',
        category: push.category,
        'thread-id': push.threadId,
        'mutable-content': 1,
      },
      ...(push.data ?? {}),
    });
    return new Promise((resolve) => {
      let req: http2.ClientHttp2Stream;
      try {
        req = this.connect().request({
          ':method': 'POST',
          ':path': `/3/device/${push.deviceToken}`,
          authorization: `bearer ${this.bearer()}`,
          'apns-topic': this.config.topic,
          'apns-push-type': 'alert',
          'apns-priority': '10',
          'apns-expiration': String(Math.floor(Date.now() / 1000) + 600),
          'content-type': 'application/json',
        });
      } catch (err) {
        resolve({ ok: false, status: 0, reason: err instanceof Error ? err.message : String(err) });
        return;
      }
      let status = 0;
      let body = '';
      req.on('response', (h) => {
        status = Number(h[':status'] ?? 0);
      });
      req.setEncoding('utf8');
      req.on('data', (c: string) => (body += c));
      req.on('end', () => {
        let reason: string | undefined;
        try {
          reason = body ? (JSON.parse(body) as { reason?: string }).reason : undefined;
        } catch {
          reason = body;
        }
        resolve({ ok: status === 200, status, reason });
      });
      req.on('error', (err) => resolve({ ok: false, status, reason: err.message }));
      req.setTimeout(10_000, () => req.close(http2.constants.NGHTTP2_CANCEL));
      req.end(payload);
    });
  }

  close(): void {
    this.session?.close();
  }
}
