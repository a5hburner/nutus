import os from 'node:os';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';
import { AAD, newGroupKey, open, seal } from './crypto.ts';

/**
 * The computer's side of the relay: creating or joining a group, sending its
 * waiting approvals (sealed) to the group's approvers, and collecting answers.
 */

export type RelayConfig = { url: string; groupId: string; groupName: string; kind: 'personal' | 'team'; memberId: string; token: string; key: string };

const configPath = () => nutusFile('relay.json');

export function loadRelayConfig(): RelayConfig | null {
  const parsed = readJsonFile(configPath());
  if (!parsed?.ok || !isRecord(parsed.value)) return null;
  const v = parsed.value;
  for (const k of ['url', 'groupId', 'groupName', 'kind', 'memberId', 'token', 'key']) if (typeof v[k] !== 'string') return null;
  return v as unknown as RelayConfig;
}

function saveRelayConfig(c: RelayConfig): void {
  ensureNutusDir();
  writeFileAtomic(configPath(), `${JSON.stringify(c, null, 2)}\n`, 0o600);
}

export function removeRelayConfig(): void {
  writeFileAtomic(configPath(), '{}\n', 0o600);
}

const computerName = () => os.hostname().replace(/\.local$/, '');

function checkUrl(url: string): string {
  const u = new URL(url);
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !local) throw new Error('The relay address must start with https://');
  return u.toString().replace(/\/$/, '');
}

async function call<T>(url: string, method: string, path: string, body?: unknown, token?: string): Promise<T> {
  const res = await fetch(`${url}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(15_000),
  });
  const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(typeof json.error === 'string' ? json.error : `The relay answered ${res.status}.`);
  return json as T;
}

/** Creates a new group with this computer in it, and a fresh encryption key that never leaves our devices. */
export async function createRelayGroup(url: string, kind: 'personal' | 'team', name?: string): Promise<RelayConfig> {
  const base = checkUrl(url);
  const groupName = name ?? (kind === 'team' ? 'Team' : `${computerName()}`);
  const r = await call<{ groupId: string; memberId: string; token: string }>(base, 'POST', '/v1/groups', { name: groupName, kind, memberName: computerName(), role: 'computer' });
  const config: RelayConfig = { url: base, groupId: r.groupId, groupName, kind, memberId: r.memberId, token: r.token, key: newGroupKey() };
  saveRelayConfig(config);
  return config;
}

/** A one-time invite for another device. The key goes in the #fragment, which links never send to servers. */
export async function inviteLink(config: RelayConfig, role: 'computer' | 'approver'): Promise<{ code: string; link: string }> {
  const r = await call<{ code: string }>(config.url, 'POST', `/v1/groups/${config.groupId}/invites`, { role }, config.token);
  const q = new URLSearchParams({ url: config.url, group: config.groupId, name: config.groupName, kind: config.kind, code: r.code, role });
  return { code: r.code, link: `nutus://relay?${q.toString()}#key=${config.key}` };
}

/** Another computer joins a team group from an invite link. */
export async function joinRelayGroup(link: string): Promise<RelayConfig> {
  const u = new URL(link);
  const key = new URLSearchParams(u.hash.slice(1)).get('key');
  const url = u.searchParams.get('url');
  const groupId = u.searchParams.get('group');
  const code = u.searchParams.get('code');
  if (u.protocol !== 'nutus:' || !key || !url || !groupId || !code) throw new Error('That is not a Nutus invite link.');
  const base = checkUrl(url);
  const r = await call<{ memberId: string; token: string; groupName: string; kind: 'personal' | 'team' }>(base, 'POST', `/v1/groups/${groupId}/join`, { code, name: computerName(), role: 'computer' });
  const config: RelayConfig = { url: base, groupId, groupName: r.groupName, kind: r.kind === 'team' ? 'team' : 'personal', memberId: r.memberId, token: r.token, key };
  saveRelayConfig(config);
  return config;
}

export type RelayedApproval = { id: string; computer: string; createdAt: string; source: string; server: string; tool: string; category: string; reason: string; args: string };
export type RelayAnswer = { approvalId: string; decision: 'allow' | 'deny'; remember: boolean; forMinutes?: number };

/**
 * Runs inside the daemon: publishes waiting approvals and polls for answers while any are out.
 * Errors are reported once and retried; the local dashboard keeps working without the relay.
 */
export class RelayLink {
  private config: RelayConfig;
  private onAnswer: (a: RelayAnswer) => void;
  private published = new Set<string>();
  private timer: NodeJS.Timeout | null = null;
  lastError: string | null = null;

  constructor(config: RelayConfig, onAnswer: (a: RelayAnswer) => void) {
    this.config = config;
    this.onAnswer = onAnswer;
  }

  static fromDisk(onAnswer: (a: RelayAnswer) => void): RelayLink | null {
    const c = loadRelayConfig();
    return c ? new RelayLink(c, onAnswer) : null;
  }

  get info() {
    return { url: this.config.url, groupId: this.config.groupId, groupName: this.config.groupName, kind: this.config.kind, lastError: this.lastError };
  }

  get configForPairing(): RelayConfig {
    return this.config;
  }

  async publish(a: Omit<RelayedApproval, 'computer'>, expiresAtMs: number): Promise<void> {
    const sealed = seal(this.config.key, { ...a, computer: computerName() } satisfies RelayedApproval, AAD.approval(this.config.groupId));
    try {
      await call(this.config.url, 'POST', `/v1/groups/${this.config.groupId}/approvals`, { id: a.id, box: sealed, expiresAt: expiresAtMs }, this.config.token);
      this.published.add(a.id);
      this.lastError = null;
      this.schedule();
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
    }
  }

  async retract(id: string): Promise<void> {
    if (!this.published.delete(id)) return;
    await call(this.config.url, 'DELETE', `/v1/groups/${this.config.groupId}/approvals/${id}`, undefined, this.config.token).catch(() => {});
  }

  private schedule(): void {
    if (this.timer || this.published.size === 0) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.poll().finally(() => this.schedule());
    }, 1500);
    this.timer.unref();
  }

  async poll(): Promise<void> {
    if (this.published.size === 0) return;
    try {
      const r = await call<{ answers: { approvalId: string; box: string }[] }>(this.config.url, 'GET', `/v1/groups/${this.config.groupId}/answers`, undefined, this.config.token);
      for (const a of r.answers) {
        const answer = open<RelayAnswer>(this.config.key, a.box, AAD.answer(this.config.groupId));
        // A box that doesn't open, or names a different approval, was tampered with: ignore it.
        if (!answer || answer.approvalId !== a.approvalId || (answer.decision !== 'allow' && answer.decision !== 'deny')) continue;
        if (!this.published.has(a.approvalId)) continue;
        this.onAnswer({ approvalId: a.approvalId, decision: answer.decision, remember: answer.remember === true, forMinutes: typeof answer.forMinutes === 'number' ? answer.forMinutes : undefined });
        await this.retract(a.approvalId);
      }
      this.lastError = null;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
    }
  }

  stop(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }
}
