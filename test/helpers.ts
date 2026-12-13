import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const BIN = path.join(ROOT, 'bin', 'nutus.js');
export const FAKE_SERVER = path.join(ROOT, 'test', 'fixtures', 'fakeServer.ts');

/** A fresh temporary home for Nutus and for the "user", set for this test process. */
export function tempHome(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nutus-test-'));
  process.env.NUTUS_HOME = path.join(dir, '.nutus');
  process.env.NUTUS_USER_HOME = dir;
  return dir;
}

export function writeJson(file: string, value: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2));
}

type Json = Record<string, unknown>;

/** Runs `nutus wrap` around the fake server and talks MCP to it like an AI app would. */
export class GatewayClient {
  child: ChildProcessWithoutNullStreams;
  private waiting = new Map<string, (m: Json) => void>();
  private nextId = 1;
  callLog: string;

  constructor(env: Record<string, string> = {}) {
    this.callLog = path.join(process.env.NUTUS_USER_HOME as string, `calls-${Date.now()}-${Math.random()}.log`);
    this.child = spawn(process.execPath, [BIN, 'wrap', '--server', 'fake', '--', process.execPath, FAKE_SERVER], {
      env: { ...process.env, FAKE_CALL_LOG: this.callLog, ...env },
    });
    readline.createInterface({ input: this.child.stdout }).on('line', (line) => {
      const msg = JSON.parse(line) as Json;
      const done = this.waiting.get(JSON.stringify(msg.id));
      if (done) {
        this.waiting.delete(JSON.stringify(msg.id));
        done(msg);
      }
    });
  }

  request(method: string, params: Json = {}): Promise<Json> {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.waiting.set(JSON.stringify(id), resolve);
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  callTool(name: string, args: Json = {}): Promise<Json> {
    return this.request('tools/call', { name, arguments: args });
  }

  serverReceived(): string[] {
    try {
      return fs.readFileSync(this.callLog, 'utf8').split('\n').filter(Boolean);
    } catch {
      return [];
    }
  }

  async close(): Promise<void> {
    this.child.stdin.end();
    await new Promise((r) => this.child.once('close', r));
  }
}

export function resultText(msg: Json): string {
  const result = msg.result as { content?: { text?: string }[] } | undefined;
  return (result?.content ?? []).map((c) => c.text ?? '').join('\n');
}

export function isToolError(msg: Json): boolean {
  return (msg.result as { isError?: boolean } | undefined)?.isError === true;
}

export async function waitFor<T>(fn: () => Promise<T | undefined> | T | undefined, timeoutMs = 5000): Promise<T> {
  const start = Date.now();
  for (;;) {
    const v = await fn();
    if (v !== undefined) return v;
    if (Date.now() - start > timeoutMs) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 50));
  }
}
