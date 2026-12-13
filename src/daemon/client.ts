import { nutusFile } from '../paths.ts';
import { parseChoice } from '../policy/guards.ts';
import { readJsonFile, isRecord } from '../util.ts';

export type DaemonInfo = { port: number; token: string; pid: number; startedAt: string };

export type ApprovalRequest = {
  source: 'gateway' | 'claude-code';
  server: string;
  tool: string;
  category: string;
  reason: string;
  args: string;
};

export type ApprovalAnswer =
  | { decision: 'allow'; remember: boolean; forMinutes?: number }
  | { decision: 'deny'; remember: boolean }
  | { decision: 'timeout' }
  | { decision: 'unavailable'; detail: string };

export function daemonInfoPath(): string {
  return nutusFile('daemon.json');
}

export function readDaemonInfo(): DaemonInfo | null {
  const parsed = readJsonFile(daemonInfoPath());
  if (!parsed?.ok || !isRecord(parsed.value)) return null;
  const v = parsed.value;
  if (typeof v.port !== 'number' || typeof v.token !== 'string' || typeof v.pid !== 'number') return null;
  return { port: v.port, token: v.token, pid: v.pid, startedAt: String(v.startedAt ?? '') };
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM means it exists but belongs to someone else.
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/**
 * Asks a person, through the dashboard, whether an action may go ahead.
 * Holds the request open until they answer or the timeout passes.
 */
export async function requestApproval(req: ApprovalRequest, timeoutSec: number): Promise<ApprovalAnswer> {
  const info = readDaemonInfo();
  if (!info) return { decision: 'unavailable', detail: 'The Nutus dashboard is not running.' };
  if (!processAlive(info.pid)) return { decision: 'unavailable', detail: 'The Nutus dashboard is not running.' };
  try {
    const res = await fetch(`http://127.0.0.1:${info.port}/api/approvals`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-nutus-token': info.token },
      body: JSON.stringify({ ...req, timeoutSec }),
      signal: AbortSignal.timeout((timeoutSec + 5) * 1000),
    });
    if (!res.ok) return { decision: 'unavailable', detail: `The dashboard answered ${res.status}.` };
    const body = (await res.json()) as unknown;
    const choice = parseChoice(body);
    if (choice) return choice;
    return { decision: 'timeout' };
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    if (name === 'TimeoutError' || name === 'AbortError') return { decision: 'timeout' };
    return { decision: 'unavailable', detail: 'Could not reach the Nutus dashboard.' };
  }
}
