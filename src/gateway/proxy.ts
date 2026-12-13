import { spawn } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import { loadPolicy } from '../policy/policy.ts';
import { isRecord } from '../util.ts';
import { Interceptor, idKey, isRequest, toolErrorMessage, type JsonRpcId, type Message } from './interceptor.ts';

export { resultWarning } from './interceptor.ts';

/**
 * The stdio MCP gateway. An AI app starts `nutus wrap --server NAME -- <real server command>`
 * instead of the real server. Nutus starts the real server and relays the newline-delimited
 * JSON-RPC messages both ways (MCP's stdio transport); the Interceptor decides tool calls and
 * checks tool lists and results. Everything else passes through untouched.
 */

export type GatewayOptions = {
  server: string;
  command: string;
  args: string[];
  input?: Readable;
  output?: Writable;
  errorOutput?: Writable;
};

export function lineReader(stream: Readable, onLine: (line: string) => void, onEnd: () => void): void {
  stream.setEncoding('utf8');
  let buf = '';
  stream.on('data', (chunk: string) => {
    buf += chunk;
    let i: number;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, '');
      buf = buf.slice(i + 1);
      if (line.trim()) onLine(line);
    }
  });
  stream.on('end', () => {
    if (buf.trim()) onLine(buf);
    buf = '';
    onEnd();
  });
}

export function runGateway(opts: GatewayOptions): Promise<number> {
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stdout;
  const errOut = opts.errorOutput ?? process.stderr;

  for (const w of loadPolicy().warnings) errOut.write(`nutus: ${w}\n`);

  const interceptor = new Interceptor(opts.server);
  const pending = new Map<string, string>();
  let inFlightApprovals = 0;

  const toClient = (m: unknown) => output.write(`${typeof m === 'string' ? m : JSON.stringify(m)}\n`);

  return new Promise<number>((resolve) => {
    const child = spawn(opts.command, opts.args, {
      stdio: ['pipe', 'pipe', 'inherit'],
      env: process.env,
      // Windows needs a shell to start npx.cmd and similar.
      shell: process.platform === 'win32',
    });
    let finished = false;
    const finish = (code: number) => {
      if (finished) return;
      finished = true;
      resolve(code);
    };

    child.on('error', (err) => {
      errOut.write(`nutus: could not start "${opts.command}": ${err.message}\n`);
      finish(127);
    });
    child.on('close', (code, signal) => finish(code ?? (signal ? 1 : 0)));
    child.stdin.on('error', () => {
      // The server went away; 'close' reports it.
    });

    const toServer = (m: unknown) => {
      if (!child.stdin.writable) return;
      child.stdin.write(`${typeof m === 'string' ? m : JSON.stringify(m)}\n`);
    };

    async function handleToolCall(msg: Message): Promise<void> {
      inFlightApprovals++;
      try {
        const decision = await interceptor.decideToolCall(msg);
        if (decision.kind === 'reply') {
          toClient(decision.reply);
          return;
        }
        pending.set(idKey(msg.id), 'tools/call');
        toServer(msg);
        interceptor.forwarded(decision.charges);
      } finally {
        inFlightApprovals--;
      }
    }

    function onClientMessage(msg: unknown): void {
      if (!isRecord(msg)) {
        toServer(msg);
        return;
      }
      if (isRequest(msg)) {
        if (msg.method === 'tools/call') {
          void handleToolCall(msg).catch((err: unknown) => {
            errOut.write(`nutus: ${err instanceof Error ? err.message : String(err)}\n`);
            toClient(toolErrorMessage(msg.id as JsonRpcId, 'Nutus hit an internal error and did not run this tool.'));
          });
          return;
        }
        pending.set(idKey(msg.id), msg.method as string);
      }
      toServer(msg);
    }

    function onServerMessage(msg: unknown): void {
      if (isRecord(msg) && 'id' in msg && !('method' in msg)) {
        const method = pending.get(idKey(msg.id));
        if (method) {
          pending.delete(idKey(msg.id));
          msg = interceptor.transformResponse(msg, method);
        }
      }
      toClient(msg);
    }

    const parseLines = (handle: (m: unknown) => void, raw: (line: string) => void) => (line: string) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        raw(line);
        return;
      }
      // JSON-RPC batches (older MCP versions): judge each message on its own so none slips past.
      if (Array.isArray(parsed)) parsed.forEach(handle);
      else handle(parsed);
    };

    lineReader(input, parseLines(onClientMessage, toServer), () => {
      // Let approvals in progress finish before closing the server's input.
      const close = () => (inFlightApprovals > 0 ? setTimeout(close, 100) : child.stdin.end());
      close();
    });
    lineReader(child.stdout, parseLines(onServerMessage, toClient), () => {});

    if (!opts.input) {
      const forward = (sig: NodeJS.Signals) => () => {
        if (!child.killed) child.kill(sig);
      };
      process.on('SIGINT', forward('SIGINT'));
      process.on('SIGTERM', forward('SIGTERM'));
    }
  });
}
