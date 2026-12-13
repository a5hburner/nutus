import path from 'node:path';

export type Launch = { command: string; args: string[] };

/** If a server launch already goes through `nutus wrap`, returns the original launch inside it. */
export function unwrapLaunch(launch: Launch): { wrapped: boolean; inner: Launch; serverName?: string } {
  const all = [launch.command, ...launch.args];
  const wrapAt = all.findIndex(
    (a, i) => a === 'wrap' && i > 0 && /nutus(\.js)?$/.test(path.basename(all[i - 1] ?? '')),
  );
  if (wrapAt === -1) return { wrapped: false, inner: launch };
  const sep = all.indexOf('--', wrapAt);
  if (sep === -1 || sep === all.length - 1) return { wrapped: false, inner: launch };
  const opts = all.slice(wrapAt + 1, sep);
  const nameAt = opts.indexOf('--server');
  const inner = all.slice(sep + 1);
  return {
    wrapped: true,
    inner: { command: inner[0] as string, args: inner.slice(1) },
    serverName: nameAt >= 0 ? opts[nameAt + 1] : undefined,
  };
}

/** Builds the launch that routes a server through the gateway. */
export function wrapLaunch(inner: Launch, serverName: string, nodePath: string, nutusBin: string): Launch {
  return { command: nodePath, args: [nutusBin, 'wrap', '--server', serverName, '--', inner.command, ...inner.args] };
}
