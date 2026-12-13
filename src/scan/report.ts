import { scanClients, knownClientConfigs, type ClientScan } from './clients.ts';
import { scanExtensions, type ExtensionAssessment } from './extensions.ts';
import { assessServer, type ServerAssessment, type Severity } from './risk.ts';

export type ScanReport = {
  scannedAt: string;
  clients: { client: string; file: string; found: boolean; error?: string; serverCount: number }[];
  servers: ServerAssessment[];
  extensions: ExtensionAssessment[];
  summary: {
    aiApps: number;
    servers: number;
    unprotected: number;
    highRisk: number;
    aiExtensions: number;
    canReachMoney: number;
  };
};

export function buildReport(options: { includeNonAiExtensions?: boolean; cwd?: string } = {}): ScanReport {
  const clientScans: ClientScan[] = scanClients(knownClientConfigs(undefined, options.cwd));
  const servers = clientScans.flatMap((c) => c.servers.map(assessServer));
  const extensions = scanExtensions({ includeNonAi: options.includeNonAiExtensions });
  return {
    scannedAt: new Date().toISOString(),
    clients: clientScans.map((c) => ({ client: c.client, file: c.file, found: c.found, error: c.error, serverCount: c.servers.length })),
    servers,
    extensions,
    summary: {
      aiApps: clientScans.filter((c) => c.found).length,
      servers: servers.length,
      unprotected: servers.filter((s) => !s.protected && s.transport === 'stdio' && !s.disabled).length,
      highRisk: servers.filter((s) => s.risk === 'high').length + extensions.filter((e) => e.risk === 'high').length,
      aiExtensions: extensions.filter((e) => e.isAi).length,
      canReachMoney: servers.filter((s) => s.capabilities.includes('money')).length,
    },
  };
}

const MARK: Record<Severity, string> = { high: 'HIGH', medium: 'MED ', low: 'low ' };

/** A plain-text report for the terminal. */
export function formatReport(r: ScanReport): string {
  const lines: string[] = [];
  const s = r.summary;
  lines.push('Nutus scan');
  lines.push('=============');
  lines.push(
    `${s.aiApps} AI app config(s) found · ${s.servers} tool server(s) · ${s.unprotected} not protected · ` +
      `${s.highRisk} high risk · ${s.aiExtensions} AI browser extension(s)`,
  );
  lines.push('');
  lines.push('AI apps checked');
  for (const c of r.clients) {
    const state = c.error ? `could not read (${c.error})` : c.found ? `${c.serverCount} server(s)` : 'not installed';
    lines.push(`  ${c.found ? '•' : '·'} ${c.client.padEnd(24)} ${state}`);
  }
  if (r.servers.length > 0) {
    lines.push('');
    lines.push('Tool servers (what your AI agents can use)');
    for (const sv of r.servers) {
      const tags = [sv.protected ? 'protected' : sv.transport === 'remote' ? 'remote' : 'NOT protected', sv.disabled ? 'disabled' : '']
        .filter(Boolean)
        .join(', ');
      lines.push(`  [${MARK[sv.risk]}] ${sv.name}  (${sv.client}; ${tags})`);
      lines.push(`         reaches: ${sv.capabilities.length ? sv.capabilities.join(', ') : 'unknown'}`);
      lines.push(`         runs:    ${sv.launch.length > 110 ? `${sv.launch.slice(0, 107)}...` : sv.launch}`);
      for (const f of sv.findings) lines.push(`         - ${f.message}`);
    }
  }
  if (r.extensions.length > 0) {
    lines.push('');
    lines.push('AI browser extensions');
    for (const e of r.extensions) {
      lines.push(`  [${MARK[e.risk]}] ${e.name} ${e.version}  (${e.browser}, ${e.profile})`);
      if (e.access.length) lines.push(`         can access: ${e.access.join(', ')}`);
    }
  }
  if (s.unprotected > 0) {
    lines.push('');
    lines.push(`Next: run "nutus protect" to see how ${s.unprotected} server(s) would be routed through Nutus.`);
  }
  return lines.join('\n');
}
