import os from 'node:os';
import { listAddonsState } from '../watch/addons.ts';
import type { ScanReport } from './report.ts';

/**
 * The shareable "AI exposure scan": one printable page (HTML, no scripts) that
 * lists the AI tools on a computer and what each can reach. The Mac app saves it
 * as a PDF; `nutus report` writes the HTML for any browser to print.
 */

const esc = (s: unknown) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);

const RISK_LABEL: Record<string, string> = { high: 'High', medium: 'Medium', low: 'Low', info: 'Low' };

export function renderReportHtml(r: ScanReport, opts: { preparedFor?: string; preparedBy?: string; computer?: string } = {}): string {
  const s = r.summary;
  const computer = opts.computer ?? os.hostname().replace(/\.local$/, '');
  const date = new Date(r.scannedAt).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const { addons } = listAddonsState();
  const flaggedAddons = addons.filter((a) => a.status === 'flagged');

  const actions: string[] = [];
  if (s.unprotected > 0) actions.push(`Route the ${s.unprotected} unprotected tool server${s.unprotected === 1 ? '' : 's'} through Nutus so risky actions wait for a person.`);
  if (s.canReachMoney > 0) actions.push('Set spending limits for the tools that can move money.');
  if (s.highRisk > 0) actions.push(`Review the ${s.highRisk} high-risk item${s.highRisk === 1 ? '' : 's'} below; remove any nobody recognises.`);
  if (flaggedAddons.length > 0) actions.push(`Check the ${flaggedAddons.length} flagged add-on${flaggedAddons.length === 1 ? '' : 's'}; quarantine any nobody installed on purpose.`);
  if (actions.length === 0) actions.push('No urgent actions. Re-run this scan after installing new AI tools.');

  const serverRows = r.servers
    .map(
      (sv) => `<tr><td><b>${esc(sv.name)}</b><div class="sub">${esc(sv.client)}</div></td>
<td>${sv.capabilities.length ? esc(sv.capabilities.join(', ')) : 'unknown'}</td>
<td><span class="risk ${esc(sv.risk)}">${esc(RISK_LABEL[sv.risk] ?? sv.risk)}</span></td>
<td>${sv.disabled ? 'Disabled' : sv.protected ? 'Protected' : sv.transport === 'remote' ? 'Online, not routed' : '<b>Not protected</b>'}</td>
<td>${sv.findings.slice(0, 3).map((f) => esc(f.message)).join('<br>') || '—'}</td></tr>`,
    )
    .join('\n');
  const extRows = r.extensions
    .filter((e) => e.isAi)
    .map(
      (e) => `<tr><td><b>${esc(e.name)}</b><div class="sub">${esc(e.browser)}</div></td><td>${esc(e.access.join(', ') || '—')}</td>
<td><span class="risk ${esc(e.risk)}">${esc(RISK_LABEL[e.risk] ?? e.risk)}</span></td><td>${e.findings.slice(0, 2).map((f) => esc(f.message)).join('<br>') || '—'}</td></tr>`,
    )
    .join('\n');
  const addonRows = addons
    .map(
      (a) => `<tr><td><b>${esc(a.name)}</b><div class="sub">${esc(a.app)} ${esc(a.kind)}</div></td>
<td>${a.status === 'flagged' ? '<b>Needs a look</b>' : a.status === 'trusted' ? 'Trusted by you' : 'No problems found'}</td>
<td>${a.findings.slice(0, 2).map((f) => esc(f.message)).join('<br>') || '—'}</td></tr>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>AI exposure scan — ${esc(computer)}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>
  @page { size: letter; margin: 16mm 14mm; }
  body { font: 11pt/1.45 -apple-system, "Helvetica Neue", Arial, sans-serif; color: #1c2b27; margin: 0; }
  h1 { font-size: 20pt; margin: 0 0 2px; color: #0e4d3f; } h2 { font-size: 13pt; margin: 22px 0 8px; color: #0e4d3f; }
  .meta { color: #5b6b66; font-size: 10pt; } .sub { color: #6b7a75; font-size: 9pt; }
  .tiles { display: flex; gap: 10px; margin: 16px 0 4px; } .tile { flex: 1; border: 1px solid #d7e2de; border-radius: 8px; padding: 10px; }
  .tile b { display: block; font-size: 18pt; color: #0e4d3f; } .tile span { font-size: 9pt; color: #5b6b66; }
  table { width: 100%; border-collapse: collapse; font-size: 9.5pt; } th { text-align: left; color: #5b6b66; font-weight: 600; border-bottom: 1.5px solid #c9d6d1; padding: 6px 6px; }
  td { border-bottom: 1px solid #e3ebe8; padding: 6px; vertical-align: top; } tr { page-break-inside: avoid; }
  .risk { padding: 1px 7px; border-radius: 9px; font-size: 8.5pt; font-weight: 600; } .risk.high { background: #fbe1df; color: #9a2318; }
  .risk.medium { background: #fdf0d5; color: #8a5a00; } .risk.low, .risk.info { background: #e3f1ec; color: #1f6b55; }
  ol { margin: 6px 0 0 18px; padding: 0; } .empty { color: #6b7a75; font-style: italic; }
  footer { margin-top: 26px; font-size: 8.5pt; color: #7a8984; border-top: 1px solid #e3ebe8; padding-top: 8px; }
</style></head><body>
<h1>AI exposure scan</h1>
<div class="meta">${esc(computer)} · ${esc(date)}${opts.preparedFor ? ` · Prepared for ${esc(opts.preparedFor)}` : ''}${opts.preparedBy ? ` · By ${esc(opts.preparedBy)}` : ''}</div>
<div class="tiles">
  <div class="tile"><b>${s.aiApps}</b><span>AI apps found</span></div>
  <div class="tile"><b>${s.servers}</b><span>Tool servers</span></div>
  <div class="tile"><b>${s.unprotected}</b><span>Not protected</span></div>
  <div class="tile"><b>${s.canReachMoney}</b><span>Can reach money</span></div>
  <div class="tile"><b>${s.aiExtensions}</b><span>AI browser extensions</span></div>
</div>
<h2>What to do next</h2><ol>${actions.map((a) => `<li>${esc(a)}</li>`).join('')}</ol>
<h2>Tool servers AI apps can use</h2>
${serverRows ? `<table><tr><th>Tool server</th><th>Can reach</th><th>Risk</th><th>Status</th><th>Notes</th></tr>${serverRows}</table>` : '<p class="empty">No tool servers are set up in the AI apps on this computer.</p>'}
<h2>AI browser extensions</h2>
${extRows ? `<table><tr><th>Extension</th><th>Can access</th><th>Risk</th><th>Notes</th></tr>${extRows}</table>` : '<p class="empty">No AI browser extensions found.</p>'}
<h2>Skills and plug-ins</h2>
${addonRows ? `<table><tr><th>Add-on</th><th>Status</th><th>Notes</th></tr>${addonRows}</table>` : '<p class="empty">No AI skills or plug-ins installed.</p>'}
<footer>Made by Nutus. This scan reads settings and add-on files on this computer only; it changes nothing and sends nothing anywhere. It can't see AI built into websites or tools that run entirely online.</footer>
</body></html>
`;
}
