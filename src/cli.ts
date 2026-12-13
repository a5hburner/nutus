import { execFile } from 'node:child_process';
import { parseArgs } from 'node:util';
import { readDaemonInfo } from './daemon/client.ts';
import { ApnsSender, apnsConfigFromEnv } from './relay/apns.ts';
import { createRelayGroup, inviteLink, joinRelayGroup, loadRelayConfig, removeRelayConfig } from './relay/link.ts';
import { startRelay } from './relay/server.ts';
import { startDaemon } from './daemon/server.ts';
import { runGateway } from './gateway/proxy.ts';
import { applyHookInstall, planHookInstall, runClaudeCodeHook } from './hooks/claudeCode.ts';
import { nutusBin, nutusDir } from './paths.ts';
import { initPolicy, loadPolicy, policyPath } from './policy/policy.ts';
import { applyPlan, describeChange, planProtect } from './protect/protect.ts';
import { inspectPath } from './scan/inspect.ts';
import { buildReport, formatReport } from './scan/report.ts';
import { activityToCsv, readActivity, readActivitySince } from './store/activity.ts';
import fs from 'node:fs';
import { readReceipts, receiptsToCsv } from './store/receipts.ts';
import { buildSummary } from './store/summary.ts';
import { renderReportHtml } from './scan/htmlReport.ts';
import { checkAddons, listAddonsState, quarantineAddon, restoreAddon, trustAddon } from './watch/addons.ts';
import { checkConfigs, keepConfigChange, listConfigChanges, undoConfigChange } from './watch/configs.ts';

const HELP = `Nutus: see every AI agent tool on this computer, and make risky actions wait for a person.

Usage: nutus <command> [options]

  scan [--json] [--all-extensions]     List AI apps, their tool servers and AI browser extensions, with risks.
  protect [--apply] [--client NAME]    Route tool servers through Nutus (shows the plan unless --apply).
          [--include-remote]           Also route online tool servers (needs Nutus running).
  unprotect [--apply] [--client NAME]  Undo "protect".
  daemon [--port N] [--no-open]        Start the dashboard where you approve or decline risky actions.
         [--lan] [--lan-port N]       Also let paired phones approve over Wi-Fi (TLS, pairing by QR code).
         [--no-notify]                Don't show desktop notifications (the Mac app shows its own).
  install-hook claude-code [--apply]   Add Nutus's check to Claude Code (shows the change unless --apply).
  inspect <path> [--json]              Check a skill, plug-in or tool server's files before installing it.
  log [-n N]                           Show recent activity.
  export [--days N] [--format csv|json] [-o FILE]
                                       Export the activity log for an auditor or insurer (default: 30 days, CSV).
  receipts [--days N] [--format csv|json] [-o FILE]
                                       Receipts for purchases and payments AI made (for card disputes).
  summary [--days N]                   Plain-English summary of what AI did and what Nutus stopped (default: 7 days).
  report [-o FILE] [--for NAME] [--by NAME]
                                       Printable "AI exposure scan" (HTML; print it to PDF from a browser).
  addons [check | trust PATH | quarantine PATH | restore ID] [--json]
                                       AI skills and plug-ins, checked for warning signs and copycat names.
  changes [keep ID | undo ID] [--json] Changes to AI apps' settings that Nutus noticed; keep or undo them.
  init                                 Write the default policy to ${'~/.nutus/policy.json'}.

Relay (alerts and approvals away from this Wi-Fi, teams, family checks):
  relay connect --url URL [--team] [--name NAME]   Put this computer in a new relay group.
  relay invite-computer                            Print an invite link for another computer (teams).
  relay join <invite link>                         Join another computer's team group.
  relay status | relay leave
  relay serve [--port N] [--data DIR] [--tls-cert F --tls-key F] [--trust-proxy]
                                                   Run the relay service itself (APNS_* env for push).

Used by AI apps (you don't run these yourself):
  wrap --server NAME -- <command> [args...]   Start a tool server behind Nutus's gateway.
  hook claude-code                            Claude Code PreToolUse hook (reads the call on stdin).
`;

function out(text: string): void {
  process.stdout.write(`${text}\n`);
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

function openInBrowser(url: string): void {
  const [cmd, args] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : ['xdg-open', [url]];
  execFile(cmd as string, args as string[], () => {});
}

export async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;

  switch (command) {
    case undefined:
    case 'help':
    case '--help':
    case '-h':
      out(HELP);
      return 0;

    case 'wrap': {
      const sep = rest.indexOf('--');
      if (sep === -1 || sep === rest.length - 1) {
        process.stderr.write('nutus wrap: expected  --server NAME -- <command> [args...]\n');
        return 2;
      }
      const { values } = parseArgs({ args: rest.slice(0, sep), options: { server: { type: 'string' } } });
      const inner = rest.slice(sep + 1);
      return runGateway({ server: values.server ?? (inner[0] as string), command: inner[0] as string, args: inner.slice(1) });
    }

    case 'hook': {
      if (rest[0] !== 'claude-code') {
        process.stderr.write('nutus hook: only "claude-code" is supported\n');
        return 2;
      }
      try {
        const result = await runClaudeCodeHook(await readStdin());
        if (result.stdout) out(result.stdout);
        return result.exitCode;
      } catch (err) {
        // Never break Claude Code: on an internal error, say nothing and let its own permissions apply.
        process.stderr.write(`nutus hook: ${err instanceof Error ? err.message : String(err)}\n`);
        return 0;
      }
    }

    case 'scan': {
      const { values } = parseArgs({ args: rest, options: { json: { type: 'boolean' }, 'all-extensions': { type: 'boolean' } } });
      const report = buildReport({ includeNonAiExtensions: values['all-extensions'] });
      out(values.json ? JSON.stringify(report, null, 2) : formatReport(report));
      return 0;
    }

    case 'protect':
    case 'unprotect': {
      const { values } = parseArgs({ args: rest, options: { apply: { type: 'boolean' }, client: { type: 'string', multiple: true }, 'include-remote': { type: 'boolean' } } });
      const undo = command === 'unprotect';
      const plan = planProtect({ clients: values.client, undo, nodePath: process.execPath, nutusBin: nutusBin(), includeRemote: values['include-remote'] });
      if (plan.changes.length === 0) out(undo ? 'Nothing to undo: no servers are routed through Nutus.' : 'Nothing to change: every local tool server is already protected.');
      for (const c of plan.changes) {
        out(`${c.client} › ${c.server}`);
        const d = describeChange(c);
        out(`   now:   ${d.now}`);
        out(`   after: ${d.after}`);
      }
      for (const s of plan.skipped) out(`skipped ${s.client}${s.server ? ` › ${s.server}` : ''}: ${s.why}`);
      if (plan.changes.length === 0) return 0;
      if (!values.apply) {
        out(`\nNothing written. Run "nutus ${command} --apply" to make these changes (each file is backed up to ${nutusDir()}/backups first).`);
        return 0;
      }
      const backups = applyPlan(plan);
      out(`\nDone. Backups: ${backups.join(', ')}`);
      out('Restart the AI apps above so they pick up the change.');
      if (!undo) {
        initPolicy();
        out('Start the dashboard with "nutus daemon" so risky actions can be approved.');
      }
      return 0;
    }

    case 'install-hook': {
      if (rest[0] !== 'claude-code') {
        process.stderr.write('nutus install-hook: only "claude-code" is supported\n');
        return 2;
      }
      const { values } = parseArgs({ args: rest.slice(1), options: { apply: { type: 'boolean' } } });
      const plan = planHookInstall(process.execPath, nutusBin());
      if (plan.error) {
        process.stderr.write(`${plan.error}\n`);
        return 1;
      }
      if (plan.alreadyInstalled) {
        out(`Already installed in ${plan.file}.`);
        return 0;
      }
      out(`Will add a PreToolUse hook to ${plan.file}:`);
      out(JSON.stringify((plan.next as { hooks: unknown }).hooks, null, 2));
      if (!values.apply) {
        out('\nNothing written. Add --apply to install it.');
        return 0;
      }
      applyHookInstall(plan);
      initPolicy();
      out('Installed. New Claude Code sessions will check risky actions with Nutus.');
      return 0;
    }

    case 'daemon': {
      const { values } = parseArgs({ args: rest, options: { port: { type: 'string' }, 'no-open': { type: 'boolean' }, lan: { type: 'boolean' }, 'lan-port': { type: 'string' }, 'no-notify': { type: 'boolean' } } });
      const existing = readDaemonInfo();
      if (existing) {
        try {
          process.kill(existing.pid, 0);
          out(`Nutus is already running: http://127.0.0.1:${existing.port}/#token=${existing.token}`);
          return 0;
        } catch {
          // stale file from a crash; start a new one
        }
      }
      initPolicy();
      for (const w of loadPolicy().warnings) process.stderr.write(`nutus: ${w}\n`);
      const daemon = await startDaemon({
        port: values.port ? Number(values.port) : 7801,
        scanOnStart: true,
        lan: values.lan,
        lanPort: values['lan-port'] ? Number(values['lan-port']) : undefined,
        notify: !values['no-notify'],
        httpGatewayPort: 7803,
        watchIntervalMs: 30_000,
      });
      out(`Nutus dashboard: ${daemon.url}`);
      out(`Policy: ${policyPath()}`);
      if (daemon.lan) out(`Phones: listening on port ${daemon.lan.port} (TLS). Pair from the Mac app or the dashboard.`);
      out('Leave this running. Press Ctrl+C to stop.');
      if (!values['no-open']) openInBrowser(daemon.url);
      await new Promise<void>((resolve) => {
        const stop = () => void daemon.close().then(resolve);
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
      });
      return 0;
    }

    case 'inspect': {
      const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { json: { type: 'boolean' } } });
      const target = positionals[0];
      if (!target) {
        process.stderr.write('nutus inspect: give a file or folder to check\n');
        return 2;
      }
      const result = inspectPath(target);
      if (values.json) out(JSON.stringify(result, null, 2));
      else {
        out(`Checked ${result.files} file(s) in ${target}.`);
        if (result.results.length === 0) out('No warning signs found. (This is a check for known patterns, not a guarantee.)');
        for (const r of result.results) {
          out(`\n${r.file}`);
          for (const f of r.findings) out(`  [${f.severity.toUpperCase()}] ${f.message}`);
        }
      }
      // Exit 2 on high findings so it can gate installs and CI.
      return result.results.some((r) => r.findings.some((f) => f.severity === 'high')) ? 2 : 0;
    }

    case 'log': {
      const { values } = parseArgs({ args: rest, options: { n: { type: 'string', short: 'n' } } });
      const entries = readActivity(Number(values.n ?? 30) || 30);
      if (entries.length === 0) out('No activity yet.');
      for (const e of entries.reverse()) {
        out(`${e.ts.slice(0, 19).replace('T', ' ')}  ${e.outcome.padEnd(11)} ${[e.server, e.tool].filter(Boolean).join(' › ')}${e.reason ? `  — ${e.reason}` : ''}`);
      }
      return 0;
    }

    case 'export': {
      const { values } = parseArgs({ args: rest, options: { days: { type: 'string' }, format: { type: 'string' }, o: { type: 'string', short: 'o' } } });
      const days = Math.min(Math.max(Number(values.days ?? 30) || 30, 1), 3650);
      const entries = readActivitySince(Date.now() - days * 86_400_000);
      const text = values.format === 'json' ? `${JSON.stringify(entries, null, 2)}\n` : activityToCsv(entries);
      if (values.o) {
        fs.writeFileSync(values.o, text, { mode: 0o600 });
        out(`Wrote ${entries.length} entries to ${values.o}`);
      } else {
        process.stdout.write(text);
      }
      return 0;
    }

    case 'receipts': {
      const { values } = parseArgs({ args: rest, options: { days: { type: 'string' }, format: { type: 'string' }, o: { type: 'string', short: 'o' } } });
      const receipts = readReceipts(Math.min(Math.max(Number(values.days ?? 3650) || 3650, 1), 3650));
      if (values.format === 'csv' || values.format === 'json' || values.o) {
        const text = values.format === 'json' ? `${JSON.stringify(receipts, null, 2)}\n` : receiptsToCsv(receipts);
        if (values.o) {
          fs.writeFileSync(values.o, text, { mode: 0o600 });
          out(`Wrote ${receipts.length} receipt(s) to ${values.o}`);
        } else process.stdout.write(text);
        return 0;
      }
      if (receipts.length === 0) out('No AI purchases or payments yet.');
      for (const r of receipts) {
        const amount = r.amount === null ? 'amount unknown' : `${r.amount.toFixed(2)}${r.currency ? ` ${r.currency}` : ''}`;
        const store = r.merchant ?? r.domain ?? 'store unknown';
        const age = r.storeAgeDays === null ? '' : `, website ${r.storeAgeDays} days old`;
        out(`${r.ts.slice(0, 16).replace('T', ' ')}  ${amount.padEnd(16)} ${store}${age}  (${r.tool}; approved by ${r.approvedBy})`);
      }
      return 0;
    }

    case 'summary': {
      const { values } = parseArgs({ args: rest, options: { days: { type: 'string' }, json: { type: 'boolean' } } });
      const s = buildSummary(Math.min(Math.max(Number(values.days ?? 7) || 7, 1), 365));
      out(values.json ? JSON.stringify(s, null, 2) : s.text);
      return 0;
    }

    case 'report': {
      const { values } = parseArgs({ args: rest, options: { o: { type: 'string', short: 'o' }, for: { type: 'string' }, by: { type: 'string' } } });
      const html = renderReportHtml(buildReport(), { preparedFor: values.for, preparedBy: values.by });
      if (values.o) {
        fs.writeFileSync(values.o, html, { mode: 0o644 });
        out(`Wrote the scan report to ${values.o}. Open it in a browser and print to PDF.`);
      } else process.stdout.write(html);
      return 0;
    }

    case 'addons': {
      const json = rest.includes('--json');
      const [sub, arg] = rest.filter((a) => a !== '--json');
      if (sub === 'trust' && arg) out(`Trusted ${trustAddon(arg).name} until it changes.`);
      else if (sub === 'quarantine' && arg) out(`Moved to quarantine: ${quarantineAddon(arg).movedTo}`);
      else if (sub === 'restore' && arg) out(`Put back: ${restoreAddon(arg).original}`);
      else if (sub && sub !== 'check') {
        out('Usage: nutus addons [check | trust PATH | quarantine PATH | restore ID] [--json]');
        return 2;
      }
      checkAddons();
      const state = listAddonsState();
      if (json) {
        out(JSON.stringify(state, null, 2));
        return 0;
      }
      if (state.addons.length === 0) out('No AI skills or plug-ins installed.');
      for (const a of state.addons) {
        const mark = a.status === 'flagged' ? 'CHECK' : a.status === 'trusted' ? 'trusted' : 'ok';
        out(`${mark.padEnd(8)} ${a.name}  (${a.app} ${a.kind})`);
        out(`         ${a.path}`);
        for (const f of a.findings.slice(0, 4)) out(`         - ${f.message}`);
      }
      for (const q of state.quarantine) out(`quarantined  ${q.name}  ${q.movedTo}  (restore id ${q.id})`);
      return 0;
    }

    case 'changes': {
      const json = rest.includes('--json');
      const [sub, id] = rest.filter((a) => a !== '--json');
      if (sub === 'keep' && id) out(`Kept the change to ${keepConfigChange(id).app} settings.`);
      else if (sub === 'undo' && id) {
        const { change, backup } = undoConfigChange(id);
        out(`Put back the last approved ${change.app} settings.${backup ? ` The changed file was saved to ${backup}.` : ''}`);
      } else if (sub) {
        out('Usage: nutus changes [keep ID | undo ID] [--json]');
        return 2;
      }
      checkConfigs();
      const changes = listConfigChanges();
      if (json) {
        out(JSON.stringify(changes, null, 2));
        return 0;
      }
      const pending = changes.filter((c) => c.status === 'pending');
      if (pending.length === 0) out('No AI app settings changes waiting for you.');
      for (const c of pending) {
        out(`${c.detectedAt.slice(0, 16).replace('T', ' ')}  ${c.app}${c.serious ? '  (risky)' : ''}  id ${c.id}`);
        for (const line of c.summary) out(`    - ${line}`);
      }
      return 0;
    }

    case 'relay': {
      const [sub, ...more] = rest;
      if (sub === 'serve') {
        const { values } = parseArgs({ args: more, options: { port: { type: 'string' }, data: { type: 'string' }, 'tls-cert': { type: 'string' }, 'tls-key': { type: 'string' }, 'trust-proxy': { type: 'boolean' } } });
        const apnsConfig = apnsConfigFromEnv();
        const tls = values['tls-cert'] && values['tls-key'] ? { cert: fs.readFileSync(values['tls-cert'], 'utf8'), key: fs.readFileSync(values['tls-key'], 'utf8') } : undefined;
        const relay = await startRelay({
          port: values.port ? Number(values.port) : 8787,
          dataDir: values.data ?? `${nutusDir()}/relay-data`,
          tls,
          apns: apnsConfig ? new ApnsSender(apnsConfig) : null,
          trustProxy: values['trust-proxy'],
        });
        out(`Nutus relay listening on port ${relay.port}${tls ? ' (TLS)' : ' (plain HTTP: put it behind an HTTPS proxy)'}.`);
        out(apnsConfig ? 'Push notifications: on.' : 'Push notifications: off (set APNS_KEY_PATH, APNS_KEY_ID, APNS_TEAM_ID).');
        await new Promise<void>((resolve) => {
          const stop = () => void relay.close().then(resolve);
          process.once('SIGINT', stop);
          process.once('SIGTERM', stop);
        });
        return 0;
      }
      if (sub === 'connect') {
        const { values } = parseArgs({ args: more, options: { url: { type: 'string' }, team: { type: 'boolean' }, name: { type: 'string' } } });
        if (!values.url) {
          process.stderr.write('nutus relay connect: give the relay address with --url https://…\n');
          return 2;
        }
        const c = await createRelayGroup(values.url, values.team ? 'team' : 'personal', values.name);
        out(`This computer is now in the ${c.kind} group "${c.groupName}" on ${c.url}.`);
        out('Restart Nutus, then pair your iPhone again so it can get alerts anywhere.');
        return 0;
      }
      if (sub === 'invite-computer') {
        const c = loadRelayConfig();
        if (!c) {
          process.stderr.write('Not connected to a relay. Run "nutus relay connect --url … --team" first.\n');
          return 1;
        }
        const { link } = await inviteLink(c, 'computer');
        out('On the other computer, run:');
        out(`  nutus relay join '${link}'`);
        out('The link works once, for 24 hours. It contains the group key: share it only with that computer\'s owner.');
        return 0;
      }
      if (sub === 'join') {
        if (!more[0]) {
          process.stderr.write('nutus relay join: give the invite link\n');
          return 2;
        }
        const c = await joinRelayGroup(more[0]);
        out(`Joined "${c.groupName}". Restart Nutus on this computer.`);
        return 0;
      }
      if (sub === 'status') {
        const c = loadRelayConfig();
        out(c ? `Relay: ${c.url} · ${c.kind} group "${c.groupName}"` : 'Not connected to a relay.');
        return 0;
      }
      if (sub === 'leave') {
        removeRelayConfig();
        out('This computer no longer uses the relay. Restart Nutus.');
        return 0;
      }
      process.stderr.write('nutus relay: use serve, connect, invite-computer, join, status or leave\n');
      return 2;
    }

    case 'init': {
      out(initPolicy() ? `Wrote ${policyPath()}` : `${policyPath()} already exists; left unchanged.`);
      return 0;
    }

    default:
      process.stderr.write(`nutus: unknown command "${command}"\n\n${HELP}`);
      return 2;
  }
}
