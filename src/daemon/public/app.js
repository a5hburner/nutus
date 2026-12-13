// Nutus dashboard. Everything that comes from tool servers (names, arguments,
// descriptions) is untrusted, so it is only ever set with textContent, never as HTML.
'use strict';

(function () {
  const hash = new URLSearchParams(location.hash.slice(1));
  if (hash.get('token')) {
    sessionStorage.setItem('nutus-token', hash.get('token'));
    history.replaceState(null, '', location.pathname);
  }
  const token = sessionStorage.getItem('nutus-token') || '';
  const $ = (id) => document.getElementById(id);

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (k === 'class') node.className = v;
        else if (k === 'on') for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
        else if (v !== undefined && v !== null) node.setAttribute(k, v);
      }
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: { 'x-nutus-token': token, ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) {
      $('auth-error').hidden = false;
      throw new Error('unauthorized');
    }
    return res.json();
  }

  const CATEGORY_WORDS = {
    money: 'Spend or move money',
    message: 'Send something to other people',
    destructive: 'Delete or undo something',
    execute: 'Run commands or code',
    secrets: 'Open files with keys or passwords',
    'changed-tool': 'Use a tool that changed',
    leak: 'Send a password, key or card number',
    write: 'Change something',
    read: 'Read information',
    unknown: 'Do something',
  };
  const OUTCOME_WORDS = {
    allowed: 'Allowed', approved: 'You allowed', denied: 'Stopped', blocked: 'Blocked', 'timed-out': 'No answer',
    'no-approver': 'Held', quarantined: 'Switched off', warned: 'Warning', changed: 'Changed', info: 'Note',
  };

  function time(iso) {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  }

  function prettyArgs(text) {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }

  let lastPendingKey = '';

  function renderPending(pending) {
    const key = pending.map((p) => p.id).join(',');
    $('pending-empty').hidden = pending.length > 0;
    document.title = pending.length ? `(${pending.length}) Nutus` : 'Nutus';
    if (key === lastPendingKey) return; // keep focus and scroll while cards are unchanged
    lastPendingKey = key;
    const box = $('pending');
    box.replaceChildren(
      ...pending.map((p) => {
        const decide = (decision, remember, forMinutes) => async (e) => {
          e.currentTarget.closest('.card').querySelectorAll('button').forEach((b) => (b.disabled = true));
          await api('POST', `/api/approvals/${p.id}`, { decision, remember, forMinutes }).catch(() => {});
          refresh();
        };
        return el('article', { class: 'card', 'aria-label': `Approval for ${p.tool}` },
          el('div', null, el('span', { class: 'pill ask' }, `${p.server} · ${p.source === 'claude-code' ? 'Claude Code' : 'tool server'}`)),
          el('div', { class: 'what' }, `${CATEGORY_WORDS[p.category] || 'Do something'}: ${p.tool}`),
          el('p', { class: 'muted' }, p.reason),
          el('pre', null, prettyArgs(p.args)),
          el('div', { class: 'actions' },
            el('button', { class: 'btn primary', type: 'button', on: { click: decide('allow', false) } }, 'Allow once'),
            el('button', { class: 'btn', type: 'button', title: `Allow ${p.tool} without asking for the next hour`, on: { click: decide('allow', false, 60) } }, 'Allow for 1 hour'),
            el('button', { class: 'btn danger', type: 'button', on: { click: decide('deny', false) } }, "Don't allow"),
            el('button', { class: 'btn quiet', type: 'button', on: { click: decide('allow', true) } }, 'Always allow'),
            el('button', { class: 'btn quiet', type: 'button', on: { click: decide('deny', true) } }, 'Always block'),
          ),
        );
      }),
    );
  }

  function renderInventory(inv) {
    const s = inv.summary;
    $('stats').replaceChildren(
      ...[
        [s.servers, 'tool servers found'],
        [s.unprotected, 'not protected by Nutus'],
        [s.highRisk, 'high risk'],
        [s.canReachMoney, 'can reach money'],
        [s.aiExtensions, 'AI browser extensions'],
      ].map(([n, label]) => el('div', { class: 'stat' }, el('b', null, String(n)), el('span', null, label))),
    );

    $('servers').replaceChildren(
      ...(inv.servers.length
        ? inv.servers.map((sv) =>
            el('tr', null,
              el('th', { scope: 'row' }, sv.name, el('span', { class: 'launch' }, sv.launch)),
              el('td', null, sv.client),
              el('td', null, sv.capabilities.length ? sv.capabilities.join(', ') : 'unknown'),
              el('td', null, el('span', { class: `pill ${sv.risk}` }, sv.risk)),
              el('td', null, el('span', { class: `pill ${sv.protected ? 'yes' : 'no'}` },
                sv.protected ? 'Yes' : sv.transport === 'remote' ? 'Remote' : 'No')),
              el('td', null, sv.findings.length ? el('ul', null, sv.findings.map((f) => el('li', null, f.message))) : ''),
            ))
        : [el('tr', null, el('td', { colspan: '6' }, 'No AI app tool settings found on this computer.'))]),
    );

    $('ext-empty').hidden = inv.extensions.length > 0;
    $('ext-table').hidden = inv.extensions.length === 0;
    $('extensions').replaceChildren(
      ...inv.extensions.map((e) =>
        el('tr', null,
          el('th', { scope: 'row' }, `${e.name} ${e.version}`),
          el('td', null, `${e.browser} (${e.profile})`),
          el('td', null, e.access.length ? e.access.join(', ') : 'only sites it asks for'),
          el('td', null, el('span', { class: `pill ${e.risk}` }, e.risk)),
        )),
    );
  }

  function renderRules(policy) {
    const w = $('policy-warnings');
    w.hidden = !policy.warnings.length;
    w.textContent = policy.warnings.join(' ');
    $('rules-empty').hidden = policy.rules.length > 0;
    $('rules').replaceChildren(
      ...policy.rules.map((r, i) =>
        el('li', null,
          el('span', null,
            el('span', { class: `pill ${r.decision === 'allow' ? 'allowed' : r.decision === 'deny' ? 'denied' : 'ask'}` }, `Always ${r.decision}`),
            ` ${r.server || 'any server'} → ${r.tool || 'any tool'}${r.argsMatch ? ` (when arguments match ${r.argsMatch})` : ''}`),
          el('button', {
            class: 'btn quiet', type: 'button', 'aria-label': `Remove rule ${i + 1}`,
            on: { click: async () => { await api('DELETE', `/api/rules/${i}`).catch(() => {}); refresh(); } },
          }, 'Remove'),
        )),
    );
  }

  function renderActivity(activity) {
    $('activity').replaceChildren(
      ...(activity.length
        ? activity.map((a) =>
            el('li', null,
              el('time', { datetime: a.ts }, time(a.ts)),
              el('span', null, el('span', { class: `pill ${a.outcome}` }, OUTCOME_WORDS[a.outcome] || a.outcome)),
              el('span', { class: 'detail' },
                [a.server, a.tool].filter(Boolean).join(' → '),
                a.reason ? ` — ${a.reason}` : '',
              ),
            ))
        : [el('li', null, el('span', null), el('span', null), el('span', { class: 'muted' }, 'Nothing yet.'))]),
    );
  }

  async function download(path, filename) {
    const res = await fetch(path, { headers: { 'x-nutus-token': token } });
    if (!res.ok) return;
    const url = URL.createObjectURL(await res.blob());
    const a = el('a', { href: url, download: filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  let lastChangesKey = '';
  function renderChanges(changes) {
    const pending = changes.filter((c) => c.status === 'pending');
    $('changes-section').hidden = pending.length === 0;
    const key = pending.map((c) => c.id + c.afterSha).join(',');
    if (key === lastChangesKey) return;
    lastChangesKey = key;
    $('changes').replaceChildren(
      ...pending.map((c) => {
        const act = (action) => async (e) => {
          if (action === 'undo' && !confirm(`Put back the last approved ${c.app} settings? The file as it is now will be saved in Nutus's backups.`)) return;
          e.currentTarget.closest('.card').querySelectorAll('button').forEach((b) => (b.disabled = true));
          const r = await api('POST', `/api/changes/${c.id}`, { action }).catch(() => null);
          if (r && r.error) alert(r.error);
          refresh();
        };
        return el('article', { class: 'card', 'aria-label': `Settings change in ${c.app}` },
          el('div', null, el('span', { class: `pill ${c.serious ? 'high' : 'ask'}` }, c.serious ? `${c.app} · risky change` : c.app)),
          el('ul', null, c.summary.map((line) => el('li', null, line))),
          el('p', { class: 'muted' }, `${c.file} · noticed ${time(c.detectedAt)}`),
          el('div', { class: 'actions' },
            el('button', { class: 'btn', type: 'button', on: { click: act('keep') } }, 'Keep it'),
            el('button', { class: 'btn danger', type: 'button', on: { click: act('undo') } }, 'Undo'),
          ),
        );
      }),
    );
  }

  function renderAddons(addons, quarantine) {
    $('addons-empty').hidden = addons.length + quarantine.length > 0;
    const post = (path, body, question) => async () => {
      if (question && !confirm(question)) return;
      const r = await api('POST', path, body).catch(() => null);
      if (r && r.error) alert(r.error);
      refresh();
    };
    $('addons').replaceChildren(
      ...addons.map((a) =>
        el('li', null,
          el('span', null,
            el('span', { class: `pill ${a.status === 'flagged' ? 'high' : a.status === 'trusted' ? 'allowed' : 'yes'}` },
              a.status === 'flagged' ? 'Needs a look' : a.status === 'trusted' ? 'Trusted' : 'No problems'),
            ` ${a.name} (${a.app} ${a.kind})`,
            a.findings.length ? el('ul', null, a.findings.slice(0, 4).map((f) => el('li', null, f.message))) : ''),
          a.status === 'flagged'
            ? el('span', { class: 'actions' },
                el('button', { class: 'btn quiet', type: 'button', on: { click: post('/api/addons/trust', { path: a.path }) } }, 'Trust'),
                el('button', { class: 'btn danger', type: 'button', on: { click: post('/api/addons/quarantine', { path: a.path }, `Move "${a.name}" to Nutus's quarantine? AI apps stop loading it; you can put it back.`) } }, 'Quarantine'))
            : '',
        )),
      ...quarantine.map((q) =>
        el('li', null,
          el('span', null, el('span', { class: 'pill denied' }, 'Quarantined'), ` ${q.name}`),
          el('button', { class: 'btn quiet', type: 'button', on: { click: post('/api/addons/restore', { id: q.id }) } }, 'Put back'),
        )),
    );
  }

  function renderReceipts(receipts) {
    $('receipts-empty').hidden = receipts.length > 0;
    $('receipts-table').hidden = receipts.length === 0;
    $('save-receipts').hidden = receipts.length === 0;
    const who = { person: 'You', rule: 'Your rule', default: 'Your settings' };
    $('receipts').replaceChildren(
      ...receipts.map((r) =>
        el('tr', null,
          el('td', null, new Date(r.ts).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })),
          el('td', null, r.amount === null ? 'Unknown' : `${r.amount.toFixed(2)}${r.currency ? ` ${r.currency}` : ''}`),
          el('td', null, r.merchant || r.domain || 'Unknown',
            r.storeAgeDays !== null && r.storeAgeDays !== undefined ? el('span', { class: 'launch' }, `website ${r.storeAgeDays} days old`) : ''),
          el('td', null, who[r.approvedBy] || r.approvedBy),
          el('td', null, `${r.server} · ${r.tool}`),
        )),
    );
  }

  let lastWeek = 0;
  async function refreshWeek() {
    if (Date.now() - lastWeek < 60000) return;
    lastWeek = Date.now();
    const s = await api('GET', '/api/summary?days=7').catch(() => null);
    if (s) $('week').textContent = s.text;
  }

  let inFlight = false;
  async function refresh() {
    if (inFlight || !token) {
      if (!token) $('auth-error').hidden = false;
      return;
    }
    inFlight = true;
    try {
      const state = await api('GET', '/api/state');
      renderPending(state.pending);
      renderInventory(state.inventory);
      renderRules(state.policy);
      renderActivity(state.activity);
      if (state.watch) {
        renderChanges(state.watch.changes);
        renderAddons(state.watch.addons, state.watch.quarantine);
        renderReceipts(state.watch.receipts);
      }
      refreshWeek();
      $('status').textContent = 'Live';
      $('status').className = 'status live';
    } catch {
      $('status').textContent = 'Not connected';
      $('status').className = 'status';
    } finally {
      inFlight = false;
    }
  }

  $('rescan').addEventListener('click', async () => {
    $('rescan').disabled = true;
    await api('POST', '/api/scan').catch(() => {});
    $('rescan').disabled = false;
    refresh();
  });

  $('save-report').addEventListener('click', () => download('/api/report', `nutus-ai-exposure-scan-${new Date().toISOString().slice(0, 10)}.html`));
  $('save-receipts').addEventListener('click', () => download('/api/receipts?format=csv', `nutus-ai-purchases-${new Date().toISOString().slice(0, 10)}.csv`));

  refresh();
  setInterval(refresh, 1500);
})();
