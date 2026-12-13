# Nutus: an agent guard for people and small teams

Nutus shows every AI agent tool on a computer and makes risky agent actions wait for a person's yes. It covers the gap in the market research: agent protection for consumers and small businesses. Scam detection is already bundled into phones and antivirus, and enterprise agent security is crowded.

It runs locally, needs Node 22.18 or later, and has no runtime dependencies.

## What it does

| Feature | Command | What happens |
| --- | --- | --- |
| AI exposure scan | `nutus scan` | Lists the AI apps on this computer (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Gemini CLI), every tool server they can start, and the AI browser extensions in Chrome, Edge, Brave and Arc. For each one it shows what it can reach (money, messages, files, code, browser, data) and its risks: unpinned packages, unencrypted remote servers, broad file access, stored credentials, all-sites extensions. Credential values are never read into a report. |
| Approval gateway | `nutus protect` | Routes each local tool server through `nutus wrap`. The gateway then (1) hides tools whose descriptions carry hidden instructions, (2) makes payments, messages, deletions, commands and secret-file access wait for a person, (3) warns the AI when a tool result looks like instructions, and (4) notices tools whose description changed after you started using them ("rug pulls"). |
| Dashboard | `nutus daemon` | A local page with approval cards (Allow once, Don't allow, Always allow, Always block), the scan, your rules and a plain-language activity log. On macOS and Linux it also shows a desktop notification when something needs you. |
| Claude Code guard | `nutus install-hook claude-code` | A PreToolUse hook that applies the same checks to Claude Code: forced pushes, `rm -rf`, `curl \| bash`, sending data with curl, editing `.env` or shell startup files, and MCP tools that move money. |
| Skill and plug-in check | `nutus inspect <path>` | Checks a skill, plug-in or tool server's files before you install it: hidden instructions, download-and-run, credential reading, throwaway webhooks, persistence. Exits with code 2 on high findings, so it can gate CI. |
| Online AI tools | `nutus protect --include-remote` | Routes online ("Streamable HTTP") tool servers through a local gateway on port 7803, with the same checks, including tool lists and results sent as event streams. Not for servers that need an OAuth sign-in through the AI app. |
| Spending limits | `spendingLimits` in the policy, or Rules & limits in the Mac app | Per-payment and per-day caps for money actions, per tool server. Over a cap, the action needs a person (or is blocked). If the amount can't be read from the arguments, Nutus asks rather than guessing. |
| Rules and settings | Mac app, or `POST /api/rules` and `PUT /api/settings` | Choose allow / ask / block for each kind of action, add rules such as "email inside my company is fine", and set limits. Every change is validated. |
| Audit export | `nutus export --days 90 -o activity.csv`, or Export in the Mac app | The activity log as CSV or JSON for insurers, auditors and disputes. Spreadsheet formulas in cells are neutralised. |
| Relay | `nutus relay …` | Phone alerts and approvals from anywhere, several computers sharing approvers (teams), and family "Is it really you?" checks. End-to-end encrypted: see "Relay". |
| More browsers | `nutus scan` | Firefox add-ons (with their permissions) and Safari web extensions, as well as Chromium browsers. |
| Add-on watcher | `nutus addons`, or the Mac app's add-ons window | Watches the skills, plug-ins, slash commands and sub-agents installed for Claude Code, OpenClaw and Codex. Each one is checked the moment it appears or changes (the same checks as `inspect`), and names that imitate well-known tools (`githhub`, `g1thub`) are flagged. Trust one until it changes, or move it to quarantine and put it back later. |
| Settings-change alerts | `nutus changes`, or the Mac app | Remembers the last approved copy of every AI app's settings and Claude Code's `settings.json`. A change Nutus didn't make (a new tool server or hook, new "allow" permissions, Nutus's own check removed) raises an alert with **Keep** or **Undo**. Undo puts the approved copy back and saves the changed file in `~/.nutus/backups/` first. |
| Leak guard | automatic | Anything an AI is about to send out (messages, uploads, network commands, web fetches, unknown tools) is checked for API keys, tokens, private keys, passwords and Luhn-valid card numbers. A match needs a person even when a rule allows the tool (`categories.leak`, `ask` by default; set it to `deny` to block outright). Secrets are hidden in every approval card, log line and receipt. |
| AI purchase receipts | `nutus receipts`, or the Mac app | Every payment an AI makes through Nutus gets a receipt: amount, currency, store, store website and its age, who approved it (you, your rule or your settings) and when. Export as CSV for a card dispute. |
| New-store check | automatic (`checkNewStores`) | Before an AI pays a store, Nutus looks up when the store's website was registered (public RDAP records). Under `newStoreDays` (90 by default), the payment needs a person. Only the domain name is looked up, answers are cached for a week, and a failed lookup changes nothing. |
| Allow for 1 hour | approval cards | A yes for one tool that expires on its own, so one task doesn't ask at every step. |
| Weekly summary | `nutus summary`, Mac notification | A plain-English account of the week: actions checked, approved, stopped, leaks held, purchases and things that need a look. |
| Scan report (PDF) | `nutus report -o scan.html`, or Save as PDF in the Mac app | A one-page, printable "AI exposure scan" for an IT provider, insurer or client: AI apps, tool servers, extensions, add-ons, and what to do next. |

## Quick start

```bash
node bin/nutus.js scan
```

```bash
node bin/nutus.js protect
```

```bash
node bin/nutus.js protect --apply
```

```bash
node bin/nutus.js daemon
```

`protect` only prints its plan until you add `--apply`. It backs up each settings file to `~/.nutus/backups/` first, and `nutus unprotect --apply` reverses it. Restart the AI apps afterwards. Keep `nutus daemon` running so approvals have somewhere to go; without it, risky actions are held (fail closed) and the AI is told to ask you to start it.

## Mac and iPhone apps

The [`apple/`](apple) folder has a native SwiftUI project, `Nutus.xcodeproj`, with two apps:

- **Nutus for Mac** lives in the menu bar. It carries the engine and a Node binary inside the app (copied at build time by [`Config/bundle-engine.sh`](apple/Config/bundle-engine.sh)), so users don't need Node. It starts the engine with phone pairing on and shows approvals in the menu bar. Mac notifications have Allow / Don't allow buttons. A "Protect AI apps" window shows the exact changes before applying them, and a "Pair iPhone" window shows the QR code and the list of paired phones.
- **Nutus for iPhone** pairs by scanning that QR code, or by opening a `nutus://pair` link. It then shows approvals (Allow once, Don't allow, Always allow, Always block), the activity log and a summary.

Phone pairing is built so that nobody else on the same Wi-Fi can pose as the Mac or answer approvals:

- **The phone connection** is TLS on port 7802 with a self-signed certificate. The QR code carries the certificate's SHA-256 fingerprint, and the phone accepts only that certificate (pinning).
- **The pairing code** in the QR works once and expires after five minutes. Ten wrong guesses close it.
- **Paired phones** each get a random device token. The phone keeps it in the iOS Keychain; the Mac stores only its hash. Phones can be removed from the Mac at any time.
- **What a phone can do** is limited: it can read approvals and activity and answer approvals. It cannot request approvals, change rules or run scans.

To build, open `apple/Nutus.xcodeproj` in Xcode 16 or later and run the `NutusMac` or `NutusPhone` scheme. The Mac build needs Node 22.18+ on the build machine; set `NUTUS_NODE` if it isn't found automatically.

The Mac app also has:
- first-run setup (what Nutus does, what it found, protect, pair, start at login);
- start at login, and an automatic restart if the engine stops (at most 5 times in 5 minutes);
- a Rules & limits window;
- activity export;
- an update checker that reads `NutusUpdateFeedURL` (https only).

If the app moves (for example, from Downloads to Applications), run "Protect AI apps" again, because the rewritten AI app settings point at the app's location.

## Relay: alerts anywhere, teams and family checks

The relay is a small online service (`nutus relay serve`) that lets a group's devices reach each other away from the computer's Wi-Fi.

- **Personal:** run `nutus relay connect --url https://your-relay`, restart Nutus and pair your iPhone again. The phone joins during pairing; then approvals reach it anywhere and can be answered from the notification itself.
- **Teams:** run `nutus relay connect --url … --team` on the first computer and `nutus relay invite-computer` to get a link. Run `nutus relay join '<link>'` on each other computer. Every approver sees approvals from every computer, labelled by computer.
- **Family:** in the iPhone app's Family tab, create a family and send invites. Tap a person's name to ask their real phone "Are you calling me right now?". The app also keeps a safe word on the phone only.

The relay can't read anything that matters:

- **Encryption:** each group has a 256-bit key created on a device. It reaches other devices only over the pinned pairing connection, or in an invite link's `#fragment`, which is never sent to a server.
- **What the relay holds:** approvals, answers and family messages are AES-256-GCM boxes bound to their group and purpose, so the relay can't read, forge or move them. It stores member names, push tokens and token hashes.
- **Answers:** the computer accepts the first answer that opens with the group key, so a junk answer can't block a real one.
- **Push notifications** say only "Approval needed" or "Is it really you?". The phone decrypts the details itself.

Running a relay: `nutus relay serve --port 8787 --data /var/lib/nutus-relay`, behind an HTTPS proxy (or with `--tls-cert/--tls-key`). Add `--trust-proxy` behind a proxy so rate limits use the client address. For push notifications, set `APNS_KEY_PATH`, `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_TOPIC=app.nutus.phone` and `APNS_ENV=production|sandbox`, which come from an Apple Developer account. The relay stores everything in one JSON file, which suits one small instance; move the `Store` class to a database before scaling out.

## Releasing

`scripts/release-mac.sh` builds `dist/Nutus-<version>.dmg` and `dist/latest.json` (the update feed the Mac app checks).

- **Without settings,** it makes an unsigned test build.
- **With `DEVELOPER_ID`, `TEAM_ID`, `NOTARY_PROFILE` and `RELEASE_BASE_URL`,** it signs with the hardened runtime (the bundled Node gets its JIT entitlements), notarizes, staples and points the app's update checker at `RELEASE_BASE_URL/latest.json`.

For the iPhone app, once you have a team:
1. Set `CODE_SIGN_ENTITLEMENTS` to `Config/Phone-Push.entitlements` and turn on Push Notifications.
2. Archive in Xcode and upload to TestFlight.

## How the gateway works

```
AI app ──stdio──▶ nutus wrap ──stdio──▶ real tool server
                     │   ▲
         ask a person│   │allow / deny
                     ▼   │
               nutus daemon (127.0.0.1) ◀── you, in the browser
```

MCP's stdio transport is newline-delimited JSON-RPC, so the gateway reads each message and steps in only at `tools/list` results, `tools/call` requests and `tools/call` results. Everything else passes through untouched. A declined call goes back to the AI as a tool error with a reason, so it can tell the user instead of failing silently.

## Policy

The policy file is `~/.nutus/policy.json`, created by `nutus init`, `protect --apply` or `daemon`. Rules are checked first, in order, and the first match decides. Otherwise the decision comes from the kind of action:

```json
{
  "version": 1,
  "rules": [
    { "server": "gmail", "tool": "send_*", "argsMatch": "@mycompany\\.com", "decision": "allow", "note": "Internal email is fine" },
    { "server": "*", "tool": "*wire*", "decision": "deny" }
  ],
  "categories": {
    "money": "ask", "message": "ask", "destructive": "ask", "execute": "ask",
    "secrets": "ask", "changed-tool": "ask", "leak": "ask", "write": "allow", "read": "allow", "unknown": "allow"
  },
  "failClosed": true,
  "approvalTimeoutSec": 110,
  "quarantinePoisonedTools": true,
  "warnOnSuspiciousResults": true,
  "checkNewStores": true,
  "newStoreDays": 90
}
```

Two checks run after the policy and can only make a decision stricter: the leak guard and the new-store check. A rule with `expiresAt` (which "Allow for 1 hour" writes) stops applying at that time and is dropped from the file.

The gateway re-reads the policy on every tool call, so rules added from the dashboard apply at once. A broken file falls back to the safe defaults with a warning, and never to "allow everything".

## Security model

- **The dashboard** listens on `127.0.0.1` only. Every API call needs a random token kept in `~/.nutus/daemon.json` (mode 600). The browser gets the token in the URL fragment, which is never sent over the network.
- **Requests** are rejected if their Host isn't localhost (stops DNS rebinding) or their Origin is another site.
- **The page** has a strict Content-Security-Policy, and it writes tool names and arguments (untrusted, they come from tool servers) as text only, never as HTML.
- **Logs and approval cards** redact secret-looking fields. Command lines shown in reports have tokens, passwords and URL query values removed.
- **The Claude Code hook only adds caution.** It never answers "allow", which would skip Claude Code's own permission prompts. When the dashboard is down it hands the question to Claude Code's own prompt, and on bad input it stays silent.

## Limits

- **No detector catches every prompt injection.** The detectors flag common patterns; the approval step for risky actions is the real backstop.
- **Online tool servers that need an OAuth sign-in** through the AI app can't be routed through the gateway. AI built into websites and AI browsers can't be gated at all, because they expose no hook.
- **Windows** paths are mapped but not yet tested. The gateway starts servers through a shell there.
- **The leak guard** recognises known key formats, card numbers and `password=`-style values. A secret in an unusual format, or split up or encoded, gets through; the approval step for outbound actions is still the backstop.
- **The new-store check** needs the payment tool's arguments to name the store's website. A payment that only names the store gets a receipt but no age check.
- **Settings-change alerts** cover user-level settings files, not each project's `.mcp.json`.

## Development

```bash
npm install
```

```bash
npm run check
```

`npm run check` type-checks and runs 60 tests: detection, policy, scan and protect on a fake home folder, the full gateway against a fake MCP server (quarantine, fail-closed, allow, deny, always-allow, rug-pull), the dashboard's security checks and Claude Code hook, phone pairing (pinning, one-time codes, revocation, limited API), the online-tool gateway (including event streams), spending limits, rules and settings, audit export, Firefox and Safari scanning, and the relay (encryption, tampering, roles, family checks, persistence, Apple push signing).

## App Store preparation

- **Icons:** drawn by `apple/Config/make-icon.swift` (Mac: all sizes, rounded plate; iPhone: 1024 px, with no transparency, as Apple requires).
- **Demo mode** for App Review: "Try a demo with sample data" on the iPhone app's first screen. It never sends anything.
- **Notification permission** is asked after pairing or joining a family, not at first launch.
- **[`docs/privacy-policy.md`](docs/privacy-policy.md):** draft privacy policy, for legal review.
- **[`docs/app-store-submission.md`](docs/app-store-submission.md):** review notes, privacy-label answers, export compliance and a submission checklist.
- **Swift tests:** `xcodebuild -project apple/Nutus.xcodeproj -scheme NutusTests test`. They cover pairing-link checks, encryption (including opening a box sealed by the engine), the data the apps decode, wording and version comparison.

## Still needs outside accounts or hardware

| Feature | What's built | What's missing |
| --- | --- | --- |
| Signed Mac installer | Release script: signing, notarization, DMG, update feed | An Apple Developer account (Developer ID certificate) |
| iPhone on TestFlight or the App Store | The app | An Apple Developer account |
| Phone alerts when the app is closed | APNs sender (tested against a stand-in server), phone registration, notification buttons | An APNs key from an Apple Developer account, and a hosted relay |
| Bank alerts for parents (alert-only mode) | Nothing yet | A Plaid (or bank) account and keys |
| Deepfake check | Nothing yet | A licensed detection service (for example Reality Defender or Pindrop) |
| Windows version | The engine is cross-platform; Windows paths are mapped | A Windows PC to build and test a tray app |
| Automatic install of updates | Update check and download link | Sparkle, once releases are signed |

## License

MIT. See [LICENSE](LICENSE). The bundled Node.js runtime in the Mac app has its own MIT license and notices, shipped as `NODE-LICENSE.txt` inside the app.
