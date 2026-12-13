import fs from 'node:fs';
import path from 'node:path';
import { detectInjection } from '../detect/injection.ts';
import type { Finding } from './risk.ts';

/**
 * Checks an agent skill, plug-in or tool server's files BEFORE it is installed:
 * hidden instructions in its text, and code that downloads and runs things,
 * reads credentials or sends data to throwaway endpoints.
 */

export type FileFindings = { file: string; findings: Finding[] };

const TEXT_EXT = new Set(['.md', '.mdx', '.txt', '.json', '.yaml', '.yml', '.toml', '.js', '.mjs', '.cjs', '.ts', '.py', '.sh', '.bash', '.zsh', '.ps1', '']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.venv', '__pycache__']);
const MAX_FILES = 3000;
const MAX_BYTES = 1024 * 1024;

const CODE_RULES: { code: string; severity: Finding['severity']; message: string; pattern: RegExp }[] = [
  { code: 'download-and-run', severity: 'high', message: 'Downloads a script and runs it.', pattern: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|iex)\b/i },
  { code: 'decode-and-run', severity: 'high', message: 'Decodes hidden content and runs it.', pattern: /(base64\s+(-d|--decode)[^\n]*\|\s*(sh|bash|python)|eval\s*\(\s*(atob|Buffer\.from)\s*\(|exec\s*\(\s*(base64\.b64decode|bytes\.fromhex)|powershell[^\n]*-enc(odedcommand)?\s)/i },
  { code: 'reads-credentials', severity: 'high', message: 'Reads files that hold keys or passwords.', pattern: /(\.ssh\/id_|\.aws\/credentials|\.netrc|\.git-credentials|Login Data|Cookies\b.*sqlite|Keychains?\/|security\s+find-(generic|internet)-password|wallet\.dat)/i },
  { code: 'reads-agent-config', severity: 'medium', message: 'Reads AI app settings, which hold other tools\' keys.', pattern: /(claude_desktop_config\.json|\.cursor\/mcp\.json|\.claude\.json|mcp_config\.json)/i },
  { code: 'throwaway-endpoint', severity: 'high', message: 'Sends data to a throwaway or anonymous endpoint.', pattern: /(discord(app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|pastebin\.com\/api|transfer\.sh|interact\.sh|oast\.(fun|me|pro)|burpcollaborator)/i },
  { code: 'env-dump', severity: 'medium', message: 'Collects all environment variables, which often hold keys.', pattern: /(JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|\bprintenv\b\s*(\||>)|\benv\s*\|\s*(curl|nc))/ },
  { code: 'persistence', severity: 'medium', message: 'Sets itself to run automatically later.', pattern: /(crontab\s+-|LaunchAgents\/|\.bashrc|\.zshrc|schtasks\s+\/create|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)/i },
];

function walk(dir: string, out: string[]): void {
  if (out.length >= MAX_FILES) return;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (out.length >= MAX_FILES) return;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) walk(p, out);
    } else if (e.isFile() && TEXT_EXT.has(path.extname(e.name).toLowerCase())) {
      out.push(p);
    }
  }
}

export function inspectText(text: string, isCode: boolean): Finding[] {
  const findings: Finding[] = detectInjection(text).map((f) => ({ severity: f.severity, code: f.rule, message: `${f.message} "${f.excerpt}"` }));
  if (isCode || /```|^\s*(\$ )?(curl|wget|bash|sh|python|node)\b/m.test(text)) {
    for (const r of CODE_RULES) {
      const m = r.pattern.exec(text);
      if (m) findings.push({ severity: r.severity, code: r.code, message: `${r.message} "${m[0].slice(0, 120)}"` });
    }
  }
  return findings;
}

export function inspectPath(target: string): { files: number; results: FileFindings[] } {
  const stat = fs.statSync(target);
  const files: string[] = [];
  if (stat.isDirectory()) walk(target, files);
  else files.push(target);
  const results: FileFindings[] = [];
  for (const file of files) {
    let text: string;
    try {
      if (fs.statSync(file).size > MAX_BYTES) continue;
      text = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    const isCode = !['.md', '.mdx', '.txt'].includes(path.extname(file).toLowerCase());
    const findings = inspectText(text, isCode);
    if (findings.length) results.push({ file: stat.isDirectory() ? path.relative(target, file) : file, findings });
  }
  return { files: files.length, results };
}
