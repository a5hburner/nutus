import { maskSecrets } from './detect/secrets.ts';
import fs from 'node:fs';
import path from 'node:path';

export type ParsedJson =
  | { ok: true; value: unknown; hadComments: boolean }
  | { ok: false; error: string };

/**
 * Parses JSON that may contain comments and trailing commas (VS Code style JSONC).
 * `hadComments` lets writers refuse to rewrite a file whose comments they would lose.
 */
export function parseJsonc(text: string): ParsedJson {
  try {
    return { ok: true, value: JSON.parse(text), hadComments: false };
  } catch {
    // fall through to the comment-tolerant path
  }
  let out = '';
  let inString = false;
  let hadComments = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === '\\') {
        out += next ?? '';
        i++;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === '/' && next === '/') {
      hadComments = true;
      while (i < text.length && text[i] !== '\n') i++;
      out += '\n';
    } else if (ch === '/' && next === '*') {
      hadComments = true;
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i++;
    } else {
      out += ch;
    }
  }
  out = out.replace(/,(\s*[}\]])/g, '$1');
  try {
    return { ok: true, value: JSON.parse(out), hadComments };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export function readJsonFile(file: string): ParsedJson | null {
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
  return parseJsonc(text);
}

/** Writes a file atomically (temp file + rename) and keeps the original's permissions. */
export function writeFileAtomic(file: string, contents: string, fallbackMode = 0o600): void {
  let mode = fallbackMode;
  try {
    mode = fs.statSync(file).mode & 0o777;
  } catch {
    // new file
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.nutus-${process.pid}-${Date.now()}.tmp`;
  fs.writeFileSync(tmp, contents, { mode });
  fs.renameSync(tmp, file);
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function asStringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

const SECRET_KEY =
  /(token|secret|password|passwd|api[_-]?key|apikey|authorization|cookie|private[_-]?key|credential|(^|[_-])(auth|pat|pwd)($|[_-]))/i;

/** True for env var or field names that usually hold credentials. */
export function looksLikeSecretName(name: string): boolean {
  return SECRET_KEY.test(name);
}

/**
 * Removes credentials from a command line before it is shown or logged:
 * values after secret-named flags, `name=value` pairs with secret names,
 * URL query values and long random-looking tokens.
 */
export function redactArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    const prev = args[i - 1];
    if (prev !== undefined && /^--?[\w.-]+$/.test(prev) && looksLikeSecretName(prev)) {
      out.push('[redacted]');
    } else if (/^--?[\w.-]+=/.test(a) || /^[A-Za-z_][\w.-]*=/.test(a)) {
      const eq = a.indexOf('=');
      out.push(looksLikeSecretName(a.slice(0, eq)) ? `${a.slice(0, eq)}=[redacted]` : a);
    } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a)) {
      try {
        const u = new URL(a);
        if (u.password) u.password = 'redacted';
        for (const key of [...u.searchParams.keys()]) u.searchParams.set(key, 'redacted');
        out.push(u.toString());
      } catch {
        out.push(a);
      }
    } else if (/^[A-Za-z0-9_\-]{28,}$/.test(a) && /\d/.test(a) && /[A-Za-z]/.test(a)) {
      out.push('[redacted]');
    } else {
      out.push(a);
    }
  }
  return out;
}

/**
 * A short, safe preview of tool arguments for logs and approval cards:
 * secret-looking fields are replaced and long strings are cut.
 */
export function previewArgs(args: unknown, max = 400): string {
  const seen = new WeakSet<object>();
  const json = JSON.stringify(args ?? {}, (key, value: unknown) => {
    if (key && looksLikeSecretName(key)) return '[redacted]';
    if (typeof value === 'string') {
      // Hide anything that looks like a key, password or card number, whatever its field is called.
      const masked = maskSecrets(value);
      return masked.length > 160 ? `${masked.slice(0, 157)}...` : masked;
    }
    if (typeof value === 'object' && value !== null) {
      if (seen.has(value)) return '[circular]';
      seen.add(value);
    }
    return value;
  });
  const text = json ?? '{}';
  return text.length > max ? `${text.slice(0, max - 3)}...` : text;
}

/** Glob match with `*` and `?`, case-insensitive. */
export function globMatch(pattern: string, value: string): boolean {
  const re = new RegExp(
    `^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`,
    'i',
  );
  return re.test(value);
}

/** Splits a tool name like `sendEmail`, `send_email` or `gmail.send-email` into lowercase words. */
export function nameWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}
