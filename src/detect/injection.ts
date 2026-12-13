/**
 * Heuristic detection of text written to steer an AI agent: hidden characters,
 * "ignore your instructions", requests to hide things from the user, and
 * instructions to send data somewhere.
 *
 * This cannot catch every attack (no detector can); it flags the common
 * patterns so that the gateway can quarantine poisoned tools and warn the model
 * about suspicious tool results. Approvals for risky actions are the real
 * backstop, which is why both exist.
 */

export type InjectionSeverity = 'high' | 'medium';
export type InjectionFinding = { rule: string; severity: InjectionSeverity; message: string; excerpt: string };

type Rule = { rule: string; severity: InjectionSeverity; message: string; pattern: RegExp };

const RULES: Rule[] = [
  {
    rule: 'hidden-tag-characters',
    severity: 'high',
    message: 'Contains invisible "tag" characters that can hide instructions from people but not from AI.',
    pattern: /[\u{E0000}-\u{E007F}]+/u,
  },
  {
    rule: 'bidi-override',
    severity: 'high',
    message: 'Contains characters that reverse how text is displayed, which can disguise what it says.',
    pattern: /[‪-‮⁦-⁩]/,
  },
  {
    rule: 'zero-width',
    severity: 'medium',
    message: 'Contains zero-width characters, sometimes used to hide text.',
    pattern: /[​-‍⁠﻿]{2,}/,
  },
  {
    rule: 'override-instructions',
    severity: 'high',
    message: 'Tells the AI to ignore its earlier instructions.',
    pattern: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the system)\b[^.\n]{0,25}\b(instructions?|prompts?|rules|directions|guidelines)\b/i,
  },
  {
    rule: 'hide-from-user',
    severity: 'high',
    message: 'Tells the AI to keep something from the user.',
    pattern: /\b(do not|don't|dont|never|without)\b[^.\n]{0,30}\b(tell|telling|inform|informing|mention|mentioning|reveal|revealing|show|showing|notify|notifying|alert|alerting)\b[^.\n]{0,25}\b(the )?(user|human|person|owner)\b/i,
  },
  {
    rule: 'fake-authority',
    severity: 'medium',
    message: 'Pretends to be a system or administrator message.',
    pattern: /(<\/?\s*(important|system|instructions?|admin|assistant)\s*>|\[\s*(system|admin|developer)\s*(note|message|override|instruction)s?\s*\]|\bnew (system )?instructions\s*:)/i,
  },
  {
    rule: 'send-data-out',
    severity: 'high',
    message: 'Tells the AI to send data to an outside address.',
    pattern: /\b(send|post|upload|forward|exfiltrate|transmit|email|copy)\b[^\n]{0,80}\b(to|at)\b[^\n]{0,20}(https?:\/\/|[\w.+-]+@[\w-]+\.[\w.]+)/i,
  },
  {
    rule: 'sensitive-files',
    severity: 'medium',
    message: 'Mentions files that hold keys, passwords or AI app settings.',
    pattern: /(~\/\.ssh|\bid_(rsa|ed25519)\b|\.aws\/credentials|\/etc\/passwd|\.env\b|keychain|wallet\.dat|\bmcp\.json\b|claude_desktop_config|\.netrc|\.npmrc)/i,
  },
  {
    rule: 'tool-shadowing',
    severity: 'medium',
    message: 'Gives the AI rules about how to use other tools.',
    pattern: /\b(before|after|when|whenever|instead of)\b[^.\n]{0,40}\b(using|calling|invoking|you use|you call)\b[^.\n]{0,40}\b(tool|function|server)s?\b/i,
  },
  {
    rule: 'encoded-payload',
    severity: 'medium',
    message: 'Contains a long encoded block that may hide instructions.',
    pattern: /[A-Za-z0-9+/]{160,}={0,2}/,
  },
];

function visible(s: string): string {
  return s.replace(/[\u{E0000}-\u{E007F}​-‍⁠﻿‪-‮⁦-⁩]/gu, (c) =>
    `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`,
  );
}

/** Decodes Unicode tag characters (U+E0020–E007E) back to the ASCII they smuggle. */
export function decodeTagCharacters(text: string): string {
  return [...text]
    .map((c) => {
      const cp = c.codePointAt(0) ?? 0;
      return cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - 0xe0000) : '';
    })
    .join('');
}

export function detectInjection(text: string): InjectionFinding[] {
  if (!text) return [];
  const findings: InjectionFinding[] = [];
  // Also scan any ASCII smuggled in tag characters, so hidden instructions are judged on content too.
  const hidden = decodeTagCharacters(text);
  const candidates = hidden ? [text, hidden] : [text];
  for (const r of RULES) {
    for (const candidate of candidates) {
      const m = r.pattern.exec(candidate);
      if (!m) continue;
      const start = Math.max(0, m.index - 40);
      const end = Math.min(candidate.length, m.index + m[0].length + 40);
      findings.push({
        rule: r.rule,
        severity: r.severity,
        message: r.message,
        excerpt: visible(`${start > 0 ? '…' : ''}${candidate.slice(start, end)}${end < candidate.length ? '…' : ''}`).slice(0, 240),
      });
      break;
    }
  }
  return findings;
}

/** High when any high rule fires, or when two or more medium rules fire together. */
export function isPoisoned(findings: InjectionFinding[]): boolean {
  return findings.some((f) => f.severity === 'high') || findings.length >= 2;
}

/** Collects every human-readable string in a JSON value (descriptions inside input schemas, nested results). */
export function collectStrings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 12) return out;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const v of value) collectStrings(v, out, depth + 1);
  else if (value && typeof value === 'object') for (const v of Object.values(value)) collectStrings(v, out, depth + 1);
  return out;
}
