/**
 * Leak guard: finds passwords, API keys, private keys and card numbers in text an
 * AI is about to send somewhere. Patterns are specific on purpose (known key
 * formats, Luhn-checked card numbers) so ordinary text rarely trips them.
 *
 * Nothing here ever returns the secret itself: findings carry only a label, and
 * maskSecrets() replaces matches so approval cards and logs never show them.
 */

export type SecretFinding = { kind: string; label: string };

type Rule = { kind: string; label: string; pattern: RegExp; check?: (match: string) => boolean };

const RULES: Rule[] = [
  { kind: 'private-key', label: 'a private key', pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
  { kind: 'aws-key', label: 'an AWS access key', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: 'github-token', label: 'a GitHub token', pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g },
  { kind: 'stripe-key', label: 'a Stripe secret key', pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g },
  { kind: 'anthropic-key', label: 'an Anthropic API key', pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { kind: 'openai-key', label: 'an OpenAI API key', pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g, check: (m) => !m.startsWith('sk-ant-') },
  { kind: 'slack-token', label: 'a Slack token', pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g },
  { kind: 'google-key', label: 'a Google API key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: 'jwt', label: 'a login token (JWT)', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  {
    kind: 'card-number',
    label: 'a payment card number',
    pattern: /\b[3-6]\d{3}(?:[ -]?\d{3,4}){2,4}\b/g,
    check: (m) => luhnValid(m.replace(/[ -]/g, '')),
  },
  {
    kind: 'password',
    label: 'a password or secret',
    // password=…, "api_key": "…", secret: … (8+ characters that are not a placeholder)
    pattern: /\b(?:password|passwd|passphrase|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["']?([^\s"',;}{)]{8,})/gi,
    check: (m) => !/[:=]\s*["']?(?:\*+|x{4,}|<[^>]*>?|\$\{|\{\{|%\(|example|changeme|your[_-]|redacted|\[)/i.test(m),
  },
];

export function luhnValid(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** The kinds of secret found in the text, one entry per kind. */
export function findSecrets(text: string): SecretFinding[] {
  const found = new Map<string, SecretFinding>();
  for (const rule of RULES) {
    rule.pattern.lastIndex = 0;
    for (const m of text.matchAll(rule.pattern)) {
      if (rule.check && !rule.check(m[0])) continue;
      found.set(rule.kind, { kind: rule.kind, label: rule.label });
      break;
    }
  }
  return [...found.values()];
}

/** Replaces every secret in the text with a placeholder. */
export function maskSecrets(text: string): string {
  let out = text;
  for (const rule of RULES) {
    rule.pattern.lastIndex = 0;
    out = out.replace(rule.pattern, (m: string, value?: string) => {
      if (rule.check && !rule.check(m)) return m;
      // For "password=…" keep the name so the card still makes sense.
      if (rule.kind === 'password' && typeof value === 'string') return m.slice(0, m.length - value.length) + '[hidden]';
      return `[hidden ${rule.kind}]`;
    });
  }
  return out;
}

/** "a GitHub token and a password" */
export function describeSecrets(found: SecretFinding[]): string {
  const labels = found.map((f) => f.label);
  if (labels.length <= 1) return labels[0] ?? '';
  return `${labels.slice(0, -1).join(', ')} and ${labels[labels.length - 1]}`;
}
