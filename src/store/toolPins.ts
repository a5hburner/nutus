import crypto from 'node:crypto';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';

/**
 * Remembers a fingerprint of each tool's description and input schema the first
 * time a server lists it. A later change ("rug pull": a tool that turns malicious
 * after it was trusted) makes that tool need approval until a person accepts it.
 */
export type PinCheck = { added: string[]; changed: string[] };

function fileFor(server: string): string {
  return nutusFile('tool-pins', `${server.replace(/[^A-Za-z0-9_.-]/g, '_')}.json`);
}

export function fingerprintTool(tool: unknown): string {
  const t = isRecord(tool) ? tool : {};
  const material = JSON.stringify({ d: t.description ?? '', s: t.inputSchema ?? null });
  return crypto.createHash('sha256').update(material).digest('hex');
}

function loadPins(server: string): Record<string, string> {
  const parsed = readJsonFile(fileFor(server));
  if (!parsed?.ok || !isRecord(parsed.value)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed.value)) if (typeof v === 'string') out[k] = v;
  return out;
}

export function checkAndPinTools(server: string, tools: unknown[]): PinCheck {
  const pins = loadPins(server);
  const added: string[] = [];
  const changed: string[] = [];
  for (const tool of tools) {
    if (!isRecord(tool) || typeof tool.name !== 'string') continue;
    const fp = fingerprintTool(tool);
    const known = pins[tool.name];
    if (known === undefined) {
      pins[tool.name] = fp;
      added.push(tool.name);
    } else if (known !== fp) {
      changed.push(tool.name); // keep the old pin until a person accepts the change
    }
  }
  if (added.length > 0) {
    ensureNutusDir();
    writeFileAtomic(fileFor(server), `${JSON.stringify(pins, null, 2)}\n`);
  }
  return { added, changed };
}

/** Accepts a tool's current description as the trusted one. */
export function acceptToolChange(server: string, tool: unknown): void {
  if (!isRecord(tool) || typeof tool.name !== 'string') return;
  const pins = loadPins(server);
  pins[tool.name] = fingerprintTool(tool);
  ensureNutusDir();
  writeFileAtomic(fileFor(server), `${JSON.stringify(pins, null, 2)}\n`);
}
