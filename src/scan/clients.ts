import path from 'node:path';
import { appDataDir, currentPlatform, homeDir, type Platform } from '../paths.ts';
import { asStringArray, isRecord, readJsonFile } from '../util.ts';

/** One AI app that can connect agents to tools, and where it keeps that list. */
export type ClientConfig = {
  client: string;
  file: string;
  /** Path of keys from the file's root to the object that maps server name → server entry. */
  serversPath: string[];
};

/** A tool server ("MCP server") an AI app is set up to start or call. */
export type ServerEntry = {
  client: string;
  file: string;
  serversPath: string[];
  name: string;
  transport: 'stdio' | 'remote';
  command?: string;
  args: string[];
  url?: string;
  /** Which key held the address ("serverUrl" in Windsurf). */
  urlKey?: 'url' | 'serverUrl';
  envNames: string[];
  disabled: boolean;
};

export type ClientScan = {
  client: string;
  file: string;
  found: boolean;
  error?: string;
  hadComments?: boolean;
  servers: ServerEntry[];
};

/** Known places AI apps keep their tool-server lists. Paths follow each app's documentation. */
export function knownClientConfigs(platform: Platform = currentPlatform(), cwd = process.cwd()): ClientConfig[] {
  const home = homeDir();
  const appData = appDataDir(platform);
  const configs: ClientConfig[] = [
    { client: 'Claude Desktop', file: path.join(appData, 'Claude', 'claude_desktop_config.json'), serversPath: ['mcpServers'] },
    { client: 'Claude Code', file: path.join(home, '.claude.json'), serversPath: ['mcpServers'] },
    { client: 'Claude Code (project)', file: path.join(cwd, '.mcp.json'), serversPath: ['mcpServers'] },
    { client: 'Cursor', file: path.join(home, '.cursor', 'mcp.json'), serversPath: ['mcpServers'] },
    { client: 'Cursor (project)', file: path.join(cwd, '.cursor', 'mcp.json'), serversPath: ['mcpServers'] },
    { client: 'Windsurf', file: path.join(home, '.codeium', 'windsurf', 'mcp_config.json'), serversPath: ['mcpServers'] },
    { client: 'VS Code', file: path.join(appData, 'Code', 'User', 'mcp.json'), serversPath: ['servers'] },
    { client: 'VS Code (project)', file: path.join(cwd, '.vscode', 'mcp.json'), serversPath: ['servers'] },
    { client: 'Gemini CLI', file: path.join(home, '.gemini', 'settings.json'), serversPath: ['mcpServers'] },
  ];
  // De-duplicate when cwd is the home directory.
  const seen = new Set<string>();
  return configs.filter((c) => (seen.has(c.file) ? false : (seen.add(c.file), true)));
}

function getAt(root: unknown, keys: string[]): unknown {
  let cur = root;
  for (const k of keys) {
    if (!isRecord(cur)) return undefined;
    cur = cur[k];
  }
  return cur;
}

export function parseServerEntry(
  base: Omit<ServerEntry, 'name' | 'transport' | 'command' | 'args' | 'url' | 'urlKey' | 'envNames' | 'disabled'>,
  name: string,
  raw: unknown,
): ServerEntry | null {
  if (!isRecord(raw)) return null;
  const url = typeof raw.url === 'string' ? raw.url : typeof raw.serverUrl === 'string' ? raw.serverUrl : undefined;
  const command = typeof raw.command === 'string' ? raw.command : undefined;
  if (!url && !command) return null;
  return {
    ...base,
    name,
    transport: command ? 'stdio' : 'remote',
    command,
    args: asStringArray(raw.args),
    url,
    urlKey: typeof raw.url === 'string' ? 'url' : typeof raw.serverUrl === 'string' ? 'serverUrl' : undefined,
    // Names only: values are credentials and never leave this machine or reach a report.
    envNames: isRecord(raw.env) ? Object.keys(raw.env) : [],
    disabled: raw.disabled === true || raw.enabled === false,
  };
}

export function scanClient(cfg: ClientConfig): ClientScan {
  const parsed = readJsonFile(cfg.file);
  if (parsed === null) return { client: cfg.client, file: cfg.file, found: false, servers: [] };
  if (!parsed.ok) return { client: cfg.client, file: cfg.file, found: true, error: `Could not read: ${parsed.error}`, servers: [] };

  const servers: ServerEntry[] = [];
  const collect = (serversPath: string[], label: string) => {
    const map = getAt(parsed.value, serversPath);
    if (!isRecord(map)) return;
    for (const [name, raw] of Object.entries(map)) {
      const entry = parseServerEntry({ client: label, file: cfg.file, serversPath }, name, raw);
      if (entry) servers.push(entry);
    }
  };
  collect(cfg.serversPath, cfg.client);

  // Claude Code also keeps per-project servers inside ~/.claude.json.
  if (cfg.client === 'Claude Code' && isRecord(parsed.value) && isRecord(parsed.value.projects)) {
    for (const projectPath of Object.keys(parsed.value.projects)) {
      collect(['projects', projectPath, 'mcpServers'], `Claude Code (${path.basename(projectPath) || projectPath})`);
    }
  }
  return { client: cfg.client, file: cfg.file, found: true, hadComments: parsed.hadComments, servers };
}

export function scanClients(configs = knownClientConfigs()): ClientScan[] {
  return configs.map(scanClient);
}
