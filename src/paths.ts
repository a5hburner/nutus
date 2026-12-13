import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** The user's home directory. NUTUS_USER_HOME overrides it so tests never touch real files. */
export function homeDir(): string {
  return process.env.NUTUS_USER_HOME ?? os.homedir();
}

/** Where Nutus keeps its own state: policy, activity log, daemon address, backups. */
export function nutusDir(): string {
  return process.env.NUTUS_HOME ?? path.join(homeDir(), '.nutus');
}

/** Creates the state directory, readable by the current user only. */
export function ensureNutusDir(): string {
  const dir = nutusDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function nutusFile(...parts: string[]): string {
  return path.join(nutusDir(), ...parts);
}

/** Absolute path of bin/nutus.js, used when rewriting client configs to route through the gateway. */
export function nutusBin(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'nutus.js');
}

export type Platform = 'darwin' | 'win32' | 'linux';

export function currentPlatform(): Platform {
  const p = process.env.NUTUS_PLATFORM ?? process.platform;
  return p === 'darwin' || p === 'win32' ? p : 'linux';
}

/** The per-user application data folder for each OS. */
export function appDataDir(platform: Platform = currentPlatform()): string {
  const home = homeDir();
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support');
  if (platform === 'win32') return process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming');
  return process.env.XDG_CONFIG_HOME ?? path.join(home, '.config');
}

export function localAppDataDir(platform: Platform = currentPlatform()): string {
  if (platform === 'win32') return process.env.LOCALAPPDATA ?? path.join(homeDir(), 'AppData', 'Local');
  return appDataDir(platform);
}
