import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { ensureNutusDir, nutusFile } from '../paths.ts';
import { isRecord, readJsonFile, writeFileAtomic } from '../util.ts';

/**
 * Pairing a phone with this computer.
 *
 * The phone talks to the daemon over the local network, so this side uses TLS
 * with a self-signed certificate. The phone learns the certificate's SHA-256
 * fingerprint from the pairing QR code and accepts only that certificate
 * (certificate pinning), so nobody else on the Wi-Fi can pose as the computer.
 *
 * A pairing code is single-use and expires after five minutes. Pairing returns
 * a long random device token; only its hash is stored, and a device can be
 * removed at any time.
 */

export type Device = { id: string; name: string; tokenHash: string; createdAt: string; lastSeen?: string };

const PAIRING_TTL_MS = 5 * 60 * 1000;
const MAX_PAIR_ATTEMPTS = 10;

function devicesPath(): string {
  return nutusFile('devices.json');
}

const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

export function loadDevices(): Device[] {
  const parsed = readJsonFile(devicesPath());
  if (!parsed?.ok || !Array.isArray(parsed.value)) return [];
  return parsed.value.filter(
    (d): d is Device => isRecord(d) && typeof d.id === 'string' && typeof d.tokenHash === 'string' && typeof d.name === 'string',
  );
}

function saveDevices(devices: Device[]): void {
  ensureNutusDir();
  writeFileAtomic(devicesPath(), `${JSON.stringify(devices, null, 2)}\n`, 0o600);
}

export function findDeviceByToken(token: string): Device | null {
  const hash = Buffer.from(sha256(token));
  for (const d of loadDevices()) {
    const other = Buffer.from(d.tokenHash);
    if (other.length === hash.length && crypto.timingSafeEqual(other, hash)) return d;
  }
  return null;
}

export function touchDevice(id: string): void {
  const devices = loadDevices();
  const d = devices.find((x) => x.id === id);
  if (!d) return;
  const now = Date.now();
  // Avoid rewriting the file on every poll.
  if (d.lastSeen && now - Date.parse(d.lastSeen) < 60_000) return;
  d.lastSeen = new Date(now).toISOString();
  saveDevices(devices);
}

export function removeDevice(id: string): boolean {
  const devices = loadDevices();
  const next = devices.filter((d) => d.id !== id);
  if (next.length === devices.length) return false;
  saveDevices(next);
  return true;
}

/** Holds the one pairing code that is open at a time. */
export class Pairing {
  private code: string | null = null;
  private expiresAt = 0;
  private attempts = 0;

  open(): { code: string; expiresAt: string } {
    // 10 characters from an alphabet without look-alikes: about 50 bits.
    const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
    const bytes = crypto.randomBytes(10);
    this.code = [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
    this.expiresAt = Date.now() + PAIRING_TTL_MS;
    this.attempts = 0;
    return { code: this.code, expiresAt: new Date(this.expiresAt).toISOString() };
  }

  /** Exchanges a valid code for a device token. Wrong guesses use up the code. */
  pair(code: string, name: string): { token: string; device: Device } | { error: string } {
    if (!this.code || Date.now() > this.expiresAt) return { error: 'No pairing code is open. Show a new QR code on the computer.' };
    this.attempts++;
    const a = Buffer.from(code.toUpperCase());
    const b = Buffer.from(this.code);
    const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!ok) {
      if (this.attempts >= MAX_PAIR_ATTEMPTS) this.code = null;
      return { error: 'That pairing code is not valid.' };
    }
    this.code = null; // single use
    const token = crypto.randomBytes(32).toString('base64url');
    const device: Device = {
      id: crypto.randomUUID(),
      name: name.slice(0, 60) || 'Phone',
      tokenHash: sha256(token),
      createdAt: new Date().toISOString(),
    };
    saveDevices([...loadDevices(), device]);
    return { token, device };
  }
}

// ---------------------------------------------------------------- TLS

export type TlsMaterial = { key: string; cert: string; fingerprint: string };

/** Loads this computer's certificate, creating a 10-year self-signed one on first use. */
export function ensureTls(): TlsMaterial {
  const dir = nutusFile('tls');
  const keyFile = nutusFile('tls', 'key.pem');
  const certFile = nutusFile('tls', 'cert.pem');
  if (!fs.existsSync(keyFile) || !fs.existsSync(certFile)) {
    ensureNutusDir();
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    fs.writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    // Node cannot sign certificates itself; the system openssl does it, with no shell involved.
    execFileSync('openssl', ['req', '-new', '-x509', '-key', keyFile, '-out', certFile, '-days', '3650', '-subj', '/CN=Nutus', '-sha256'], {
      stdio: 'ignore',
    });
  }
  const key = fs.readFileSync(keyFile, 'utf8');
  const cert = fs.readFileSync(certFile, 'utf8');
  const fingerprint = new crypto.X509Certificate(cert).fingerprint256.replace(/:/g, '').toLowerCase();
  return { key, cert, fingerprint };
}

/** This computer's addresses on the local network, most likely first. */
export function lanAddresses(): string[] {
  const preferred: string[] = [];
  const other: string[] = [];
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    for (const a of addrs ?? []) {
      if (a.family !== 'IPv4' || a.internal) continue;
      // Wi-Fi and Ethernet ("en0", "en1", "eth0", "wlan0") before VPNs and bridges.
      (/^(en|eth|wlan)\d/.test(name) ? preferred : other).push(a.address);
    }
  }
  return [...new Set([...preferred, ...other])];
}
