import crypto from 'node:crypto';

/**
 * End-to-end encryption between a group's own devices (computers and phones).
 *
 * Each group has a 256-bit key that is created on a device and handed to other
 * devices only directly: in the pairing QR exchange over pinned TLS, or in the
 * #fragment of an invite link, which is never sent to a server. The relay stores
 * and forwards sealed boxes it cannot read or forge.
 *
 * Box format: base64url(nonce[12] | ciphertext | tag[16]) — the same layout as
 * CryptoKit's AES.GCM.SealedBox.combined, so the iPhone app opens boxes directly.
 * Associated data binds a box to its group and purpose, so the relay can't move
 * a box from one group or kind of message to another.
 */

export function newGroupKey(): string {
  return crypto.randomBytes(32).toString('base64url');
}

function keyBytes(key: string): Buffer {
  const k = Buffer.from(key, 'base64url');
  if (k.length !== 32) throw new Error('group key must be 32 bytes');
  return k;
}

export function seal(key: string, plaintext: unknown, aad: string): string {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBytes(key), nonce);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([cipher.update(JSON.stringify(plaintext), 'utf8'), cipher.final()]);
  return Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64url');
}

/** Opens a box; returns null if it was tampered with, is for another group or purpose, or the key is wrong. */
export function open<T = unknown>(key: string, box: string, aad: string): T | null {
  try {
    const raw = Buffer.from(box, 'base64url');
    if (raw.length < 12 + 16) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBytes(key), raw.subarray(0, 12));
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(raw.subarray(raw.length - 16));
    const text = Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]).toString('utf8');
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

/** The associated data for each kind of box. */
export const AAD = {
  approval: (groupId: string) => `nutus/v1/${groupId}/approval`,
  answer: (groupId: string) => `nutus/v1/${groupId}/answer`,
  message: (groupId: string) => `nutus/v1/${groupId}/message`,
};
