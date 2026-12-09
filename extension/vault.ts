// Password-based encryption for saved codes and backup files, with the browser's own Web Crypto only:
// PBKDF2-SHA256 (600,000 rounds, random 16-byte salt) derives an AES-256-GCM key; every save uses a fresh 12-byte IV.
// A wrong password fails the GCM check, so no password hash is stored anywhere.

export interface Sealed { v: 1; kdf: 'PBKDF2-SHA256'; iter: number; salt: string; iv: string; data: string }

export const ITERATIONS = 600_000;
/** Rounds accepted from a stored vault or a backup file; outside this range a file is refused (too weak, or made to hang). */
const MIN_ITER = 100_000;
const MAX_ITER = 5_000_000;
export const MIN_PASSWORD = 8;

export class WrongPassword extends Error {
  constructor() { super('That password is not right.'); this.name = 'WrongPassword'; }
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toB64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export const fromB64 = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export const isSealed = (x: unknown): x is Sealed => {
  const s = x as Sealed;
  return !!s && s.v === 1 && s.kdf === 'PBKDF2-SHA256' && Number.isSafeInteger(s.iter) && s.iter >= MIN_ITER && s.iter <= MAX_ITER
    && [s.salt, s.iv, s.data].every((f) => typeof f === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(f));
};

/** The AES key for a password and salt. Extractable, so an unlocked vault can keep it in memory-only session storage. */
export async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>, iter = ITERATIONS): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base,
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function seal(key: CryptoKey, salt: Uint8Array<ArrayBuffer>, value: unknown, iter = ITERATIONS): Promise<Sealed> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(value))));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter, salt: toB64(salt), iv: toB64(iv), data: toB64(data) };
}

export async function unseal<T>(key: CryptoKey, s: Sealed): Promise<T> {
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(s.iv) }, key, fromB64(s.data));
  } catch {
    throw new WrongPassword();
  }
  return JSON.parse(dec.decode(plain)) as T;
}

/** Encrypts with a new random salt; returns the key too, so later saves need no password. */
export async function sealWithPassword(password: string, value: unknown): Promise<{ sealed: Sealed; key: CryptoKey }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(password, salt);
  return { sealed: await seal(key, salt, value), key };
}

export async function unsealWithPassword<T>(password: string, s: Sealed): Promise<{ value: T; key: CryptoKey }> {
  if (!isSealed(s)) throw new Error('This encrypted data is damaged or was made by another app.');
  const key = await deriveKey(password, fromB64(s.salt), s.iter);
  return { value: await unseal<T>(key, s), key };
}

export const exportKey = async (key: CryptoKey) => toB64(new Uint8Array(await crypto.subtle.exportKey('raw', key)));
export const importKey = (raw: string) => crypto.subtle.importKey('raw', fromB64(raw), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
