// otp.ts: TOTP/HOTP (RFC 6238 / RFC 4226), Base32 (RFC 4648), otpauth URIs and
// Google Authenticator export (otpauth-migration) decoding.
// Runs entirely in the browser (and in Node for tests). No network access.

export type Algorithm = 'SHA1' | 'SHA256' | 'SHA512';
export type OtpType = 'totp' | 'hotp';

export interface OtpAccount {
  type: OtpType;
  issuer: string;
  account: string;
  secret: string;
  digits: number;
  period: number;
  algorithm: Algorithm;
  counter: number;
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGOS: Record<Algorithm, string> = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export const cleanSecret = (input: unknown): string =>
  String(input ?? '').toUpperCase().replace(/[\s\-_=​-‍⁠­]/g, '');

export const isValidBase32 = (input: unknown): boolean => {
  const s = cleanSecret(input);
  return s.length >= 8 && /^[A-Z2-7]+$/.test(s);
};

export function base32Decode(input: string): Uint8Array {
  const s = cleanSecret(input);
  if (!/^[A-Z2-7]*$/.test(s)) throw new Error('Secret key may only contain letters A–Z and digits 2–7.');
  const out: number[] = [];
  let bits = 0, value = 0;
  for (const ch of s) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function randomSecret(bytes = 20): string {
  const b = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(b);
  return base32Encode(b);
}

export function normAlgo(a: unknown): Algorithm {
  const k = String(a || 'SHA1').toUpperCase().replace('-', '');
  if (!(k in ALGOS)) throw new Error(`Unsupported algorithm (${a}). 2FA codes use SHA1, SHA256 or SHA512.`);
  return k as Algorithm;
}

export async function hotp(secret: string | Uint8Array, counter: number,
  { digits = 6, algorithm = 'SHA1' as Algorithm } = {}): Promise<string> {
  const keyBytes = typeof secret === 'string' ? base32Decode(secret) : secret;
  if (!keyBytes.length) throw new Error('Secret key is empty.');
  const msg = new Uint8Array(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i--) { msg[i] = Number(c & 0xffn); c >>= 8n; }
  const key = await globalThis.crypto.subtle.importKey(
    'raw', keyBytes as BufferSource, { name: 'HMAC', hash: ALGOS[normAlgo(algorithm)] }, false, ['sign']);
  const h = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, msg));
  const off = h[h.length - 1] & 0x0f;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export async function totp(secret: string | Uint8Array,
  { period = 30, digits = 6, algorithm = 'SHA1' as Algorithm, time = Date.now() } = {}) {
  const step = Math.floor(time / 1000 / period);
  const code = await hotp(secret, step, { digits, algorithm });
  const remaining = period - (Math.floor(time / 1000) % period);
  return { code, remaining, period };
}

/** Decodes each run of %XX escapes on its own, so a stray "%" ("50% Off") or a broken escape stays as typed. */
const decode = (s: string) => s.replace(/(?:%[0-9A-F]{2})+/gi, (run) => { try { return decodeURIComponent(run); } catch { return run; } });

/** A whole-number link parameter, or the default when it is missing. Nonsense values are reported, not guessed. */
function intParam(p: URLSearchParams, name: string, def: number, ok: (n: number) => boolean, what: string): number {
  const v = p.get(name);
  if (v === null || v.trim() === '') return def;
  const n = Number(v);
  if (!Number.isSafeInteger(n) || !ok(n)) throw new Error(`This link has an unsupported ${what} (${v}).`);
  return n;
}

export function parseOtpauth(uri: string): OtpAccount {
  const u = new URL(uri.trim());
  if (u.protocol !== 'otpauth:') throw new Error('Not an otpauth:// link.');
  const type = (u.hostname || u.pathname.replace(/^\/\//, '').split('/')[0]).toLowerCase();
  if (type !== 'totp' && type !== 'hotp') {
    throw new Error(type === 'steam'
      ? 'Steam Guard codes are not standard 2FA codes, so they can’t be made here.'
      : `This link is for a “${type}” code, not a standard 2FA (TOTP or HOTP) code.`);
  }
  const rawLabel = decode(u.pathname.replace(/^\/+/, '').replace(/^(totp|hotp)\//i, ''));
  const p = u.searchParams;
  let issuer = p.get('issuer') || '';
  let account = rawLabel;
  if (rawLabel.includes(':')) {
    const [i, ...rest] = rawLabel.split(':');
    if (!issuer) issuer = i.trim();
    account = rest.join(':').trim();
  }
  const secret = cleanSecret(p.get('secret'));
  if (!secret) throw new Error('This QR code has no secret key.');
  if (!/^[A-Z2-7]+$/.test(secret) || secret.length < 8) throw new Error('The secret key in this link is not valid.');
  return {
    type: type as OtpType, issuer, account, secret,
    digits: intParam(p, 'digits', 6, (n) => n >= 6 && n <= 10, 'number of digits'),
    period: intParam(p, 'period', 30, (n) => n >= 1 && n <= 3600, 'time step'),
    algorithm: normAlgo(p.get('algorithm') || 'SHA1'),
    counter: intParam(p, 'counter', 0, (n) => n >= 0, 'counter'),
  };
}

export function buildOtpauth({ type = 'totp', issuer = '', account = '', secret, digits = 6, period = 30, algorithm = 'SHA1', counter = 0 }:
  Partial<OtpAccount> & { secret: string }): string {
  const label = encodeURIComponent(issuer ? `${issuer}:${account}` : account || 'Account');
  const p = new URLSearchParams({ secret: cleanSecret(secret) });
  if (issuer) p.set('issuer', issuer);
  if (normAlgo(algorithm) !== 'SHA1') p.set('algorithm', normAlgo(algorithm));
  if (digits !== 6) p.set('digits', String(digits));
  if (type === 'totp' && period !== 30) p.set('period', String(period));
  if (type === 'hotp') p.set('counter', String(counter));
  return `otpauth://${type}/${label}?${p.toString()}`;
}

// ---- Google Authenticator export: otpauth-migration://offline?data=... ----
function readVarint(buf: Uint8Array, pos: number): [bigint, number] {
  let result = 0n, shift = 0n, b: number;
  do {
    if (pos >= buf.length) throw new Error('Corrupt export data.');
    b = buf[pos++];
    result |= BigInt(b & 0x7f) << shift;
    shift += 7n;
  } while (b & 0x80);
  return [result, pos];
}

type Field = [number, bigint | Uint8Array];
function readMessage(buf: Uint8Array): Field[] {
  const fields: Field[] = [];
  let pos = 0;
  while (pos < buf.length) {
    let tag: bigint; [tag, pos] = readVarint(buf, pos);
    const field = Number(tag >> 3n), wire = Number(tag & 7n);
    if (wire === 0) { let v: bigint; [v, pos] = readVarint(buf, pos); fields.push([field, v]); }
    else if (wire === 2) {
      let len: bigint; [len, pos] = readVarint(buf, pos);
      const end = pos + Number(len);
      // A link cut short (partly copied) must fail, not give a shortened key and so a wrong code.
      if (end > buf.length) throw new Error('Corrupt export data.');
      fields.push([field, buf.subarray(pos, end)]); pos = end;
    } else if (wire === 1) pos += 8;
    else if (wire === 5) pos += 4;
    else throw new Error('Corrupt export data.');
    if (pos > buf.length) throw new Error('Corrupt export data.');
  }
  return fields;
}

export function decodeMigration(uri: string): OtpAccount[] {
  const u = new URL(uri.trim());
  if (u.protocol !== 'otpauth-migration:') throw new Error('Not a Google Authenticator export link.');
  const data = u.searchParams.get('data');
  if (!data) throw new Error('Export link has no data.');
  const bin = atob(data.replace(/-/g, '+').replace(/_/g, '/').replace(/ /g, '+'));
  const buf = Uint8Array.from(bin, c => c.charCodeAt(0));
  const td = new TextDecoder();
  const algos: Record<number, Algorithm> = { 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' };
  return readMessage(buf).filter(([f]) => f === 1).map(([, m]) => {
    const o: OtpAccount = { type: 'totp', issuer: '', account: '', secret: '', digits: 6, period: 30, algorithm: 'SHA1', counter: 0 };
    for (const [f, v] of readMessage(m as Uint8Array)) {
      if (f === 1) o.secret = base32Encode(v as Uint8Array);
      else if (f === 2) o.account = td.decode(v as Uint8Array);
      else if (f === 3) o.issuer = td.decode(v as Uint8Array);
      else if (f === 4) o.algorithm = algos[Number(v)] || 'SHA1';
      else if (f === 5) o.digits = Number(v) === 2 ? 8 : 6;
      else if (f === 6) o.type = Number(v) === 1 ? 'hotp' : 'totp';
      else if (f === 7) o.counter = Number(v);
    }
    if (!o.secret) throw new Error('An account in this export has no secret key.');
    if (o.account.includes(':') && !o.issuer) {
      const [i, ...r] = o.account.split(':'); o.issuer = i; o.account = r.join(':');
    }
    return o;
  });
}

/** Parse anything a user may paste or scan: raw key, otpauth://, otpauth-migration:// */
export function parseAny(text: string): OtpAccount[] {
  const t = String(text || '').trim();
  if (/^otpauth-migration:/i.test(t)) return decodeMigration(t);
  if (/^otpauth:/i.test(t)) return [parseOtpauth(t)];
  return [{ type: 'totp', issuer: '', account: '', secret: cleanSecret(t), digits: 6, period: 30, algorithm: 'SHA1', counter: 0 }];
}
