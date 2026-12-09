// Backup files. Export: an encrypted or plain JSON file of this extension, or a plain list of otpauth:// links that
// any authenticator app reads. Import: those files, plus the unencrypted exports of Aegis, 2FAS, Bitwarden and andOTP,
// and pasted lines (links, Google Authenticator export links, keys). Pure functions: no storage and no network.
import { buildOtpauth, cleanSecret, normAlgo, parseOtpauth, type OtpAccount } from '../src/lib/otp';
import { parseBulk } from '../src/lib/extract';
import { isSealed, sealWithPassword, unsealWithPassword, type Sealed } from './vault';

export const FORMAT = 'otpgenerator-backup';
export const MAX_IMPORT = 1000;

export interface Entry { account: OtpAccount; label: string }
export interface ImportResult { from: string; entries: Entry[]; skipped: number; notes: string[] }
export type ImportRead =
  | { kind: 'ok'; result: ImportResult }
  | { kind: 'password'; from: string; sealed: Sealed }
  | { kind: 'error'; message: string };

interface Line { otpauth: string; label?: string }

const lines = (entries: Entry[]): Line[] => entries.map((e) => ({ otpauth: buildOtpauth(e.account), ...(e.label ? { label: e.label } : {}) }));
const head = (now: Date) => ({ format: FORMAT, version: 1, created: now.toISOString() });

export const exportPlain = (entries: Entry[], now = new Date()) =>
  JSON.stringify({ ...head(now), encrypted: false, accounts: lines(entries) }, null, 2) + '\n';

export async function exportEncrypted(entries: Entry[], password: string, now = new Date()): Promise<string> {
  const { sealed } = await sealWithPassword(password, lines(entries));
  return JSON.stringify({ ...head(now), encrypted: true, vault: sealed }, null, 2) + '\n';
}

export const exportLinks = (entries: Entry[]) => entries.map((e) => buildOtpauth(e.account)).join('\n') + '\n';

/** A file name such as otp-generator-backup-2026-11-18.json */
export const fileName = (ext: 'json' | 'txt', now = new Date()) =>
  `otp-generator-${ext === 'txt' ? 'links' : 'backup'}-${now.toISOString().slice(0, 10)}.${ext}`;

// ---------- import ----------
type Raw = { type?: unknown; issuer?: unknown; account?: unknown; secret?: unknown; digits?: unknown; period?: unknown; algorithm?: unknown; counter?: unknown };

class Collect {
  entries: Entry[] = [];
  skipped = 0;
  steam = 0;
  algo = 0;
  extra = 0;
  constructor(readonly from: string) {}
  add(raw: Raw, label = '') {
    const type = String(raw.type ?? 'totp').toLowerCase();
    if (type === 'steam') { this.steam++; return; }
    if (type !== 'totp' && type !== 'hotp') { this.skipped++; return; }
    let algorithm: OtpAccount['algorithm'];
    try { algorithm = normAlgo(raw.algorithm ?? 'SHA1'); } catch { this.algo++; return; }
    const secret = cleanSecret(raw.secret);
    const digits = raw.digits === undefined || raw.digits === null || raw.digits === '' ? 6 : Number(raw.digits);
    const period = raw.period === undefined || raw.period === null || raw.period === '' ? 30 : Number(raw.period);
    const counter = Number(raw.counter ?? 0);
    if (secret.length < 8 || !/^[A-Z2-7]+$/.test(secret) || !Number.isInteger(digits) || digits < 6 || digits > 10
      || !Number.isInteger(period) || period < 1 || period > 3600 || !Number.isSafeInteger(counter) || counter < 0) { this.skipped++; return; }
    if (this.entries.length >= MAX_IMPORT) { this.extra++; return; }
    this.entries.push({
      account: { type: type as OtpAccount['type'], secret, digits, period, algorithm, counter, issuer: String(raw.issuer ?? '').trim(), account: String(raw.account ?? '').trim() },
      label: label.trim(),
    });
  }
  /** An otpauth:// link (Bitwarden, our own files). */
  link(uri: unknown, label = '', fallback: Raw = {}) {
    const s = String(uri ?? '').trim();
    if (/^steam:/i.test(s)) { this.steam++; return; }
    if (!/^otpauth:/i.test(s)) { this.add({ ...fallback, secret: s }, label); return; }
    try {
      const a = parseOtpauth(s);
      this.add({ ...a, issuer: a.issuer || fallback.issuer, account: a.account || fallback.account }, label);
    } catch (e) {
      if (/steam/i.test((e as Error).message)) this.steam++; else this.skipped++;
    }
  }
  done(): ImportRead {
    const notes: string[] = [];
    if (this.steam) notes.push(`${this.steam} Steam account${this.steam > 1 ? 's were' : ' was'} skipped: Steam Guard codes are not standard 2FA codes.`);
    if (this.algo) notes.push(`${this.algo} account${this.algo > 1 ? 's use' : ' uses'} an algorithm that 2FA codes here do not support (only SHA-1, SHA-256 and SHA-512).`);
    if (this.skipped) notes.push(`${this.skipped} entr${this.skipped > 1 ? 'ies' : 'y'} had no usable 2FA key and ${this.skipped > 1 ? 'were' : 'was'} skipped.`);
    if (this.extra) notes.push(`Only the first ${MAX_IMPORT} accounts were read; ${this.extra} more were left out.`);
    if (!this.entries.length) return { kind: 'error', message: notes.length ? `No accounts could be imported. ${notes.join(' ')}` : `This ${this.from} file has no 2FA accounts.` };
    return { kind: 'ok', result: { from: this.from, entries: this.entries, skipped: this.skipped + this.steam + this.algo + this.extra, notes } };
  }
}

const obj = (x: unknown): Record<string, unknown> => (x && typeof x === 'object' && !Array.isArray(x) ? x as Record<string, unknown> : {});
const ENCRYPTED = (app: string, how: string) => ({ kind: 'error', message: `This ${app} backup is encrypted. ${how}` } as const);

function fromJson(j: unknown): ImportRead {
  const o = obj(j);
  // This extension
  if (o.format === FORMAT) {
    if (o.encrypted === true) return isSealed(o.vault) ? { kind: 'password', from: 'OTP Generator', sealed: o.vault } : { kind: 'error', message: 'This backup file is damaged.' };
    const c = new Collect('OTP Generator');
    for (const a of Array.isArray(o.accounts) ? o.accounts : []) c.link(obj(a).otpauth, String(obj(a).label ?? ''));
    return c.done();
  }
  // Aegis: { header: { slots }, db: { entries } }; encrypted when db is a string
  if ('db' in o && 'header' in o) {
    if (typeof o.db === 'string') return ENCRYPTED('Aegis', 'In Aegis choose Export, turn off encryption, and import that file.');
    const c = new Collect('Aegis');
    for (const e of Array.isArray(obj(o.db).entries) ? obj(o.db).entries as unknown[] : []) {
      const x = obj(e), info = obj(x.info);
      c.add({ type: x.type, issuer: x.issuer, account: x.name, secret: info.secret, digits: info.digits, period: info.period, algorithm: info.algo, counter: info.counter });
    }
    return c.done();
  }
  // 2FAS: { services: [...] }; encrypted exports carry servicesEncrypted
  if ('services' in o || 'servicesEncrypted' in o) {
    if (typeof o.servicesEncrypted === 'string' && !(Array.isArray(o.services) && o.services.length)) return ENCRYPTED('2FAS', 'In 2FAS export the backup without a password, and import that file.');
    const c = new Collect('2FAS');
    for (const s of Array.isArray(o.services) ? o.services : []) {
      const x = obj(s), otp = obj(x.otp);
      c.add({ type: otp.tokenType ?? 'totp', issuer: otp.issuer || x.name, account: otp.account, secret: x.secret, digits: otp.digits, period: otp.period, algorithm: otp.algorithm, counter: otp.counter });
    }
    return c.done();
  }
  // Bitwarden: { encrypted, items: [{ name, login: { username, totp } }] }. Only the 2FA key is read; passwords are ignored.
  if ('items' in o && 'encrypted' in o) {
    if (o.encrypted === true) return ENCRYPTED('Bitwarden', 'In Bitwarden export as ".json" (not encrypted), and import that file.');
    const c = new Collect('Bitwarden');
    for (const it of Array.isArray(o.items) ? o.items : []) {
      const x = obj(it), login = obj(x.login);
      if (login.totp) c.link(login.totp, '', { issuer: x.name, account: login.username });
    }
    if (!c.entries.length && !c.skipped && !c.steam) return { kind: 'error', message: 'This Bitwarden file has no items with a 2FA key (TOTP).' };
    return c.done();
  }
  // andOTP: a plain array of { secret, issuer, label, type, digits, period, algorithm, counter }
  if (Array.isArray(j) && j.some((e) => obj(e).secret !== undefined)) {
    const c = new Collect('andOTP');
    for (const e of j) {
      const x = obj(e);
      c.add({ type: x.type, issuer: x.issuer, account: x.label, secret: x.secret, digits: x.digits, period: x.period, algorithm: x.algorithm, counter: x.counter });
    }
    return c.done();
  }
  return { kind: 'error', message: 'This file was not recognised. Import a backup made by this extension, an unencrypted export from Aegis, 2FAS, Bitwarden or andOTP, or a list of otpauth:// links.' };
}

/** Reads a file's or a paste's text. Encrypted backups of this extension come back as kind "password". */
export function readImport(text: string): ImportRead {
  const t = String(text ?? '').replace(/^﻿/, '').trim();
  if (!t) return { kind: 'error', message: 'There is nothing to import.' };
  if (/^[[{]/.test(t)) {
    let j: unknown;
    try { j = JSON.parse(t); } catch { return { kind: 'error', message: 'This file is not valid JSON, so it could not be read.' }; }
    return fromJson(j);
  }
  const r = parseBulk(t, MAX_IMPORT);
  const c = new Collect('pasted');
  for (const it of r.items) c.add(it.account, it.label);
  c.skipped += r.bad.length;
  c.extra += r.extra;
  if (!c.entries.length) return { kind: 'error', message: 'No 2FA accounts found. Paste otpauth:// links or 2FA keys, one per line, or choose a backup file.' };
  return c.done();
}

/** Opens an encrypted backup of this extension. Throws WrongPassword for a wrong password. */
export async function readEncrypted(sealed: Sealed, password: string): Promise<ImportRead> {
  const { value } = await unsealWithPassword<Line[]>(password, sealed);
  const c = new Collect('OTP Generator');
  for (const a of Array.isArray(value) ? value : []) c.link(obj(a).otpauth, String(obj(a).label ?? ''));
  return c.done();
}
