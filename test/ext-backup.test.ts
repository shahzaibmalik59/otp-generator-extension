// Backup files of the extension (extension/backup.ts): our own formats round-trip, and other apps' unencrypted
// exports import correctly. Sample files follow each app's documented export format.
import { describe, expect, it } from 'vitest';
import { exportEncrypted, exportLinks, exportPlain, fileName, readEncrypted, readImport, type Entry } from '../extension/backup';
import { WrongPassword } from '../extension/vault';
import type { OtpAccount } from '../src/lib/otp';

const acc = (o: Partial<OtpAccount> & { secret: string }): OtpAccount =>
  ({ type: 'totp', issuer: '', account: '', digits: 6, period: 30, algorithm: 'SHA1', counter: 0, ...o });
const entries: Entry[] = [
  { account: acc({ issuer: 'GitHub', account: 'alice@example.com', secret: 'JBSWY3DPEHPK3PXP' }), label: '' },
  { account: acc({ issuer: 'Bank', account: 'me', secret: 'KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ', digits: 8, period: 60, algorithm: 'SHA256' }), label: 'main' },
  { account: acc({ type: 'hotp', issuer: 'Vault', account: 'ops', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', counter: 7, algorithm: 'SHA512' }), label: '' },
  { account: acc({ issuer: 'ACME Co', account: 'john: doe@example.com', secret: 'MFRGGZDFMZTWQ2LK' }), label: '' },
];
const ok = (r: ReturnType<typeof readImport>) => { if (r.kind !== 'ok') throw new Error(`expected ok, got ${JSON.stringify(r)}`); return r.result; };
const accounts = (es: Entry[]) => es.map((e) => e.account);

describe('our own backup files', () => {
  it('an unencrypted backup round-trips every setting', () => {
    const text = exportPlain(entries, new Date('2026-11-18T10:00:00Z'));
    expect(JSON.parse(text)).toMatchObject({ format: 'otpgenerator-backup', version: 1, encrypted: false, created: '2026-11-18T10:00:00.000Z' });
    const r = ok(readImport(text));
    expect(accounts(r.entries)).toEqual(accounts(entries));
    expect(r.entries[1].label).toBe('main');
    expect(r.skipped).toBe(0);
  });

  it('an encrypted backup asks for its password, opens with it and refuses a wrong one', async () => {
    const text = await exportEncrypted(entries, 'backup-password');
    expect(text).not.toContain('JBSWY3DPEHPK3PXP');
    expect(text).not.toContain('GitHub');
    const r = readImport(text);
    expect(r.kind).toBe('password');
    if (r.kind !== 'password') return;
    expect(accounts(ok(await readEncrypted(r.sealed, 'backup-password')).entries)).toEqual(accounts(entries));
    await expect(readEncrypted(r.sealed, 'wrong-password')).rejects.toBeInstanceOf(WrongPassword);
  }, 30_000);

  it('a links file (one otpauth:// link per line) round-trips', () => {
    const text = exportLinks(entries);
    expect(text.trim().split('\n')).toHaveLength(entries.length);
    expect(accounts(ok(readImport(text)).entries)).toEqual(accounts(entries));
  });

  it('file names carry the date', () => {
    expect(fileName('json', new Date('2026-11-18T23:00:00Z'))).toBe('otp-generator-backup-2026-11-18.json');
    expect(fileName('txt', new Date('2026-11-18T23:00:00Z'))).toBe('otp-generator-links-2026-11-18.txt');
  });
});

describe('other apps', () => {
  it('Aegis (unencrypted): TOTP and HOTP come in, Steam is skipped with a note', () => {
    const aegis = { version: 1, header: { slots: null, params: null }, db: { version: 3, entries: [
      { type: 'totp', uuid: 'a', name: 'alice@example.com', issuer: 'GitHub', note: '', icon: null, info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 } },
      { type: 'hotp', uuid: 'b', name: 'ops', issuer: 'Vault', info: { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algo: 'SHA512', digits: 6, counter: 7 } },
      { type: 'steam', uuid: 'c', name: 'gamer', issuer: 'Steam', info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 5, period: 30 } },
    ], groups: [] } };
    const r = ok(readImport(JSON.stringify(aegis)));
    expect(r.from).toBe('Aegis');
    expect(accounts(r.entries)).toEqual([accounts(entries)[0], accounts(entries)[2]]);
    expect(r.notes.join(' ')).toMatch(/1 Steam account was skipped/);
  });

  it('Aegis (encrypted) explains how to export without encryption', () => {
    const r = readImport(JSON.stringify({ version: 1, header: { slots: [{ type: 1 }], params: { nonce: 'x', tag: 'y' } }, db: 'c2VjcmV0' }));
    expect(r).toMatchObject({ kind: 'error' });
    expect(r.kind === 'error' && r.message).toMatch(/Aegis backup is encrypted/);
  });

  it('2FAS (unencrypted) imports; an encrypted 2FAS file explains what to do', () => {
    const twofas = { schemaVersion: 4, services: [
      { name: 'Bank', secret: 'KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ', otp: { account: 'me', issuer: 'Bank', digits: 8, period: 60, algorithm: 'SHA256', tokenType: 'TOTP' } },
      { name: 'Old', secret: 'JBSWY3DPEHPK3PXP', otp: { account: 'x', digits: 6, period: 30, algorithm: 'MD5', tokenType: 'TOTP' } },
    ] };
    const r = ok(readImport(JSON.stringify(twofas)));
    expect(accounts(r.entries)).toEqual([accounts(entries)[1]]);
    expect(r.notes.join(' ')).toMatch(/algorithm/);
    const enc = readImport(JSON.stringify({ schemaVersion: 4, services: [], servicesEncrypted: 'abc:def:ghi' }));
    expect(enc.kind === 'error' && enc.message).toMatch(/2FAS backup is encrypted/);
  });

  it('Bitwarden (unencrypted): only the 2FA keys are read, never the passwords', () => {
    const bw = { encrypted: false, folders: [], items: [
      { type: 1, name: 'GitHub', login: { username: 'alice@example.com', password: 'hunter2-SECRET', totp: 'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub' } },
      { type: 1, name: 'ACME Co', login: { username: 'john: doe@example.com', password: 'p4ss-SECRET', totp: 'MFRG GZDF MZTW Q2LK' } },
      { type: 1, name: 'No 2FA', login: { username: 'bob', password: 'x-SECRET', totp: null } },
      { type: 1, name: 'Steam', login: { username: 'g', totp: 'steam://JBSWY3DPEHPK3PXP' } },
    ] };
    const r = ok(readImport(JSON.stringify(bw)));
    expect(accounts(r.entries)).toEqual([accounts(entries)[0], accounts(entries)[3]]);
    expect(JSON.stringify(r)).not.toMatch(/SECRET/);
    expect(r.notes.join(' ')).toMatch(/Steam/);
    expect(readImport(JSON.stringify({ encrypted: true, passwordProtected: true, items: [] }))).toMatchObject({ kind: 'error' });
  });

  it('andOTP (unencrypted array)', () => {
    const andotp = [{ secret: 'JBSWY3DPEHPK3PXP', issuer: 'GitHub', label: 'alice@example.com', digits: 6, type: 'TOTP', algorithm: 'SHA1', period: 30, tags: [] }];
    expect(accounts(ok(readImport(JSON.stringify(andotp))).entries)).toEqual([accounts(entries)[0]]);
  });

  it('pasted lines: links, a Google Authenticator export link and a plain key', () => {
    const text = 'otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\nJBSW Y3DP EHPK 3PXQ\nnot a key at all, sorry';
    const r = ok(readImport(text));
    expect(r.entries).toHaveLength(2);
    expect(r.entries[0].account.issuer).toBe('GitHub');
  });

  it('bad digits are skipped, not imported wrongly', () => {
    const r = ok(readImport(JSON.stringify([{ secret: 'JBSWY3DPEHPK3PXP', digits: 5, type: 'TOTP' }, { secret: 'MFRGGZDFMZTWQ2LK', type: 'TOTP' }])));
    expect(r.entries).toHaveLength(1);
    expect(r.skipped).toBe(1);
  });

  it('empty, broken and unknown files give a clear error', () => {
    expect(readImport('   ')).toMatchObject({ kind: 'error' });
    expect(readImport('{"oops":')).toMatchObject({ kind: 'error', message: expect.stringMatching(/not valid JSON/) });
    expect(readImport('{"hello":"world"}')).toMatchObject({ kind: 'error', message: expect.stringMatching(/not recognised/) });
    expect(readImport('just some words here')).toMatchObject({ kind: 'error' });
  });
});
