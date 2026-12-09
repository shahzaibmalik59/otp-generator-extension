// Password encryption used for locked codes and encrypted backup files (extension/vault.ts).
import { describe, expect, it } from 'vitest';
import { ITERATIONS, WrongPassword, exportKey, fromB64, importKey, isSealed, seal, sealWithPassword, unseal, unsealWithPassword } from '../extension/vault';

const value = [{ otpauth: 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub' }, { n: 1, text: 'ünïcödé ✓' }];

describe('vault', () => {
  it('opens with the right password and refuses a wrong one', async () => {
    const { sealed } = await sealWithPassword('correct horse battery', value);
    expect((await unsealWithPassword('correct horse battery', sealed)).value).toEqual(value);
    await expect(unsealWithPassword('correct horse batterY', sealed)).rejects.toBeInstanceOf(WrongPassword);
  }, 30_000);

  it('uses PBKDF2-SHA256 with 600,000 rounds, a 16-byte salt and a fresh 12-byte IV every time', async () => {
    const { sealed: a } = await sealWithPassword('password-1', value);
    const { sealed: b } = await sealWithPassword('password-1', value);
    expect(a.kdf).toBe('PBKDF2-SHA256');
    expect(a.iter).toBe(ITERATIONS);
    expect(ITERATIONS).toBe(600_000);
    expect(fromB64(a.salt)).toHaveLength(16);
    expect(fromB64(a.iv)).toHaveLength(12);
    expect(a.salt).not.toBe(b.salt);
    expect(a.data).not.toBe(b.data);
    expect(JSON.stringify(a)).not.toContain('JBSWY3DPEHPK3PXP');
  }, 30_000);

  it('a kept key re-encrypts without the password, and the result opens with the password', async () => {
    const { sealed, key } = await sealWithPassword('keep-me-safe', value);
    const raw = await exportKey(key);
    const resealed = await seal(await importKey(raw), fromB64(sealed.salt), { changed: true });
    expect(resealed.iv).not.toBe(sealed.iv);
    expect((await unsealWithPassword('keep-me-safe', resealed)).value).toEqual({ changed: true });
    expect(await unseal(await importKey(raw), resealed)).toEqual({ changed: true });
  }, 30_000);

  it('composed and decomposed accents are the same password', async () => {
    const { sealed } = await sealWithPassword('café-password', value);
    expect((await unsealWithPassword('café-password', sealed)).value).toEqual(value);
  }, 30_000);

  it('refuses damaged data and round counts that are too weak or would hang', async () => {
    const { sealed } = await sealWithPassword('password-2', value);
    expect(isSealed(sealed)).toBe(true);
    expect(isSealed({ ...sealed, iter: 1000 })).toBe(false);
    expect(isSealed({ ...sealed, iter: 1e12 })).toBe(false);
    expect(isSealed({ ...sealed, data: 'not base64!' })).toBe(false);
    expect(isSealed({ ...sealed, v: 2 })).toBe(false);
    await expect(unsealWithPassword('password-2', { ...sealed, iter: 1e12 })).rejects.toThrow(/damaged/);
    const flipped = fromB64(sealed.data);
    flipped[0] ^= 1;
    const tampered = { ...sealed, data: btoa(String.fromCharCode(...flipped)) };
    await expect(unsealWithPassword('password-2', tampered)).rejects.toBeInstanceOf(WrongPassword);
  }, 30_000);
});
