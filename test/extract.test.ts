import { describe, expect, it } from 'vitest';
import { parseBulk, parseLine } from '../src/lib/extract';
import { base32Encode } from '../src/lib/otp';

// All accounts below are made up. Keys are standard RFC test keys or derived from fixed bytes.
const K16 = 'JBSWY3DPEHPK3PXP';
const K32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const K52 = base32Encode(Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 255));
const g4 = (k: string, lower = false) => (lower ? k.toLowerCase() : k).match(/.{1,4}/g)!.join(' ');
const key = (input: string, single = false) => {
  const r = parseLine(input, { single });
  return r.status === 'ok' ? r.accounts[0].secret : r.status;
};

describe('parseLine finds the key in real-world lines', () => {
  it.each([
    ['plain key', K16, K16],
    ['lowercase in groups of 4', g4(K32, true), K32],
    ['dashes and padding', 'JBSW-Y3DP-EHPK-3PXP====', K16],
    ['invisible characters', 'JBSW​Y3DP EHPK 3PXP﻿', K16],
    ['spreadsheet row: index, email, password, key', `1\tuser.one@example.com\tpass123??\t${g4(K32, true)}`, K32],
    ['password with a space', `2\tuser.two@example.com\tjohn smith??\t${g4(K32, true)}`, K32],
    ['email|pass|key', `user@example.com|hunter2|${K16}`, K16],
    ['email:pass:key', `user@example.com:hunter2:${K32}`, K32],
    ['uid|pass|key|mail|mailpass', `100012345678901|Pa55word|${K16}|mail@example.com|mailpass`, K16],
    ['dash separators', `user@example.com----hunter2----${K16}`, K16],
    ['columns of spaces', `user@example.com     hunter2     ${K16}`, K16],
    ['single spaces only', `user@example.com secret12 ${g4(K16)}`, K16],
    ['4-letter password before a grouped key', `user@example.com abcd ${g4(K32, true)}`, K32],
    ['4-letter password before a 16-char key', `user@example.com abcd ${g4(K16, true)}`, K16],
    ['other-case word before the key', `user@example.com pass ${g4(K16)}`, K16],
    ['long Amazon-style key in groups', `shop@example.com ${g4(K52)}`, K52],
    ['label: key', `Google: ${g4(K16)}`, K16],
    ['Key: prefix', `Key: ${K16}`, K16],
    ['word before key', `Key ${K16}`, K16],
    ['name then grouped key', `google ${g4(K16, true)}`, K16],
    ['otpauth link inside text', `github -> otpauth://totp/GitHub:me?secret=${K16}&issuer=GitHub`, K16],
    ['secret= in a URL', `https://example.com/setup?secret=${K16}&issuer=Shop`, K16],
    ['long letters-only password is not the key', `user|averyveryverylongpw|${g4(K16)}`, K16],
    ['field after "password:" is not the key', `password: abcdefghijklmnop | 2fa: ${K32}`, K32],
    ['literal user|pass|key (words that look like headings)', `user|pass|${K32}`, K32],
    ['name|password|key', `name|password|${K16}`, K16],
    ['Password: then 2FA: on one line', `Email: a@example.com Password: Xy9#pass 2FA: ${g4(K16, true)}`, K16],
  ])('%s', (_, input, want) => expect(key(input)).toBe(want));

  it('labels a row with its email or user name, never the row number or password', () => {
    const label = (s: string) => parseLine(s).label;
    expect(label(`1\tuser.one@example.com\tpass123??\t${g4(K32, true)}`)).toBe('user.one@example.com');
    expect(label(`2\tjohn_doe\tpass\t${K16}`)).toBe('john_doe');
    expect(label(`user@example.com secret12 ${g4(K16)}`)).toBe('user@example.com');
    expect(label(`${K16}|github`)).toBe('github');
    expect(label(`Google: ${K16}`)).toBe('Google');
    expect(label(`Key: ${K16}`)).toBe('');
    expect(label(`https://example.com/setup?secret=${K16}&issuer=Shop`)).toBe('Shop');
    expect(label(`otpauth://totp/GitHub:me%40example.com?secret=${K16}&issuer=GitHub`)).toBe('GitHub · me@example.com');
  });

  it('skips blank, number-only, separator, header and note lines', () => {
    for (const l of ['', '   ', '3', '4.', '#5', '(12)', '-----', '+92 300 1234567', 'Email\tPassword\t2FA',
      'UID|PASS|2FA|MAIL|PASSMAIL', 'S.No Email Password 2FA Key', 'Batch two'])
      expect(parseLine(l).status, JSON.stringify(l)).toBe('skip');
  });

  it('reports account lines without a usable key, with the reason', () => {
    expect(parseLine('user@example.com|hunter2')).toMatchObject({ status: 'bad', label: 'user@example.com', reason: 'No 2FA key in this line' });
    expect(parseLine('user@example.com|hunter2|JBSWY3DPEHPK3PX0').reason).toMatch(/0, 1, 8 or 9/);
    expect(parseLine('otpauth://totp/x?secret=').status).toBe('bad');
  });

  it('single-key fields accept short keys and explain what is wrong', () => {
    expect(key('JBSWY3DP', true)).toBe('JBSWY3DP');
    expect(key('JBS WY3 DPE HPK 3PX P', true)).toBe(K16);
    expect(parseLine('hello world!', { single: true }).status).toBe('bad');
    expect(parseLine('3', { single: true }).status).toBe('bad');
    expect(parseLine(`1 user@example.com hunter2 ${g4(K16)}`, { single: true })).toMatchObject({ status: 'ok', label: 'user@example.com' });
  });
});

describe('single values: the key box and scanned QR codes', () => {
  it('reads a link with raw spaces and keeps the whole issuer', () => {
    expect(parseLine(`otpauth://totp/ACME Co:john@example.com?secret=${K16}&issuer=ACME Co`)).toMatchObject({
      status: 'ok', accounts: [{ issuer: 'ACME Co', account: 'john@example.com', secret: K16 }] });
  });
  it('ignores punctuation and quotes around a key or link, &amp; and a missing //', () => {
    expect(key(`${K16}.`, true)).toBe(K16);
    expect(key(`"${K16}"`, true)).toBe(K16);
    expect(key(`(${g4(K16)})`, true)).toBe(K16);
    expect(parseLine(`otpauth://totp/X:me?secret=${K16}&amp;issuer=Shop.`, { single: true }).accounts[0]).toMatchObject({ secret: K16, issuer: 'Shop' });
    expect(parseLine(`otpauth:totp/Shop:me?secret=${K16}&digits=8`).accounts[0]).toMatchObject({ digits: 8, issuer: 'Shop' });
  });
  it('does not take ordinary words for a key', () => {
    for (const w of ['password', 'hello world', 'this is not a key', 'my github account', 'Abcdefgh'])
      expect(parseLine(w, { single: true }).status, w).toBe('bad');
    expect(key('ABCDEFGHIJKLMNOP', true)).toBe('ABCDEFGHIJKLMNOP'); // one case and a usual key length: may be a key
  });
  it('joins a key broken by a stray space, but not a key followed by a name', () => {
    const K26 = 'KNNR5QW27EJBSWY3DPEHPK3PXP';
    expect(key(`${K26.slice(0, 16)} ${K26.slice(16)}`, true)).toBe(K26);
    expect(parseLine(`${K16} ALICEBOB`, { single: true })).toMatchObject({ status: 'ok', label: 'ALICEBOB', accounts: [{ secret: K16 }] });
  });
  it('says why a link is refused', () => {
    expect(parseLine(`otpauth://totp/x?secret=${K16}&digits=-1`).reason).toMatch(/digits/);
    expect(parseLine(`otpauth://steam/Steam:me?secret=${K16}`).reason).toMatch(/Steam/);
  });
});

describe('parseBulk', () => {
  it('reads a pasted sheet with numbering lines in between, header rows and duplicates', () => {
    const text = [
      `1\ta@example.com\tpw one??\t${g4(K32, true)}`, '3',
      `2\tb@example.com\tpw2\t${g4(K16, true)}`, '4', '', 'Email\tPassword\t2FA',
      `c@example.com|x|${K16}`,
      'd@example.com|no key here',
    ].join('\r\n');
    const r = parseBulk(text);
    expect(r.items.map((i) => [i.label, i.account.secret])).toEqual([['a@example.com', K32], ['b@example.com', K16]]);
    expect(r).toMatchObject({ skipped: 3, duplicates: 1, extra: 0 });
    expect(r.bad).toEqual([{ line: 8, label: 'd@example.com', reason: 'No 2FA key in this line' }]);
  });

  it('keeps otpauth settings and caps very long lists', () => {
    const r = parseBulk(`otpauth://totp/Shop:me?secret=${K16}&digits=8&period=60&issuer=Shop`);
    expect(r.items[0]).toMatchObject({ label: 'Shop · me', account: { digits: 8, period: 60 } });
    const many = Array.from({ length: 503 }, (_, i) => `u${i}@example.com|${base32Encode(Uint8Array.of(i >> 8, i & 255, 7, 9, 11, 13, 17, 19, 23, 29))}`).join('\n');
    expect(parseBulk(many)).toMatchObject({ extra: 3 });
    expect(parseBulk(many).items).toHaveLength(500);
  });
});
