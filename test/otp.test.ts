import { describe, expect, it } from 'vitest';
import { base32Decode, base32Encode, buildOtpauth, decodeMigration, hotp, parseOtpauth, totp } from '../src/lib/otp';

const enc = (s: string) => base32Encode(new TextEncoder().encode(s));
const k1 = enc('12345678901234567890');
const k256 = enc('12345678901234567890123456789012');
const k512 = enc('1234567890123456789012345678901234567890123456789012345678901234');

describe('RFC 4226 HOTP', () => {
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  it.each(expected.map((c, i) => [i, c]))('counter %i -> %s', async (i, code) => {
    expect(await hotp(k1, i as number)).toBe(code);
  });
});

describe('RFC 6238 TOTP (8 digits)', () => {
  const vectors: [number, string, string, string][] = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1234567890, '89005924', '91819424', '93441116'],
    [2000000000, '69279037', '90698825', '38618901'],
    [20000000000, '65353130', '77737706', '47863826'],
  ];
  it.each(vectors)('t=%i', async (t, sha1, sha256, sha512) => {
    expect((await totp(k1, { time: t * 1000, digits: 8 })).code).toBe(sha1);
    expect((await totp(k256, { time: t * 1000, digits: 8, algorithm: 'SHA256' })).code).toBe(sha256);
    expect((await totp(k512, { time: t * 1000, digits: 8, algorithm: 'SHA512' })).code).toBe(sha512);
  });
});

describe('Base32 and otpauth', () => {
  it('decodes keys with spaces, dashes and lowercase', () => {
    expect([...base32Decode('jbsw y3dp-ehpk 3pxp')]).toEqual([72, 101, 108, 108, 111, 33, 0xde, 0xad, 0xbe, 0xef]);
  });
  it('parses and rebuilds otpauth links', () => {
    const p = parseOtpauth('otpauth://totp/GitHub:alice%40x.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6');
    expect(p).toMatchObject({ issuer: 'GitHub', account: 'alice@x.com', secret: 'JBSWY3DPEHPK3PXP', type: 'totp' });
    expect(parseOtpauth(buildOtpauth(p)).secret).toBe(p.secret);
  });
  it('decodes Google Authenticator export payloads', () => {
    const te = new TextEncoder();
    const sec = te.encode('Hello!');
    const inner = [0x0a, sec.length, ...sec, 0x12, 3, ...te.encode('acc'), 0x1a, 3, ...te.encode('Iss'), 0x20, 1, 0x28, 1, 0x30, 2];
    const payload = [0x0a, inner.length, ...inner, 0x10, 1];
    const b64 = btoa(String.fromCharCode(...payload));
    const [m] = decodeMigration('otpauth-migration://offline?data=' + encodeURIComponent(b64));
    expect(m).toMatchObject({ secret: base32Encode(sec), issuer: 'Iss', account: 'acc', type: 'totp', digits: 6 });
  });
});

describe('otpauth links are checked, not guessed', () => {
  const S = 'JBSWY3DPEHPK3PXP';
  it('reads labels with raw spaces or a stray %', () => {
    expect(parseOtpauth(`otpauth://totp/ACME Co:john@example.com?secret=${S}&issuer=ACME Co`)).toMatchObject({ issuer: 'ACME Co', account: 'john@example.com' });
    expect(parseOtpauth(`otpauth://totp/50% Off:me?secret=${S}`)).toMatchObject({ issuer: '50% Off', account: 'me' });
  });
  it('accepts the usual values', () => {
    expect(parseOtpauth(`otpauth://totp/x?secret=${S}&digits=8&period=60&algorithm=SHA256`)).toMatchObject({ digits: 8, period: 60, algorithm: 'SHA256' });
    expect(parseOtpauth(`otpauth://hotp/x?secret=${S}&counter=1099511627776`)).toMatchObject({ type: 'hotp', counter: 2 ** 40 });
    expect(parseOtpauth(`otpauth://totp/x?secret=${S}&digits=&period=`)).toMatchObject({ digits: 6, period: 30 });
    expect(parseOtpauth(`otpauth:totp/x?secret=${S}&period=15`)).toMatchObject({ type: 'totp', period: 15 });
  });
  it.each([
    ['a Steam link', `otpauth://steam/Steam:me?secret=${S}`, /Steam/],
    ['an unknown type', `otpauth://motp/x?secret=${S}`, /not a standard/],
    ['digits=-1', `otpauth://totp/x?secret=${S}&digits=-1`, /digits/],
    ['digits=5', `otpauth://totp/x?secret=${S}&digits=5`, /digits/],
    ['period=-30', `otpauth://totp/x?secret=${S}&period=-30`, /time step/],
    ['period=1.5', `otpauth://totp/x?secret=${S}&period=1.5`, /time step/],
    ['counter=1.5', `otpauth://hotp/x?secret=${S}&counter=1.5`, /counter/],
    ['a 3-letter secret', 'otpauth://totp/x?secret=ABC', /not valid/],
    ['algorithm=MD5', `otpauth://totp/x?secret=${S}&algorithm=MD5`, /algorithm/],
  ])('refuses %s', (_, uri, msg) => expect(() => parseOtpauth(uri)).toThrow(msg));
});

describe('Google Authenticator export links that are damaged', () => {
  const te = new TextEncoder();
  const acct = (secret: number[], name: string) => {
    const inner = [...(secret.length ? [0x0a, secret.length, ...secret] : []), 0x12, name.length, ...te.encode(name), 0x1a, 3, ...te.encode('Iss'), 0x20, 1, 0x28, 1, 0x30, 2];
    return [0x0a, inner.length, ...inner];
  };
  const link = (bytes: number[]) => 'otpauth-migration://offline?data=' + encodeURIComponent(btoa(String.fromCharCode(...bytes)));
  const twenty = (seed: number) => Array.from({ length: 20 }, (_, i) => (i * 31 + seed) & 255);
  const full = [...acct(twenty(1), 'one'), ...acct(twenty(2), 'two'), 0x10, 1];
  it('reads the complete link', () => expect(decodeMigration(link(full))).toHaveLength(2));
  it('refuses a link cut inside an account instead of giving a shortened key', () => {
    for (const cut of [10, 15, 20, 30]) expect(() => decodeMigration(link(full.slice(0, full.length - cut))), String(cut)).toThrow(/Corrupt/);
  });
  it('refuses an account with no secret key', () => {
    expect(() => decodeMigration(link([...acct([], 'nokey'), 0x10, 1]))).toThrow(/no secret/);
  });
});
