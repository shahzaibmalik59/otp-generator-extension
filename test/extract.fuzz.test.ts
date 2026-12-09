// Randomised check of the line parser: thousands of made-up account rows in the formats people paste
// (index, email/user/uid, password, key in any style, many separators). Deterministic seed, so failures repeat.
import { describe, expect, it } from 'vitest';
import { parseLine } from '../src/lib/extract';
import { base32Encode } from '../src/lib/otp';

let seed = 20261112;
const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x80000000);
const pick = <T,>(a: T[]) => a[Math.floor(rnd() * a.length)];
const str = (chars: string, n: number) => Array.from({ length: n }, () => pick([...chars])).join('');
const LOWER = 'abcdefghijklmnopqrstuvwxyz', UPPER = LOWER.toUpperCase(), DIGITS = '0123456789';

const key = () => {
  const bytes = pick([10, 10, 20, 20, 20, 32]);
  const k = base32Encode(Uint8Array.from({ length: bytes }, () => Math.floor(rnd() * 256)));
  const styled = pick([k, k.toLowerCase()]);
  const grouped = (s: string, j: string) => s.match(/.{1,4}/g)!.join(j);
  return { secret: k, text: pick([styled, styled, grouped(styled, ' '), grouped(styled, ' '), grouped(styled, '-')]) };
};
const email = () => `${str(LOWER, 4 + Math.floor(rnd() * 8))}${pick(['', '.', '_'])}${str(LOWER + DIGITS, 2 + Math.floor(rnd() * 6))}@${pick(['example.com', 'example.org', 'example.net', 'mail.example.com'])}`;
const user = () => `${str(LOWER, 4 + Math.floor(rnd() * 6))}${pick(['', '_', '.'])}${str(DIGITS, Math.floor(rnd() * 4))}`;
const uid = () => '1000' + str(DIGITS, 11);
const password = () => pick([
  () => `${pick(['rakib', 'nasim', 'Ali', 'sara', 'Admin', 'hello'])}${str(DIGITS, 2 + Math.floor(rnd() * 4))}${pick(['', '@', '??', '!', '#'])}`,
  () => str(LOWER + UPPER + DIGITS + '!@#$%&*?', 8 + Math.floor(rnd() * 8)),
  () => `${str(DIGITS, 8)}${pick(['Ka@', 'Xy!', 'Ab#'])}`,
  () => `${pick(['john', 'rakib', 'mukta'])} ${pick(['smith', 'hasan', 'khan'])}${pick(['??', '1', '@9'])}`,
])();

type Row = { line: string; secret: string; sep: string };
function row(): Row {
  const k = key();
  const sep = pick(['\t', '|', ':', ';', ',', '   ', '----', ' | ']);
  const shapes: string[][] = [
    [String(1 + Math.floor(rnd() * 99)), email(), password(), k.text],
    [email(), password(), k.text],
    [user(), password(), k.text],
    [uid(), password(), k.text, email(), password()],
    [k.text, email()],
    [email(), k.text],
  ];
  let parts = pick(shapes);
  // ":" and "," can't separate fields that contain them; a password with spaces needs a real separator.
  if (sep === ':' || sep === ',') parts = parts.map((p) => p.replace(/[:,]/g, ''));
  return { line: parts.join(sep), secret: k.secret, sep };
}

describe('parseLine fuzz', () => {
  it('finds the right key in 3,000 random rows', () => {
    const rows = Array.from({ length: 3000 }, row);
    const wrong = rows.filter((r) => {
      const p = parseLine(r.line);
      return p.status !== 'ok' || p.accounts[0].secret !== r.secret;
    });
    expect(wrong.map((r) => `${JSON.stringify(r.line)} -> ${JSON.stringify(parseLine(r.line))}`).slice(0, 8)).toEqual([]);
  });

  it('keeps the email as the label when there is one', () => {
    const rows = Array.from({ length: 1000 }, row).filter((r) => /[a-z0-9._]+@[a-z]+\.[a-z.]+/.test(r.line));
    const bad = rows.filter((r) => !/@/.test(parseLine(r.line).label));
    expect(bad.map((r) => `${JSON.stringify(r.line)} -> ${parseLine(r.line).label}`).slice(0, 5)).toEqual([]);
  });

  it('skips number-only and heading lines, whatever the separators', () => {
    const junk = Array.from({ length: 500 }, () => pick([
      () => String(Math.floor(rnd() * 1000)),
      () => `${Math.floor(rnd() * 99)}.`,
      () => pick(['Email', 'EMAIL', 'Mail', 'UID']) + pick(['\t', '|', ' ', ':']) + pick(['Password', 'PASS', 'pass']) + pick(['\t', '|', ' ']) + pick(['2FA', '2fa key', 'Secret', 'Key', 'CODE']),
      () => '-'.repeat(3 + Math.floor(rnd() * 20)),
      () => '',
    ])());
    expect(junk.filter((l) => parseLine(l).status !== 'skip')).toEqual([]);
  });
});
