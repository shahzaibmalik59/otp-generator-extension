// extract.ts: find the 2FA secret key, and a readable account name, in whatever people paste.
// Handles spreadsheet rows and account lists ("1  name@x.com  pass  abcd efgh …", email|pass|KEY,
// uid:pass:KEY:mail, KEY----label), otpauth:// and Google Authenticator export links, and keys with
// spaces, dashes, lowercase, padding or invisible characters. Blank, number-only and header lines are
// recognised so a list can be pasted exactly as it is.
import { decodeMigration, parseOtpauth, type OtpAccount } from './otp';

export const KEY_ERR = 'That doesn’t look like a 2FA key. Keys use the letters A–Z and digits 2–7.';
const NO_KEY = 'No 2FA key in this line';
const BAD_CHARS = 'The key has 0, 1, 8 or 9 in it. 2FA keys only use A–Z and 2–7 (check O/0, I/1 and B/8).';

export interface LineResult {
  status: 'ok' | 'skip' | 'bad';
  accounts: OtpAccount[];
  /** Email, username or other name found next to the key ('' when the line is only a key). */
  label: string;
  /** 'text' keys use the tool's own digits/period settings; links carry their own. */
  source?: 'text' | 'otpauth' | 'migration';
  reason?: string;
}

const B32 = /^[A-Z2-7]+$/i;
const STRONG = new Set([16, 32]); // 80- and 160-bit keys: by far the most common
const GOOD = new Set([20, 24, 26, 40, 52, 64]);
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}/i;
// Field separators: tab | ; , : and runs of 2+ spaces or dashes ("email----pass----KEY", spreadsheet columns).
const SEP = /\t|\||;|,|:|\s{2,}|\s*-{2,}\s*|\s+[-–—]\s+/;
const INDEX = /^(?:#|no\.?\s*)?\(?\d{1,5}[.):\]-]?$/i;
const LEAD_INDEX = /^(?:#|no\.?\s*)?\(?\d{1,5}[.):\]-]?\s+(?=\S)/i;
const HEADER = /^(?:#|no\.?|s\.?no\.?|sr\.?(?:no\.?)?|sl\.?(?:no\.?)?|serial|id|uid|user(?:name)?|login|e-?mail|g-?mail|mail|pass(?:word)?|pwd|pw|2fa|key|secret|code|otp|totp|seed|token|account|acc|name|label|recovery|mailpass(?:word)?|passmail|cookies?|backup|codes?|phone|number|date|status|notes?)$/i;
const GROUP = /^[A-Z2-7]{4}$/i;
const GROUPED = /^(?:[A-Z2-7]{4}[\s-]+){3,}[A-Z2-7]{1,4}=*$/i; // at least 4 groups: "Mail pass 2FA" is not a key

const isHeader = (f: string) => f.split(/\s+/).every((w) => HEADER.test(w));
const strip = (s: string) => s.replace(/=+$/, '');

/** Remove zero-width characters, odd spaces and full-width letters that sneak in from apps, PDFs and chats. */
export const tidy = (s: unknown) => String(s ?? '')
  .replace(/[​-‍⁠﻿­]/g, '')
  .replace(/[   -   　]/g, ' ')
  .replace(/[！-～]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
  .trim();

interface Cand { key: string; base: number; raw: string; fi: number }

/** How key-like a Base32 string is. Random keys are one case, usually contain 2–7 and have standard lengths. */
function rate(key: string, raw: string, grouped: boolean): number {
  const n = key.length;
  let s = grouped ? 4 : 0;
  s += STRONG.has(n) ? 3 : GOOD.has(n) ? 2 : n % 8 === 0 ? 1 : 0;
  s += /[2-7]/.test(key) ? 2 : -2;
  const letters = raw.replace(/[^A-Za-z]/g, '');
  s += letters === letters.toUpperCase() || letters === letters.toLowerCase() ? 1 : -3;
  return s;
}

/** Every key-like piece of one field: the whole field, groups of four ("abcd efgh …") and long single words. */
function candidates(field: string, fi: number, out: Cand[], bonus: number) {
  const add = (key: string, raw: string, grouped: boolean) => {
    const k = key.toUpperCase();
    if (!out.some((c) => c.key === k)) out.push({ key: k, base: rate(k, raw, grouped) + bonus, raw, fi });
  };
  const compact = strip(field.replace(/[\s-]+/g, ''));
  if (compact.length >= 16 && B32.test(compact)) add(compact, field, GROUPED.test(field));
  const toks = field.split(/\s+/);
  if (toks.length < 2 || GROUPED.test(field)) return; // the field is exactly a key
  // The field mixes words and key groups ("name@x.com pass abcd efgh …"). Keys are one case throughout,
  // so a change of case ends a run; a 4-letter password of the same case may still join it at the front.
  const caseOf = (t: string) => (/[a-z]/.test(t) ? (/[A-Z]/.test(t) ? 'M' : 'L') : /[A-Z]/.test(t) ? 'U' : 'N');
  const len = (r: string[]) => strip(r.join('')).length;
  const trim = (r: string[], ok: (n: number) => boolean) => [0, 1, 2].map((d) => r.slice(d)).find((x) => x.length >= 4 && ok(len(x)));
  for (let i = 0; i < toks.length;) {
    if (!GROUP.test(toks[i]) || caseOf(toks[i]) === 'M') { i++; continue; }
    let j = i, cs = 'N';
    for (; j < toks.length && GROUP.test(toks[j]); j++) {
      const c = caseOf(toks[j]);
      if (c === 'M' || (c !== 'N' && cs !== 'N' && c !== cs)) break;
      if (c !== 'N') cs = c;
    }
    let run = toks.slice(i, j);
    if (j < toks.length && /^[A-Z2-7]{1,3}=*$/i.test(toks[j]) && GOOD.has(len([...run, toks[j]]))) run = [...run, toks[j]]; // 26-char keys end in 2
    if (run.length >= 4) {
      run = trim(run, (n) => STRONG.has(n)) ?? trim(run, (n) => GOOD.has(n)) ?? run;
      add(strip(run.join('')), run.join(' '), true);
    }
    i = Math.max(j, i + 1);
  }
  for (const t of toks) {
    const c = strip(t.replace(/-/g, ''));
    if (c.length >= 16 && B32.test(c)) add(c, t, GROUPED.test(t));
  }
}

function pickLabel(fields: string[], keyRaw: string): string {
  const rest = fields
    .map((f) => (keyRaw && f.includes(keyRaw) ? f.replace(keyRaw, ' ') : f).replace(/\s+/g, ' ').trim())
    .filter(Boolean);
  const email = rest.join(' ').match(EMAIL);
  if (email) return email[0];
  const spaced = fields.length === 1; // words separated by single spaces: a name can't contain spaces here
  for (let f of rest) {
    f = f.replace(LEAD_INDEX, '');
    if (spaced) f = f.split(' ').find((w) => !INDEX.test(w) && !isHeader(w)) ?? '';
    if (!f || INDEX.test(f) || isHeader(f) || /^(?:https?|\/\/)/i.test(f)) continue;
    return f.length > 48 ? f.slice(0, 47) + '…' : f;
  }
  return '';
}

const textAccount = (secret: string, label: string): LineResult => ({
  status: 'ok', label, source: 'text',
  accounts: [{ type: 'totp', issuer: '', account: label, secret, digits: 6, period: 30, algorithm: 'SHA1', counter: 0 }],
});

/**
 * Read one line (or one pasted value). `single` is for a field where the whole value is meant to be a key,
 * so short keys (8+ characters) are accepted and anything unusable is reported rather than skipped.
 */
export function parseLine(input: unknown, { single = false } = {}): LineResult {
  let line = tidy(input);
  // A value typed or pasted on its own may end with a full stop or come wrapped in quotes or brackets.
  if (single) {
    line = line.replace(/[.,;!?]+$/, '').trim();
    const wrapped = line.match(/^["'“‘(<[]+([\s\S]*?)["'”’)>\]]+$/);
    if (wrapped) line = wrapped[1].trim();
  }
  const none = (status: 'skip' | 'bad', label = '', reason?: string): LineResult => ({ status, accounts: [], label, reason });
  if (!line) return none(single ? 'bad' : 'skip', '', KEY_ERR);
  if (!/[A-Z]/i.test(line)) return single ? none('bad', '', KEY_ERR) : none('skip'); // "3", "4.", "----", a phone number

  // Links carry their own settings. A line that is only a link (always so for a scanned QR code) is read whole, because
  // some sites put raw spaces in it ("otpauth://totp/ACME Co:me?…"); a link inside other text ends at the first space.
  const onlyLink = (re: RegExp) => re.test(line) && !/[\t|]/.test(line);
  const asLink = (s: string) => s.replace(/&amp;/gi, '&').replace(/[.,;!?)"'”’>\]]+$/, '');
  const mig = onlyLink(/^otpauth-migration:/i) ? line : line.match(/otpauth-migration:\/\/\S+/i)?.[0];
  if (mig) {
    try {
      const accounts = decodeMigration(asLink(mig));
      if (accounts.length) return { status: 'ok', accounts, label: '', source: 'migration' };
    } catch { /* reported below */ }
    return none('bad', '', 'This Google Authenticator export link is incomplete or damaged');
  }
  const uri = onlyLink(/^otpauth:/i) ? line : line.match(/otpauth:(?:\/\/)?\S+/i)?.[0];
  if (uri) {
    let reason = 'This otpauth:// link has no valid secret key';
    try {
      const a = parseOtpauth(asLink(uri));
      if (B32.test(a.secret)) return { status: 'ok', accounts: [a], label: [a.issuer, a.account].filter(Boolean).join(' · '), source: 'otpauth' };
    } catch (e) {
      // Our own messages explain the problem (unsupported digits, a Steam link…); a broken URL gets the general one.
      if (!(e instanceof TypeError) && e instanceof Error && e.message) reason = e.message.replace(/\.$/, '');
    }
    return none('bad', '', reason);
  }

  // The whole value is a key ("JBSW Y3DP EHPK 3PXP", "jbswy3dpehpk3pxp====", "JBSW-Y3DP-…").
  // Words separated by spaces are only joined when they are groups of four, so "Key JBSW…" keeps "Key" out.
  const whole = strip(line.replace(/[\s-]+/g, ''));
  const oneCase = (s: string) => { const l = s.replace(/[^A-Za-z]/g, ''); return l === l.toUpperCase() || l === l.toLowerCase(); };
  const hasDigit = /[2-7]/.test(whole);
  // In a key field, a value of letters only ("password", "hello world") is only taken for a key when it has a usual
  // key length; real keys almost always contain a digit 2–7.
  const usualLength = (n: number) => STRONG.has(n) || GOOD.has(n) || (n >= 16 && n % 8 === 0);
  const wholeOk = B32.test(whole) && (single
    ? whole.length >= 8 && (hasDigit || (oneCase(whole) && usualLength(whole.length)))
    : whole.length >= 16 || (whole.length >= 8 && hasDigit && oneCase(whole)));
  if (wholeOk && (!/\s/.test(line) || GROUPED.test(line))) return textAccount(whole.toUpperCase(), '');
  // A key broken by a stray space ("JBSWY3DPEHPK3PXP KNNR5QW27E"): every word is key text, the shorter pieces contain a
  // digit like key text does, and together they make a usual key length.
  if (single && wholeOk && (STRONG.has(whole.length) || GOOD.has(whole.length)) && oneCase(whole)) {
    const words = line.split(/\s+/).sort((a, b) => b.length - a.length);
    if (words.every((w) => /^[A-Z2-7]+=*$/i.test(w)) && words.slice(1).every((w) => /[2-7]/.test(w))) return textAccount(whole.toUpperCase(), '');
  }

  // A line with other things in it: score every key-like piece and keep the most key-like one.
  // Separators are kept so "Password: xyz" (a name and its value) can be told apart from "user|pass|KEY".
  const fields: string[] = [], after: string[] = [];
  let sep = '';
  line.split(new RegExp(`(${SEP.source})`)).forEach((part, i) => {
    if (i % 2) { sep = part; return; }
    const f = part.trim();
    if (f) { fields.push(f); after.push(sep); }
  });
  const cands: Cand[] = [];
  const param = line.match(/[?&]secret=([A-Z2-7]+)/i);
  if (param) cands.push({ key: param[1].toUpperCase(), base: 10, raw: param[0], fi: -1 });
  fields.forEach((f, fi) => {
    const prev = fields[fi - 1] ?? '';
    const named = after[fi].trim() === ':' && isHeader(prev); // "2FA: value", "Password: value"
    const bonus = !named ? 0 : /^(?:2fa|key|secret|otp|totp|seed|token)/i.test(prev) ? 3 : /^(?:pass|pwd|pw)/i.test(prev) ? -5 : 0;
    candidates(f, fi, cands, bonus);
  });
  const pos = (c: Cand) => ((c.fi + 1) / (fields.length + 1)) * 0.5; // later columns win ties: the key is usually last
  const best = cands.filter((c) => c.base >= 2).sort((a, b) => b.base + pos(b) - (a.base + pos(a)))[0];
  if (best) {
    const issuer = param && line.match(/[?&]issuer=([^&\s]+)/i);
    let label = pickLabel(fields, best.raw);
    if (issuer) try { label = decodeURIComponent(issuer[1]); } catch { /* keep label */ }
    return textAccount(best.key, label);
  }
  if (single && wholeOk) return textAccount(whole.toUpperCase(), ''); // a key typed in odd groups ("JBS WY3 DPE …")

  // No key. Ignore titles, notes and header rows; report lines that look like account data.
  const label = pickLabel(fields, '');
  const words = fields.flatMap((f) => f.split(/\s+/));
  if (words.every((w) => HEADER.test(w) || INDEX.test(w) || !/[A-Z0-9]/i.test(w))) return single ? none('bad', '', KEY_ERR) : none('skip');
  const pieces = [...fields.map((f) => f.replace(/[\s-]+/g, '')), ...words];
  const typo = pieces.some((p) => {
    const c = strip(p), letters = c.replace(/[^A-Za-z]/g, '');
    return c.length >= 16 && /^[A-Z0-9]+$/i.test(c) && /[0189]/.test(c) && /[A-Z]/i.test(c)
      && (letters === letters.toUpperCase() || letters === letters.toLowerCase());
  });
  if (typo) return none('bad', label, BAD_CHARS);
  if (single) return none('bad', label, KEY_ERR);
  if (EMAIL.test(line) || fields.length >= 2) return none('bad', label, NO_KEY);
  return none('skip');
}

export interface BulkItem { line: number; label: string; account: OtpAccount }
export interface BadLine { line: number; label: string; reason: string }
export interface BulkResult { items: BulkItem[]; bad: BadLine[]; skipped: number; duplicates: number; extra: number }

/** Read a pasted list: one account per line (an export link may hold many). Duplicate keys are listed once. */
export function parseBulk(text: unknown, max = 500): BulkResult {
  const res: BulkResult = { items: [], bad: [], skipped: 0, duplicates: 0, extra: 0 };
  const seen = new Set<string>();
  String(text ?? '').split(/\r\n|\r|\n/).forEach((raw, i) => {
    const r = parseLine(raw);
    if (r.status === 'skip') { if (raw.trim()) res.skipped++; return; }
    if (r.status === 'bad') { res.bad.push({ line: i + 1, label: r.label, reason: r.reason ?? NO_KEY }); return; }
    for (const a of r.accounts) {
      const id = [a.type, a.secret, a.digits, a.period, a.algorithm, a.counter].join('|');
      if (seen.has(id)) { res.duplicates++; continue; }
      seen.add(id);
      if (res.items.length >= max) { res.extra++; continue; }
      res.items.push({ line: i + 1, label: [a.issuer, a.account].filter(Boolean).join(' · ') || r.label, account: a });
    }
  });
  return res;
}
