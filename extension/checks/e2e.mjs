// End-to-end test of the OTP Generator extension in a Chromium browser (Microsoft Edge on this PC).
// Usage: CHROMIUM_PATH=... node extension/checks/e2e.mjs <path to dist-extension/chrome-test> <path to qrcode-generator module dir> <outDir for screenshots>
// Expected codes are computed independently here with node:crypto (not with the extension's own code).
import { chromium } from 'playwright';
import { createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [extDir, qrModDir, out] = process.argv.slice(2).map((a) => resolve(a)); // absolute: Chromium and createRequire need it
const qrcode = createRequire(join(qrModDir, 'package.json'))('qrcode-generator');

// ---- independent TOTP / HOTP ----
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32 = (s) => { let bits = '', out = []; for (const c of s.toUpperCase().replace(/[^A-Z2-7]/g, '')) bits += B32.indexOf(c).toString(2).padStart(5, '0'); for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); };
const hotp = (key, counter, digits = 6, algo = 'sha1') => { const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter)); const h = createHmac(algo, key).update(buf).digest(); const o = h[h.length - 1] & 15; const n = (h.readUInt32BE(o) & 0x7fffffff) % 10 ** digits; return String(n).padStart(digits, '0'); };
const totpSet = (secret, { digits = 6, period = 30, algo = 'sha1' } = {}) => { const k = b32(secret), t = Math.floor(Date.now() / 1000 / period); return [t - 1, t, t + 1].map((s) => hotp(k, s, digits, algo)); };

// ---- test pages ----
const qrImg = (text, cell) => { const q = qrcode(0, 'M'); q.addData(text); q.make(); return q.createDataURL(cell, 4); };
const te = new TextEncoder();
const acct = (secretBytes, name, issuer) => { const inner = [0x0a, secretBytes.length, ...secretBytes, 0x12, name.length, ...te.encode(name), 0x1a, issuer.length, ...te.encode(issuer), 0x20, 1, 0x28, 1, 0x30, 2]; return [0x0a, inner.length, ...inner]; };
const migLink = (bytes) => 'otpauth-migration://offline?data=' + encodeURIComponent(Buffer.from(bytes).toString('base64'));
const s1 = [...te.encode('Hello!'), 0xde, 0xad, 0xbe, 0xef]; // = JBSWY3DPEHPK3PXP
const s2 = [...te.encode('2fa-test-key!!')];
const migration = migLink([...acct(s1, 'alice@example.com', 'GitHub'), ...acct(s2, 'bob', 'Discord'), 0x10, 1]);
const many = (n) => migLink([...Array.from({ length: n }, (_, i) => acct([...te.encode(`key-number-${String(i).padStart(3, '0')}`)], `user${i}`, `Issuer${String(i + 1).padStart(2, '0')}`)).flat(), 0x10, 1]);
const lorem = Array.from({ length: 60 }, (_, i) => `<p style="font:15px Georgia,serif">Paragraph ${i}: two-factor authentication adds a second step to your sign-in. ${'Keep your recovery codes in a safe place. '.repeat(3)}</p>`).join('');
const pages = {
  '/big.html': `<h1>Turn on two-factor authentication</h1><p>Scan this QR code with your authenticator app.</p><img src="${qrImg('otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example', 6)}">`,
  '/small.html': `<div style="height:40px"></div><p style="font:14px sans-serif">Settings › Security › 2FA</p><div style="display:flex;justify-content:flex-end;padding:0 40px"><img style="width:110px;height:110px" src="${qrImg('otpauth://totp/Bank:me?secret=KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ&issuer=Bank&digits=8&period=60&algorithm=SHA256', 3)}"></div>`,
  '/migration.html': `<p>Transfer accounts</p><img src="${qrImg(migration, 5)}">`,
  '/link.html': `<p>Download our app</p><img src="${qrImg('https://example.com/app', 6)}">`,
  '/noqr.html': `<h1>Just text</h1>${lorem}`,
  // An app-store link QR next to the 2FA QR: the 2FA one must be used (it was not found at all before).
  '/two.html': `<div style="display:flex;gap:40px;align-items:center"><img style="width:120px" src="${qrImg('https://apps.apple.com/app/google-authenticator/id388497605', 4)}"><img style="width:250px" src="${qrImg('otpauth://totp/TwoA:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=TwoA', 5)}"></div>`,
  // A QR whose link has raw spaces (some sites make these).
  '/spaces.html': `<img src="${qrImg('otpauth://totp/ACME Co:john@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME Co', 5)}">`,
};
const PORT = 4567;
const server = createServer((req, res) => { const body = pages[req.url]; res.writeHead(body ? 200 : 404, { 'content-type': 'text/html; charset=utf-8' }); res.end(`<!doctype html><html><body style="margin:0;padding:20px;font-family:sans-serif;background:#fff">${body ?? 'not found'}</body></html>`); });
await new Promise((r) => server.listen(PORT, r));
const BASE = `http://localhost:${PORT}`;

// ---- browser ----
const userDir = mkdtempSync(join(tmpdir(), 'otpext-'));
const ctx = await chromium.launchPersistentContext(userDir, {
  executablePath: process.env.CHROMIUM_PATH, headless: true, viewport: null, // windows keep their real size; popup tabs are sized below
  // A large virtual screen, so test windows really are 1366×800 (headless otherwise caps them at 800×600).
  args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, '--screen-info={0,0 3840x2160}'],
});
let [sw] = ctx.serviceWorkers();
if (!sw) sw = await ctx.waitForEvent('serviceworker');
const id = new URL(sw.url()).host;
const POPUP = `chrome-extension://${id}/popup.html`;

let pass = 0, fail = 0;
const check = (name, ok, extra = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${extra ? ' — ' + extra : ''}`); };
const errors = [];

async function openPopup(query = '') {
  const p = await ctx.newPage();
  p.on('pageerror', (e) => errors.push(e.message));
  p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  await p.setViewportSize({ width: 380, height: 600 });
  await p.goto(POPUP + query);
  await p.waitForSelector('#tab-scan');
  await p.evaluate(() => { window.__copied = null; navigator.clipboard.writeText = async (t) => { window.__copied = t; }; });
  return p;
}
const keyTab = async (p) => { if (!(await p.isVisible('#key'))) await p.click('#tab-key'); };
const codes = (p) => p.$$eval('#list .code', (els) => els.map((e) => e.dataset.code || ''));
const whos = (p) => p.$$eval('#list .who', (els) => els.map((e) => e.textContent));
const clear = async (p) => { if (await p.isVisible('#clear')) { await p.click('#clear'); await p.evaluate(() => { document.getElementById('msg-list').textContent = ''; }); } };
const add = async (p, text) => { await keyTab(p); await p.fill('#key', text); await p.press('#key', 'Enter'); await p.waitForTimeout(150); };
const paste = (p, text, target = '#key') => p.evaluate(([t, sel]) => {
  const dt = new DataTransfer(); dt.setData('text/plain', t);
  (document.querySelector(sel) ?? document).dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
}, [text, target]);
const msg = (p, which) => p.evaluate((w) => { const m = document.getElementById(`msg-${w}`); return { text: m.textContent, err: m.classList.contains('err') }; }, which);

// 1. Plain key typed + Enter
let p = await openPopup();
await clear(p);
await add(p, 'jbsw y3dp ehpk 3pxp');
await p.waitForSelector('#list .code[data-code]');
let c = await codes(p);
check('plain key gives the right 6-digit code', c.length === 1 && totpSet('JBSWY3DPEHPK3PXP').includes(c[0]), JSON.stringify(c));
check('a key without a name is labelled "Key ending in …"', (await whos(p))[0]?.includes('Key') && (await whos(p))[0]?.includes('ending in 3PXP'), (await whos(p))[0]);

// 2. Copy button
await p.click('#list .copy');
const clip = await p.evaluate(() => window.__copied);
check('copy button copies the code (without spaces)', clip === c[0], String(clip));

// 3. otpauth link with 8 digits / 60 s / SHA256; 8 digits stay on one line
await clear(p);
await add(p, 'otpauth://totp/Bank:me?secret=KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ&issuer=Bank&digits=8&period=60&algorithm=SHA256');
await p.waitForSelector('#list .code[data-code]');
c = await codes(p);
check('otpauth link keeps 8 digits / 60 s / SHA256', totpSet('KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ', { digits: 8, period: 60, algo: 'sha256' }).includes(c[0]), c[0]);
check('issuer and account shown', (await whos(p))[0].includes('Bank') && (await whos(p))[0].includes('me'));
const codeH = await p.$eval('#list .code', (e) => e.getBoundingClientRect().height);
check('an 8-digit code stays on one line', codeH < 40, `${codeH}px`);

// 4. Invalid key, and ordinary words are not taken for a key
await add(p, 'hello world 0189');
let m = await msg(p, 'key');
check('invalid key shows an error under the key field', m.err && /2FA key|0, 1, 8 or 9/.test(m.text), m.text);
check('the key field is marked invalid', await p.getAttribute('#key', 'aria-invalid') === 'true');
await add(p, 'password');
check('an ordinary word is not taken for a key', (await msg(p, 'key')).err && (await codes(p)).length === 1);

// 5. Codes survive closing the popup (storage.session)
await p.close();
p = await openPopup();
await p.waitForSelector('#list .code[data-code]');
check('codes survive reopening the popup', (await codes(p)).length === 1);

// 6. Clear all, then Undo
await p.click('#clear');
check('Clear all removes codes', (await codes(p)).length === 0);
check('Undo is offered and focused', await p.evaluate(() => document.activeElement?.textContent === 'Undo'));
await p.click('#msg-list button');
check('Undo brings the codes back', (await codes(p)).length === 1);
await clear(p);

// 7. Paste a key, then press "Get code" by habit: no false error
await keyTab(p);
await paste(p, 'JBSWY3DPEHPK3PXP');
await p.waitForTimeout(150);
await p.click('#go');
m = await msg(p, 'key');
check('pasting a key adds it; "Get code" afterwards shows no error', (await codes(p)).length === 1 && !m.err, JSON.stringify(m));
await clear(p);
await p.click('#go');
check('"Get code" with nothing typed explains what to do', (await msg(p, 'key')).text.includes('Paste your 2FA secret key'));

// 8. Two account rows pasted at once: one card each, each with its own name and code
await paste(p, 'a@example.com|pw1|JBSWY3DPEHPK3PXP\nb@example.com|pw2|KRSXG5CTMVRXEZLU');
await p.waitForTimeout(200);
const w8 = await whos(p), c8 = await codes(p);
const ia = w8.findIndex((w) => w.includes('a@example.com')), ib = w8.findIndex((w) => w.includes('b@example.com'));
check('pasting two account rows gives two correct cards', c8.length === 2 && ia >= 0 && ib >= 0 && totpSet('JBSWY3DPEHPK3PXP').includes(c8[ia]) && totpSet('KRSXG5CTMVRXEZLU').includes(c8[ib]), JSON.stringify([w8, c8]));
await clear(p);

// 9. Settings: changing them updates the newest plain-key card, and the summary shows them
await add(p, 'JBSWY3DPEHPK3PXP');
await p.click('#adv summary');
await p.selectOption('#digits', '8');
await p.waitForTimeout(200);
c = await codes(p);
check('changing Digits updates the newest plain-key code', totpSet('JBSWY3DPEHPK3PXP', { digits: 8 }).includes(c[0]), c[0]);
check('non-default settings are shown on the summary line', (await p.textContent('#adv-state')).includes('8 digits'));
await p.selectOption('#digits', '6');
await clear(p);

// 10. A link with raw spaces; HOTP next code
await add(p, 'otpauth://totp/ACME Co:john@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME Co');
check('a link with raw spaces keeps the whole issuer', (await whos(p))[0]?.includes('ACME Co') && (await whos(p))[0]?.includes('john@example.com'), (await whos(p))[0]);
await clear(p);
await add(p, 'otpauth://hotp/Vault:me?secret=JBSWY3DPEHPK3PXP&counter=5');
const k1 = b32('JBSWY3DPEHPK3PXP');
const h0 = (await codes(p))[0];
await p.click('#list [data-role="next"]');
await p.waitForTimeout(200);
const h1 = (await codes(p))[0];
check('HOTP shows the counter code and "Next" advances it', h0 === hotp(k1, 5) && h1 === hotp(k1, 6), `${h0} → ${h1}`);
await clear(p);

// 11. Export link: two accounts; one with 210 accounts keeps 200 and says so; a damaged one is refused
await add(p, migration);
check('export link adds both accounts', (await codes(p)).length === 2);
await clear(p);
await add(p, many(210));
const kept = (await codes(p)).length;
m = await msg(p, 'list');
check('an export with more accounts than fit says how many were left out', kept === 200 && /10 accounts/.test(m.text), `${kept} | ${m.text}`);
await clear(p);
await add(p, migration.slice(0, -12));
check('a damaged (cut short) export link is refused', (await codes(p)).length === 0 && (await msg(p, 'key')).err, (await msg(p, 'key')).text);

// 12. Remove one card, then Undo
await add(p, migration);
const before = (await codes(p)).length;
await p.click('#list .rm');
const afterRm = (await codes(p)).length;
await p.click('#msg-list button');
check('the × removes one card and Undo restores it', before === 2 && afterRm === 1 && (await codes(p)).length === 2, `${before} → ${afterRm} → ${(await codes(p)).length}`);
await clear(p);

// 13. Tabs work with the arrow keys (one tab stop)
await p.focus('#tab-key');
await p.keyboard.press('ArrowLeft');
const tabState = await p.evaluate(() => ({ sel: document.querySelector('[aria-selected="true"]').id, focus: document.activeElement.id, idx: [...document.querySelectorAll('[role="tab"]')].map((t) => t.tabIndex) }));
check('arrow keys move between the tabs (roving tabindex)', tabState.sel === 'tab-scan' && tabState.focus === 'tab-scan' && tabState.idx.join() === '0,-1', JSON.stringify(tabState));

// 14. A long QR text with no spaces does not widen the popup
await p.evaluate(() => { const m = document.getElementById('msg-scan'); m.className = 'msg err'; m.textContent = 'That QR code is not a 2FA code. It contains: ' + '0x'.padEnd(70, 'f'); });
check('a long unbroken message does not cause sideways scroll', await p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
await p.close();

// 15–22. Scan QR on a real page (capture of another window's visible tab)
async function scanCase(path, expectFn, name, { clicks = 1 } = {}) {
  const pop = await openPopup();
  await clear(pop);
  const win = await pop.evaluate(async (url) => { const w = await chrome.windows.create({ url, width: 1366, height: 800, focused: false }); return w.id; }, BASE + path);
  await pop.waitForTimeout(1500);
  await pop.goto(`${POPUP}?win=${win}`);
  await pop.waitForSelector('#tab-scan');
  await pop.click('#tab-scan');
  // Count screenshots, and measure how long the popup's own thread is ever blocked during the scan.
  await pop.evaluate(() => {
    const orig = chrome.tabs.captureVisibleTab.bind(chrome.tabs);
    window.__shots = 0; chrome.tabs.captureVisibleTab = (...a) => { window.__shots++; return orig(...a); };
    window.__gap = 0; let last = performance.now();
    window.__timer = setInterval(() => { const n = performance.now(); window.__gap = Math.max(window.__gap, n - last); last = n; }, 50);
  });
  if (clicks === 1) await pop.click('#scan');
  else await pop.evaluate((n) => { for (let i = 0; i < n; i++) document.getElementById('scan').click(); }, clicks); // all while the first scan runs
  const t0 = Date.now();
  await pop.waitForFunction(() => document.querySelector('#scan')?.getAttribute('aria-busy') !== 'true', null, { timeout: 40000 });
  const ms = Date.now() - t0;
  const result = {
    msg: await pop.textContent('#msg-scan'), err: await pop.evaluate(() => document.getElementById('msg-scan').classList.contains('err')),
    codes: await codes(pop), who: await whos(pop), shots: await pop.evaluate(() => window.__shots), gap: Math.round(await pop.evaluate(() => window.__gap)), ms,
  };
  const ok = expectFn(result);
  check(name, ok, JSON.stringify(result).slice(0, 240));
  if (!ok) {
    const shot = await pop.evaluate((w) => chrome.tabs.captureVisibleTab(w, { format: 'png' }), win);
    writeFileSync(`${out}/capture-${path.slice(1, -5)}.png`, Buffer.from(shot.split(',')[1], 'base64'));
  }
  await clear(pop);
  await pop.evaluate((w) => chrome.windows.remove(w), win);
  await pop.close();
}
await scanCase('/big.html', (r) => r.codes.length === 1 && totpSet('JBSWY3DPEHPK3PXP').includes(r.codes[0]) && r.who[0].includes('Example'), 'scan: large QR on a page');
await scanCase('/small.html', (r) => r.codes.length === 1 && totpSet('KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ', { digits: 8, period: 60, algo: 'sha256' }).includes(r.codes[0]), 'scan: small 110px QR in a corner');
await scanCase('/migration.html', (r) => r.codes.length === 2 && r.who.join('|').includes('GitHub') && r.who.join('|').includes('Discord') && totpSet('JBSWY3DPEHPK3PXP').includes(r.codes[r.who.findIndex((w) => w.includes('GitHub'))]), 'scan: Google Authenticator export QR (2 accounts)');
await scanCase('/two.html', (r) => r.codes.length === 1 && r.who[0].includes('TwoA') && totpSet('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ').includes(r.codes[0]), 'scan: 2FA QR next to an app-store QR is found');
await scanCase('/spaces.html', (r) => r.codes.length === 1 && r.who[0].includes('ACME Co'), 'scan: QR link with raw spaces');
await scanCase('/link.html', (r) => r.codes.length === 0 && r.err && /not a 2FA code/.test(r.msg), 'scan: ordinary link QR is rejected clearly');
await scanCase('/noqr.html', (r) => r.codes.length === 0 && /No QR code found/.test(r.msg) && r.gap < 500, 'scan: text page without QR says so, popup never freezes (gap < 500 ms)');
await scanCase('/noqr.html', (r) => r.shots === 1, 'scan: clicking Scan 3 times starts only one scan', { clicks: 3 });

// 23. Pasting a QR image
p = await openPopup();
await clear(p);
const imgPage = await ctx.newPage();
await imgPage.setViewportSize({ width: 1000, height: 700 });
await imgPage.goto(BASE + '/big.html');
const shot = await imgPage.locator('img').screenshot();
await imgPage.close();
await p.evaluate(async (b64) => {
  const bytes = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
  const dt = new DataTransfer(); dt.items.add(new File([bytes], 'qr.png', { type: 'image/png' }));
  document.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt }));
}, shot.toString('base64'));
await p.waitForSelector('#list .code[data-code]', { timeout: 15000 }).catch(() => {});
c = await codes(p);
check('pasting a QR image (Ctrl+V) gives the code', c.length === 1 && totpSet('JBSWY3DPEHPK3PXP').includes(c[0]), JSON.stringify(c));
await p.evaluate(() => { const dt = new DataTransfer(); dt.items.add(new File(['hello'], 'notes.txt', { type: 'text/plain' })); document.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt })); });
check('pasting a file that is not a picture says so', (await msg(p, 'scan')).err || (await msg(p, 'key')).err);

// ---------- Keeping codes, password lock, search, rename, move and backup ----------
const OPTIONS = `chrome-extension://${id}/options.html`;
async function openRaw(url = POPUP, w = 380, h = 600) {
  const pg = await ctx.newPage();
  pg.on('pageerror', (e) => errors.push(e.message));
  pg.on('console', (msg2) => { if (msg2.type() === 'error') errors.push(msg2.text()); });
  await pg.setViewportSize({ width: w, height: h });
  await pg.goto(url);
  await pg.waitForTimeout(500);
  return pg;
}
const store = (pg) => pg.evaluate(async () => ({ local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null), sync: await chrome.storage.sync.get(null) }));
const restart = (pg) => pg.evaluate(() => chrome.storage.session.clear()); // what quitting the browser does to session storage
const SEED = [['Discord', 'bob', 'KRSXG5CTMVRXEZLU'], ['Google', 'carol@example.com', 'MFRGGZDFMZTWQ2LK'], ['Microsoft', 'dave@example.org', 'GEZDGNBVGY3TQOJQ'], ['Amazon', 'erin', 'ONSWG4TFOQ234567']];

// 24. The "keep these codes?" tip; codes kept on this computer survive a browser restart
await p.close();
p = await openPopup();
await p.evaluate(async () => { await chrome.storage.local.clear(); await chrome.storage.session.clear(); });
await p.reload(); await p.waitForSelector('#tab-scan');
check('no tip before there is a code', await p.isHidden('#keep-tip'));
await add(p, 'otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub');
check('after the first code, a tip offers to keep the codes', await p.isVisible('#keep-tip'));
await p.click('#keep-device');
await p.waitForTimeout(200);
let st = await store(p);
check('"Keep them" saves the codes on this computer (storage.local)', st.local.keep === 'device' && st.local.items?.length === 1, JSON.stringify(st.local).slice(0, 160));
check('the footer says where the keys are now', (await p.textContent('#safe-text')).includes('saved on this computer'));
await restart(p); await p.close();
p = await openPopup();
check('kept codes survive a browser restart', (await codes(p)).length === 1 && (await whos(p))[0].includes('GitHub'));
check('the tip does not come back', await p.isHidden('#keep-tip'));
check('storage.sync is never used', Object.keys(st.sync).length === 0);

// 25. Search appears from 5 codes and filters by service or account
for (const [iss, acc, sec] of SEED) await add(p, `otpauth://totp/${iss}:${acc}?secret=${sec}&issuer=${iss}`);
check('the search box appears with 5 codes', await p.isVisible('#search'));
await p.fill('#search', 'EXAMPLE.ORG');
check('search filters by account, ignoring case', (await whos(p)).length === 1 && (await whos(p))[0].includes('Microsoft'));
await p.fill('#search', 'zzz');
check('a search with no match says so', (await p.textContent('#list')).includes('No code matches'));
await p.fill('#search', '');
check('clearing the search shows every code again', (await codes(p)).length === 5);

// 26. Rename in the dialog
await p.click('#list li:nth-child(1) [data-role="edit"]');
check('the rename dialog opens with the service name ready to edit', await p.evaluate(() => document.getElementById('edit-dlg').open && document.activeElement?.id === 'ed-issuer'));
await p.fill('#ed-issuer', 'Amazon AWS'); await p.fill('#ed-acct', 'erin@work');
await p.click('#ed-form button[type="submit"]');
await p.waitForTimeout(200);
check('the new name shows on the card', (await whos(p))[0].includes('Amazon AWS') && (await whos(p))[0].includes('erin@work'), (await whos(p))[0]);
check('focus goes back to the card’s rename button', await p.evaluate(() => document.activeElement?.dataset.role === 'edit' && !document.getElementById('edit-dlg').open));

// 27. Move: Alt+↓ on a card, and the dialog's arrows
await p.focus('#list li:nth-child(1) .code');
await p.keyboard.press('Alt+ArrowDown');
await p.waitForTimeout(150);
const w27 = await whos(p);
check('Alt+↓ moves a card one place down and keeps focus on it', w27[1].includes('Amazon AWS') && await p.evaluate(() => document.activeElement?.closest('li') === document.querySelector('#list li:nth-child(2)')), JSON.stringify(w27.slice(0, 2)));
await p.click('#list li:nth-child(2) [data-role="edit"]');
await p.click('#ed-up');
check('the dialog’s up arrow moves it back to the top and says where it is', (await whos(p))[0].includes('Amazon AWS') && (await p.textContent('#ed-pos')).includes('Position 1 of 5'), await p.textContent('#ed-pos'));
await p.click('#ed-cancel');
await restart(p); await p.close();
p = await openPopup();
check('names and order are kept after a restart', (await whos(p))[0].includes('Amazon AWS'));

// 28. Lock with a password in Settings; the popup then asks for it
const o = await openRaw(OPTIONS, 1100, 900);
check('Settings show how many codes there are and how they are kept', (await o.textContent('#status')).includes('5 codes'), await o.textContent('#status'));
await o.check('input[name="keep"][value="locked"]');
await o.fill('#pw-new-1', 'short'); await o.fill('#pw-new-2', 'short');
await o.click('#pw-new button[type="submit"]');
check('a too-short password is refused', (await o.textContent('#msg-keep')).includes('at least 8') && await o.getAttribute('#pw-new-1', 'aria-invalid') === 'true');
await o.fill('#pw-new-1', 'correct horse 1'); await o.fill('#pw-new-2', 'correct horse 2');
await o.click('#pw-new button[type="submit"]');
check('two different passwords are refused', (await o.textContent('#msg-keep')).includes('not the same'));
await o.fill('#pw-new-2', 'correct horse 1');
await o.click('#pw-new button[type="submit"]');
await o.waitForFunction(() => document.getElementById('msg-keep').classList.contains('ok'), null, { timeout: 20000 });
st = await store(o);
check('locked codes are stored encrypted: no key or name left in storage.local', st.local.keep === 'locked' && !st.local.items && st.local.vault?.kdf === 'PBKDF2-SHA256' && !/JBSWY3DPEHPK3PXP|GitHub|Amazon/.test(JSON.stringify(st.local)), JSON.stringify(st.local).slice(0, 200));
await p.close();
p = await openPopup();
check('right after locking, the same browser session still shows the codes', (await codes(p)).length === 5);
await restart(p); await p.close();
p = await openRaw();
check('after a browser restart the popup asks for the password', await p.isVisible('#lock') && await p.isHidden('#tab-scan') && await p.evaluate(() => document.activeElement?.id === 'unlock-pw'));
await p.fill('#unlock-pw', 'wrong password!'); await p.click('#unlock-btn');
await p.waitForFunction(() => document.getElementById('msg-lock').classList.contains('err'), null, { timeout: 20000 });
check('a wrong password is refused clearly', (await p.textContent('#msg-lock')).includes('not right') && await p.getAttribute('#unlock-pw', 'aria-invalid') === 'true');
await p.fill('#unlock-pw', 'correct horse 1'); await p.click('#unlock-btn');
await p.waitForSelector('#list .code[data-code]', { timeout: 20000 });
const w28 = await whos(p);
c = await codes(p);
check('the right password shows the codes in their order, with the right values', c.length === 5 && w28[0].includes('Amazon AWS') && totpSet('JBSWY3DPEHPK3PXP').includes(c[w28.findIndex((x) => x.includes('GitHub'))]));
await add(p, 'otpauth://totp/Binance:frank?secret=NBSWY3DPO5XXE3DE&issuer=Binance');
await restart(p); await p.close();
p = await openRaw();
await p.fill('#unlock-pw', 'correct horse 1'); await p.click('#unlock-btn');
await p.waitForSelector('#list .code[data-code]', { timeout: 20000 });
check('a code added while unlocked is saved in the locked store', (await codes(p)).length === 6);

// 29. The lock time
await p.evaluate(() => chrome.storage.session.set({ lastUsed: Date.now() - 16 * 60_000 }));
await p.close();
p = await openRaw();
check('after 15 minutes without use the codes lock again', await p.isVisible('#lock'));
await p.fill('#unlock-pw', 'correct horse 1'); await p.click('#unlock-btn');
await p.waitForSelector('#list .code[data-code]', { timeout: 20000 });
await p.close();

// 30. Backup: an encrypted file out, everything removed, the file back in
await o.reload(); await o.waitForTimeout(500);
await o.fill('#exp-pw-1', 'backup pass 1'); await o.fill('#exp-pw-2', 'backup pass 1');
const [dl] = await Promise.all([o.waitForEvent('download', { timeout: 20000 }), o.click('#export')]);
const backupText = readFileSync(await dl.path(), 'utf8');
check('the encrypted backup is named by date and holds no key or name', /^otp-generator-backup-\d{4}-\d{2}-\d{2}\.json$/.test(dl.suggestedFilename()) && !/JBSWY3DPEHPK3PXP|GitHub/.test(backupText) && JSON.parse(backupText).encrypted === true, dl.suggestedFilename());
await o.check('input[name="fmt"][value="links"]');
const [dl2] = await Promise.all([o.waitForEvent('download'), o.click('#export')]);
const linksText = readFileSync(await dl2.path(), 'utf8');
check('the links file has one otpauth:// link per code', linksText.trim().split('\n').length === 6 && linksText.startsWith('otpauth://'));
await o.click('#erase');
check('Remove all asks for a second click first', (await o.textContent('#erase')).includes('Click again'));
await o.click('#erase');
await o.waitForTimeout(300);
st = await store(o);
check('Remove all deletes every code and the lock', !st.local.items && !st.local.vault && st.local.keep === 'session' && !st.session.items, JSON.stringify(st).slice(0, 200));
await o.setInputFiles('#import-file', { name: 'backup.json', mimeType: 'application/json', buffer: Buffer.from(backupText) });
await o.waitForSelector('#imp-pw:not([hidden])');
await o.fill('#imp-pw-1', 'wrong one'); await o.click('#imp-pw button[type="submit"]');
await o.waitForFunction(() => document.getElementById('msg-import').classList.contains('err'), null, { timeout: 20000 });
check('an encrypted backup with a wrong password is refused', (await o.textContent('#msg-import')).includes('not right'));
await o.fill('#imp-pw-1', 'backup pass 1'); await o.click('#imp-pw button[type="submit"]');
await o.waitForFunction(() => document.getElementById('msg-import').classList.contains('ok'), null, { timeout: 20000 });
check('the encrypted backup brings all 6 codes back', (await o.textContent('#msg-import')).includes('Added 6 codes'), await o.textContent('#msg-import'));
await o.setInputFiles('#import-file', { name: 'links.txt', mimeType: 'text/plain', buffer: Buffer.from(linksText) });
await o.waitForTimeout(500);
check('importing the same codes again adds no duplicates', /No new codes were added\. 6 codes were already here/.test(await o.textContent('#msg-import')), await o.textContent('#msg-import'));
const aegis = JSON.stringify({ version: 1, header: { slots: null, params: null }, db: { version: 3, entries: [{ type: 'totp', name: 'zoe', issuer: 'Proton', info: { secret: 'JBSWY3DPEHPK3PXQ', algo: 'SHA1', digits: 6, period: 30 } }] } });
await o.setInputFiles('#import-file', { name: 'aegis.json', mimeType: 'application/json', buffer: Buffer.from(aegis) });
await o.waitForTimeout(500);
check('an Aegis export is imported', (await o.textContent('#msg-import')).includes('Added 1 code from the Aegis file'), await o.textContent('#msg-import'));
p = await openPopup();
check('imported codes show in the popup', (await codes(p)).length === 7 && (await whos(p)).some((x) => x.includes('Proton')));
await o.close();

// Screenshots for the visual check: light and dark with 2 codes
await add(p, migration);
await p.waitForTimeout(1700);
for (const scheme of ['light', 'dark']) {
  await p.emulateMedia({ colorScheme: scheme });
  await p.waitForTimeout(300);
  await p.screenshot({ path: `${out}/popup-${scheme}.png`, fullPage: true });
}
await p.setViewportSize({ width: 330, height: 600 });
const overflow = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
const lines = await p.$$eval('#list .code', (els) => els.every((e) => e.getBoundingClientRect().height < 40));
check('no sideways scroll and codes on one line at 330 px', overflow <= 0 && lines, String(overflow));
await p.close();

check('no JavaScript errors in the popup', errors.length === 0, errors.slice(0, 3).join(' | '));
console.log(`\n${pass} passed, ${fail} failed`);
await ctx.close();
server.close();
process.exit(fail ? 1 : 0);
