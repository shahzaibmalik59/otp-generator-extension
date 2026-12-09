// Visual + contrast audit of the extension popup and settings page in every state, light and dark.
// Usage: CHROMIUM_PATH=<edge> node extension/checks/visual.mjs <dist-extension/chrome-test> <outDir>
// Contrast is measured on real pixels: each text's colour is composited over every background pixel behind it
// (screenshot taken with all text made transparent) and the worst ratio is reported.
import { chromium } from 'playwright';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [extDir, out] = process.argv.slice(2).map((a) => resolve(a)); // absolute: Chromium and createRequire need it
mkdirSync(out, { recursive: true });
const userDir = mkdtempSync(join(tmpdir(), 'otpvis-'));
const ctx = await chromium.launchPersistentContext(userDir, {
  executablePath: process.env.CHROMIUM_PATH, headless: true, viewport: { width: 380, height: 200 }, deviceScaleFactor: 2,
  args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
});
let [sw] = ctx.serviceWorkers();
if (!sw) sw = await ctx.waitForEvent('serviceworker');
const POPUP = `chrome-extension://${new URL(sw.url()).host}/popup.html`;
const OPTIONS = POPUP.replace('popup.html', 'options.html');
const te = new TextEncoder();
const acct = (secretBytes, name, issuer) => { const inner = [0x0a, secretBytes.length, ...secretBytes, 0x12, name.length, ...te.encode(name), 0x1a, issuer.length, ...te.encode(issuer), 0x20, 1, 0x28, 1, 0x30, 2]; return [0x0a, inner.length, ...inner]; };
const migration = 'otpauth-migration://offline?data=' + encodeURIComponent(Buffer.from([...acct([...te.encode('Hello!'), 0xde, 0xad, 0xbe, 0xef], 'alice@example.com', 'GitHub'), ...acct([...te.encode('2fa-test-key!!')], 'bob', 'Discord'), 0x10, 1]).toString('base64'));

const errors = [];
const lab = await ctx.newPage(); // pixel analysis page
let bad = 0;

async function audit(p, name) {
  await p.waitForFunction(() => !document.getAnimations().some((a) => a.animationName === 'fresh' && a.playState === 'running'), null, { timeout: 5000 });
  await p.waitForTimeout(400); // let colour transitions finish
  // Text elements: own visible text nodes.
  const items = await p.evaluate(() => {
    const out = [];
    const label = (el) => el.tagName.toLowerCase() + (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/).join('.') : '') + (el.id ? '#' + el.id : '');
    for (const el of document.querySelectorAll('body *')) {
      if (el.closest('[hidden]') || el.closest('script,style,title')) continue;
      const isInput = el.matches('input') && !el.value && el.placeholder;
      const nodes = [...el.childNodes].filter((n) => n.nodeType === 3 && n.textContent.trim());
      if (!nodes.length && !isInput) continue;
      const cs = getComputedStyle(el, isInput ? '::placeholder' : null);
      if (cs.visibility === 'hidden' || +getComputedStyle(el).opacity === 0) continue;
      { const b = el.getBoundingClientRect(); if (b.width <= 1 && b.height <= 1) continue; } // visually hidden (screen-reader text)
      // The glyph boxes only (not padding, borders or neighbouring controls).
      let rects = [];
      if (isInput) { const r = el.getBoundingClientRect(); const pad = parseFloat(getComputedStyle(el).paddingLeft) || 0; rects = [new DOMRect(r.left + pad, r.top + r.height * 0.25, Math.min(r.width - pad, el.placeholder.length * parseFloat(cs.fontSize) * 0.55), r.height * 0.5)]; }
      else for (const n of nodes) { const rg = document.createRange(); rg.selectNodeContents(n); rects.push(...rg.getClientRects()); }
      rects = rects.filter((r) => r.width > 0 && r.height > 0);
      if (!rects.length) continue;
      // Skip text that is scrolled out of view or covered (checked at each rect's centre).
      rects = rects.filter((r) => { const t = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return t && (t === el || el.contains(t) || t.contains(el)); });
      if (!rects.length) continue;
      const decorative = !!el.closest('.display.empty .code');
      // Only text that is fully on screen is measured: text cut off at the edge of a scrolling box, or in the bottom
      // fade of a scrolled list (a "more below" hint), is partly hidden on purpose.
      const clips = [];
      for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) {
        if (getComputedStyle(a).overflowY !== 'visible') { const b = a.getBoundingClientRect(); clips.push({ top: b.top, bottom: b.bottom - (a.matches('.list.more') ? 28 : 0) }); }
      }
      rects = rects.filter((r) => clips.every((c) => r.top >= c.top - 1 && r.bottom <= c.bottom + 1));
      if (!rects.length) continue;
      for (const r of rects) out.push({ text: (nodes.map((n) => n.textContent.trim()).join(' ') || el.placeholder).slice(0, 40), sel: label(el),
        color: cs.color, size: parseFloat(cs.fontSize), weight: +cs.fontWeight, x: r.left + scrollX, y: r.top + scrollY, w: r.width, h: r.height, decorative });
    }
    return out;
  });
  const css = await p.addStyleTag({ content: '*,*::before,*::after,*::placeholder{color:transparent!important;-webkit-text-fill-color:transparent!important;text-shadow:none!important;caret-color:transparent!important;transition:none!important;animation:none!important}' });
  await p.waitForTimeout(50);
  const bg = (await p.screenshot({ fullPage: true })).toString('base64');
  await css.evaluate((n) => n.remove());
  writeFileSync(`${out}/${name}-bg.png`, Buffer.from(bg, 'base64'));
  const res = await lab.evaluate(async ({ bg, items }) => {
    const img = new Image(); img.src = 'data:image/png;base64,' + bg; await img.decode();
    const c = new OffscreenCanvas(img.width, img.height); const g = c.getContext('2d'); g.drawImage(img, 0, 0);
    const lin = (v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
    const L = (r, gg, b) => 0.2126 * lin(r) + 0.7152 * lin(gg) + 0.0722 * lin(b);
    const parse = (s) => { const m = s.match(/[\d.]+/g).map(Number); return { r: m[0], g: m[1], b: m[2], a: m.length > 3 ? m[3] : 1 }; };
    return items.map((it) => {
      const t = parse(it.color);
      const x0 = Math.max(0, Math.floor(it.x * 2)), y0 = Math.max(0, Math.floor(it.y * 2));
      const w = Math.min(img.width - x0, Math.ceil(it.w * 2)), h = Math.min(img.height - y0, Math.ceil(it.h * 2));
      if (w <= 0 || h <= 0) return { ...it, ratio: null };
      const d = g.getImageData(x0, y0, w, h).data;
      let worst = Infinity;
      for (let i = 0; i < d.length; i += 4 * 3) { // every 3rd pixel is plenty
        const br = d[i], bgc = d[i + 1], bb = d[i + 2];
        const fr = t.r * t.a + br * (1 - t.a), fg = t.g * t.a + bgc * (1 - t.a), fb = t.b * t.a + bb * (1 - t.a);
        const l1 = L(fr, fg, fb), l2 = L(br, bgc, bb);
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        if (ratio < worst) worst = ratio;
      }
      return { ...it, ratio: Math.round(worst * 100) / 100 };
    });
  }, { bg, items });
  const fails = [];
  const seen = new Set();
  for (const r of res.sort((a, b) => a.ratio - b.ratio)) {
    if (seen.has(r.sel + r.text)) continue; seen.add(r.sel + r.text);
    if (r.ratio == null) continue;
    const large = r.size >= 24 || (r.size >= 18.66 && r.weight >= 700);
    const need = large ? 3 : 4.5;
    if (r.ratio < need && !r.decorative) fails.push(`${r.ratio} < ${need} ${r.sel} "${r.text}"`);
  }
  const real = res.filter((r) => r.ratio != null && !r.decorative).sort((a, b) => a.ratio - b.ratio);
  const min = real[0]?.ratio ?? 99;
  const worst = real[0] ? `${real[0].sel} "${real[0].text.slice(0, 22)}"` : '';
  const m = await p.evaluate(() => {
    const list = document.getElementById('list');
    return { popup: !!list, docH: document.documentElement.scrollHeight, bodyH: Math.round(document.body.getBoundingClientRect().height), xOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      listScrolls: !!list && list.scrollHeight > list.clientHeight + 1, listH: list ? list.clientHeight : 0,
      twoLineCodes: [...document.querySelectorAll('#list .code')].filter((c) => c.getBoundingClientRect().height > 40).length,
      nameOverlap: [...document.querySelectorAll('#list .display')].filter((d) => { const w = d.querySelector('.who')?.getBoundingClientRect(), r = d.querySelector('.acts')?.getBoundingClientRect(), s = d.querySelector('.side')?.getBoundingClientRect(); return w && ((r && w.right > r.left + 1) || (s && w.bottom > s.top + 1 && w.right > s.left + 1)); }).length, minContentW: (() => { const h = document.documentElement; const old = h.style.width; h.style.width = 'min-content'; const w = h.getBoundingClientRect().width; h.style.width = old; return w; })() };
  });
  const layoutBad = m.xOverflow > 0 || (m.popup && m.bodyH > 600) || m.twoLineCodes > 0 || m.nameOverlap > 0;
  if (fails.length || layoutBad) bad++;
  console.log(`${fails.length || layoutBad ? 'FAIL' : 'ok  '} ${name.padEnd(24)} minContrast=${min.toFixed(2)} body=${m.bodyH}px list=${m.listH}px${m.listScrolls ? ' (scrolls)' : ''} xOverflow=${m.xOverflow} 2-line codes=${m.twoLineCodes} name overlaps=${m.nameOverlap} popupWidth=${m.minContentW} worst=${worst}`);
  for (const f of fails) console.log('       ' + f);
  await p.waitForTimeout(300);
  await p.screenshot({ path: `${out}/${name}.png`, fullPage: true });
}

async function fresh(scheme) {
  const p = await ctx.newPage();
  p.on('pageerror', (e) => errors.push(e.message));
  p.on('console', (msg) => { if (msg.type() === 'error') errors.push(msg.text()); });
  await p.emulateMedia({ colorScheme: scheme });
  await p.goto(POPUP);
  await p.evaluate(async () => { await chrome.storage.session.clear(); await chrome.storage.local.clear(); });
  await p.reload();
  await p.waitForSelector('#tab-scan');
  await p.evaluate(() => document.fonts.ready);
  return p;
}

for (const scheme of ['light', 'dark']) {
  let p = await fresh(scheme);
  await audit(p, `${scheme}-1-scan-empty`);
  await p.click('#tab-key');
  await audit(p, `${scheme}-2-key-empty`);
  await p.fill('#key', 'hello world 0189'); await p.press('#key', 'Enter');
  await audit(p, `${scheme}-3-key-error`);
  await p.fill('#key', 'otpauth://totp/YourAccount:alex@example.com?secret=JBSWY3DPEHPK3PXP&issuer=YourAccount'); await p.press('#key', 'Enter');
  await p.waitForTimeout(300);
  await audit(p, `${scheme}-4-one-code`);
  await p.fill('#key', migration); await p.press('#key', 'Enter');
  await p.fill('#key', 'KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ'); await p.press('#key', 'Enter');
  await p.waitForTimeout(300);
  await audit(p, `${scheme}-5-four-codes`);
  await p.click('#adv summary');
  await audit(p, `${scheme}-6-settings-open`);
  await p.selectOption('#algo', 'SHA256');
  await audit(p, `${scheme}-6b-settings-changed`);
  await p.selectOption('#algo', 'SHA1');
  await p.click('#tab-scan');
  await audit(p, `${scheme}-7-scan-with-codes`);
  await p.click('#tab-key');
  await p.fill('#key', 'otpauth://totp/Amazon Web Services GovCloud:averyveryverylongemailaddress@example-company.com?secret=JBSWY3DPEHPK3PXP&issuer=Amazon Web Services GovCloud&digits=8'); await p.press('#key', 'Enter');
  await p.fill('#key', 'otpauth://hotp/Vault:me@example.com?secret=KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ&counter=3'); await p.press('#key', 'Enter');
  await p.waitForTimeout(300);
  await audit(p, `${scheme}-7b-long-name-8-digit-hotp`);
  await p.click('#clear');
  await audit(p, `${scheme}-7c-cleared-undo`);
  await p.click('#msg-list button');
  // Narrow panel (Firefox overflow menu): nothing may stick out sideways.
  await p.setViewportSize({ width: 330, height: 200 });
  await audit(p, `${scheme}-8-narrow-330`);
  await p.setViewportSize({ width: 380, height: 200 });
  // 1.0 additions: search, rename dialog, the tip, Settings, the lock screen
  for (const [iss, acc, sec] of [['Google', 'carol@example.com', 'MFRGGZDFMZTWQ2LK'], ['Microsoft', 'dave@example.org', 'GEZDGNBVGY3TQOJQ']]) { await p.fill('#key', `otpauth://totp/${iss}:${acc}?secret=${sec}&issuer=${iss}`); await p.press('#key', 'Enter'); }
  await p.waitForTimeout(300);
  await audit(p, `${scheme}-9-search-tip`);
  await p.fill('#search', 'example.org');
  await audit(p, `${scheme}-9b-search-one`);
  await p.fill('#search', 'zzz');
  await audit(p, `${scheme}-9c-search-none`);
  await p.fill('#search', '');
  await p.click('#list li:nth-child(1) [data-role="edit"]');
  await audit(p, `${scheme}-10-rename-dialog`);
  await p.click('#ed-cancel');
  const o = await ctx.newPage();
  o.on('pageerror', (e) => errors.push(e.message));
  await o.emulateMedia({ colorScheme: scheme });
  await o.setViewportSize({ width: 1100, height: 800 });
  await o.goto(OPTIONS); await o.evaluate(() => document.fonts.ready);
  await audit(o, `${scheme}-11-settings`);
  await o.check('input[name="keep"][value="locked"]');
  await o.fill('#pw-new-1', 'short'); await o.fill('#pw-new-2', 'short'); await o.click('#pw-new button[type="submit"]');
  await audit(o, `${scheme}-11b-settings-password-error`);
  await o.fill('#pw-new-1', 'correct horse 1'); await o.fill('#pw-new-2', 'correct horse 1'); await o.click('#pw-new button[type="submit"]');
  await o.waitForFunction(() => document.getElementById('msg-keep').classList.contains('ok'), null, { timeout: 20000 });
  await o.check('input[name="fmt"][value="plain"]');
  await audit(o, `${scheme}-11c-settings-locked-plain-export`);
  await o.click('#paste-open');
  await o.fill('#import-text', 'not a key');
  await o.click('#import-paste');
  await audit(o, `${scheme}-11d-settings-import-error`);
  await o.click('#lock-now');
  await audit(o, `${scheme}-11e-settings-locked`);
  await o.setViewportSize({ width: 390, height: 800 });
  await audit(o, `${scheme}-11f-settings-phone-width`);
  await o.close();
  await p.reload(); await p.waitForSelector('#lock:not([hidden])');
  await audit(p, `${scheme}-12-lock-screen`);
  await p.fill('#unlock-pw', 'wrong password'); await p.click('#unlock-btn');
  await p.waitForFunction(() => document.getElementById('msg-lock').classList.contains('err'), null, { timeout: 20000 });
  await audit(p, `${scheme}-12b-lock-wrong-password`);
  await p.close();
}
console.log(errors.length ? `JS errors: ${errors.slice(0, 3).join(' | ')}` : 'no JS errors');
console.log(bad ? `${bad} state(s) need work` : 'all states pass');
await ctx.close();
process.exit(bad ? 1 : 0);
