// OTP Generator browser extension popup.
// Codes are calculated here with the same TOTP/HOTP code as otpgenerator.com. Nothing is sent anywhere. Where the keys
// are kept is the user's choice (store.ts): in memory until the browser quits (the default), on this computer, or on
// this computer locked with a password. In a private window they are kept only while the popup is open.
import { hotp, totp, normAlgo, type Algorithm, type OtpAccount } from '../src/lib/otp';
import { parseLine, KEY_ERR, type LineResult } from '../src/lib/extract';
import { scanBlob, scanDataUrl } from './qr';
import { MAX, load, newId, sameAccount as same, save as persist, setKeep, touch, unlock, type Item, type Keep, type State } from './store';
import { WrongPassword } from './vault';

interface Settings { digits: number; period: number; algorithm: Algorithm }
type Tab = 'scan' | 'key';

type Api = typeof chrome;
const api: Api = ((globalThis as unknown as { browser?: Api }).browser ?? chrome);

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const tool = $<HTMLElement>('tool');
const scanBtn = $<HTMLButtonElement>('scan');
const keyIn = $<HTMLInputElement>('key');
const goBtn = $<HTMLButtonElement>('go');
const list = $<HTMLUListElement>('list');
const empty = $<HTMLDivElement>('empty');
const clearBtn = $<HTMLButtonElement>('clear');
const codesLabel = $<HTMLSpanElement>('codes-label');
const announceEl = $<HTMLDivElement>('announce');
const digitsSel = $<HTMLSelectElement>('digits');
const periodSel = $<HTMLSelectElement>('period');
const algoSel = $<HTMLSelectElement>('algo');
const advState = $<HTMLSpanElement>('adv-state');
const searchBox = $<HTMLDivElement>('search-box');
const searchIn = $<HTMLInputElement>('search');
const lockSec = $<HTMLElement>('lock');
const unlockForm = $<HTMLFormElement>('unlock-form');
const unlockPw = $<HTMLInputElement>('unlock-pw');
const unlockBtn = $<HTMLButtonElement>('unlock-btn');
const keepTip = $<HTMLDivElement>('keep-tip');
const tablist = document.querySelector<HTMLElement>('[role="tablist"]')!;
const tabs = { scan: $<HTMLButtonElement>('tab-scan'), key: $<HTMLButtonElement>('tab-key') };
const panels = { scan: $<HTMLElement>('panel-scan'), key: $<HTMLElement>('panel-key') };
const msgs = { scan: $<HTMLParagraphElement>('msg-scan'), key: $<HTMLParagraphElement>('msg-key'), list: $<HTMLParagraphElement>('msg-list'), lock: $<HTMLParagraphElement>('msg-lock') };

const MOD = /Mac|iPhone|iPad/i.test(navigator.platform) ? '⌘' : 'Ctrl';
const DEFAULTS: Settings = { digits: 6, period: 30, algorithm: 'SHA1' };
const ALGO_LABEL: Record<Algorithm, string> = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
/** The search box appears once there are this many codes. */
const SEARCH_FROM = 5;

let items: Item[] = [];
let settings: Settings = { ...DEFAULTS };
let current: Tab = 'scan';
let privateWindow = false;
let keep: Keep = 'session';
let state: State = 'open';
let tipDismissed = true;
let query = '';

for (const k of document.querySelectorAll('kbd.mod')) k.textContent = MOD;

// ---------- tabs (WAI-ARIA tabs pattern: arrow keys, Home/End, one tab stop) ----------
function show(tab: Tab, { focus = false, remember = true } = {}) {
  current = tab;
  for (const t of ['scan', 'key'] as const) {
    const on = t === tab;
    tabs[t].setAttribute('aria-selected', String(on));
    tabs[t].tabIndex = on ? 0 : -1;
    panels[t].hidden = !on;
  }
  say(msgs.scan, ''); say(msgs.key, ''); // an old error does not belong to the other tab
  if (remember) void api.storage.local.set({ tab }).catch(() => {});
  if (focus) (tab === 'key' ? keyIn : scanBtn).focus();
}
tabs.scan.addEventListener('click', () => show('scan'));
tabs.key.addEventListener('click', () => show('key', { focus: true }));
tablist.addEventListener('keydown', (e) => {
  const next: Tab | null = e.key === 'ArrowLeft' || e.key === 'ArrowRight' ? (current === 'scan' ? 'key' : 'scan')
    : e.key === 'Home' ? 'scan' : e.key === 'End' ? 'key' : null;
  if (!next) return;
  e.preventDefault();
  show(next);
  tabs[next].focus();
});

// ---------- messages ----------
// Each message sits under the control it is about. The elements are always rendered (empty = 0 px tall), so screen
// readers announce the first message too.
let msgTimer = 0;
function say(where: HTMLElement, text: string, kind: '' | 'ok' | 'err' = '') {
  where.textContent = text;
  where.className = `msg ${kind}`.trim();
  const field = where === msgs.key ? keyIn : where === msgs.lock ? unlockPw : null;
  if (field) { if (kind === 'err') field.setAttribute('aria-invalid', 'true'); else field.removeAttribute('aria-invalid'); }
  if (where === msgs.list) clearTimeout(msgTimer);
}
/** A message with one button (Undo) that disappears after a while. */
function sayAction(text: string, label: string, act: () => void) {
  say(msgs.list, text);
  const b = document.createElement('button');
  b.type = 'button'; b.className = 'linkbtn'; b.textContent = label;
  b.addEventListener('click', () => { say(msgs.list, ''); act(); });
  msgs.list.append(' ', b);
  msgTimer = window.setTimeout(() => {
    const hadFocus = document.activeElement === b;
    say(msgs.list, '');
    if (hadFocus) primary().focus();
  }, 8000);
  return b;
}
let announceTimer = 0;
function announce(text: string) {
  announceEl.textContent = text;
  clearTimeout(announceTimer);
  announceTimer = window.setTimeout(() => { announceEl.textContent = ''; }, 3000);
}
const primary = () => (current === 'key' ? keyIn : scanBtn);
const here = () => (current === 'key' ? msgs.key : msgs.scan);

// ---------- storage ----------
async function save() {
  try { await persist(items, keep, privateWindow); } catch { /* storage unavailable or locked meanwhile: the codes stay on screen */ }
}

const SAFE: Record<Keep | 'private', string> = {
  private: 'Private window: keys are forgotten when you close this popup.',
  session: 'Keys stay in this browser until you quit it.',
  device: 'Keys are saved on this computer only. Never uploaded or synced.',
  locked: 'Keys are saved on this computer, locked with your password.',
};
function showKeep() {
  const text = SAFE[privateWindow ? 'private' : keep];
  $('safe-text').textContent = text;
  $('safe').title = `Codes are calculated in this browser and keys are never sent anywhere. ${text}`;
}

async function restore() {
  try { privateWindow = !!(await api.windows.getCurrent()).incognito; } catch { privateWindow = false; }
  try {
    const r = await load(privateWindow);
    keep = r.keep; state = r.state; items = r.items;
  } catch { items = []; }
  try {
    const s = (await api.storage.session.get('settings')).settings as Partial<Settings> | undefined;
    if (s) settings = { digits: s.digits === 8 ? 8 : 6, period: s.period === 60 ? 60 : 30, algorithm: normAlgo(s.algorithm ?? 'SHA1') };
  } catch { /* defaults */ }
  try { tipDismissed = !!(await api.storage.local.get('keepTip')).keepTip; } catch { tipDismissed = true; }
  digitsSel.value = String(settings.digits); periodSel.value = String(settings.period); algoSel.value = settings.algorithm;
  showSettings();
  showKeep();
  if (state === 'locked') { showLock(true); return; }
  try { if ((await api.storage.local.get('tab')).tab === 'key') show('key', { remember: false, focus: true }); } catch { /* scan tab */ }
}

// ---------- locked codes ----------
function showLock(on: boolean) {
  tool.classList.toggle('is-locked', on);
  lockSec.hidden = !on;
  if (on) unlockPw.focus();
}
unlockForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (unlockBtn.getAttribute('aria-busy') === 'true') return;
  const pw = unlockPw.value;
  if (!pw) { say(msgs.lock, 'Enter your password.', 'err'); unlockPw.focus(); return; }
  unlockBtn.setAttribute('aria-busy', 'true');
  say(msgs.lock, 'Unlocking…');
  try {
    items = await unlock(pw);
    state = 'open';
    unlockPw.value = '';
    say(msgs.lock, '');
    showLock(false);
    render();
    announce(items.length === 1 ? 'Unlocked. 1 code.' : `Unlocked. ${items.length} codes.`);
    primary().focus();
  } catch (err) {
    say(msgs.lock, err instanceof WrongPassword ? 'That password is not right. Try again.' : (err as Error).message || 'The codes could not be unlocked.', 'err');
    unlockPw.select();
  } finally {
    unlockBtn.removeAttribute('aria-busy');
  }
});
unlockPw.addEventListener('input', () => { if (unlockPw.hasAttribute('aria-invalid')) say(msgs.lock, ''); });
$('forgot').addEventListener('click', () => void api.tabs.create({ url: api.runtime.getURL('options.html#forgot') }).catch(() => {}));
$('open-settings').addEventListener('click', () => void api.runtime.openOptionsPage().catch(() => {}));

// ---------- "keep these codes?" tip ----------
function updateTip() {
  keepTip.hidden = tipDismissed || keep !== 'session' || privateWindow || state !== 'open' || items.length === 0;
  $('safe').hidden = !keepTip.hidden; // the tip says the same thing, with a way to change it
}
function dismissTip() {
  tipDismissed = true;
  updateTip();
  void api.storage.local.set({ keepTip: true }).catch(() => {});
}
$('keep-device').addEventListener('click', async () => {
  try {
    await setKeep('device', items);
    keep = 'device';
    showKeep();
    dismissTip();
    say(msgs.list, 'Saved on this computer. To add a password lock, open Settings (the gear above).', 'ok');
  } catch { say(msgs.list, 'The codes could not be saved on this computer.', 'err'); }
  primary().focus();
});
$('keep-later').addEventListener('click', () => { dismissTip(); primary().focus(); });

// ---------- settings for plain keys ----------
// Kept until the browser quits (not for good), shown on the "Advanced settings" line when not the usual ones, and
// applied to the newest card when that came from a plain key, which is the code being set up.
function showSettings() {
  const parts = [settings.digits !== 6 ? `${settings.digits} digits` : '', settings.period !== 30 ? `${settings.period} s` : '',
    settings.algorithm !== 'SHA1' ? ALGO_LABEL[settings.algorithm] : ''].filter(Boolean);
  advState.textContent = parts.length ? parts.join(' · ') : '';
}
function onSettings() {
  settings = { digits: Number(digitsSel.value), period: Number(periodSel.value), algorithm: normAlgo(algoSel.value) };
  void api.storage.session.set({ settings }).catch(() => {});
  showSettings();
  const top = items[0];
  if (top?.plain) {
    top.account = { ...top.account, ...settings };
    void save();
    render();
    announce('The newest code now uses these settings.');
  }
}
for (const sel of [digitsSel, periodSel, algoSel]) sel.addEventListener('change', onSettings);

// ---------- adding codes ----------
const toItems = (r: LineResult): Item[] => r.accounts.map((a) => {
  const plain = !r.source || r.source === 'text';
  return { id: newId(), account: plain ? { ...a, ...settings } : a, label: r.label, plain };
});

/** Puts new codes first (no duplicates), keeps at most MAX and says what happened. */
function addItems(fresh: Item[], where: HTMLElement) {
  const unique = fresh.filter((f, i) => fresh.findIndex((g) => same(g.account, f.account)) === i);
  const kept = unique.slice(0, MAX);
  const merged = [...kept, ...items.filter((old) => !kept.some((f) => same(f.account, old.account)))];
  const evicted = Math.max(0, merged.length - MAX);
  items = merged.slice(0, MAX);
  if (query) { query = ''; searchIn.value = ''; } // show the new code even if a search was running
  void save();
  render(kept.length);
  say(where, '');
  const left = unique.length - kept.length;
  if (left) say(msgs.list, `Only ${MAX} codes fit here, so ${left} accounts from this export were left out. For long lists use Bulk codes on otpgenerator.com.`, 'err');
  else if (evicted) say(msgs.list, `Only ${MAX} codes fit here, so the ${evicted === 1 ? 'oldest code was' : `${evicted} oldest codes were`} removed.`);
  else say(msgs.list, '');
  announce(kept.length > 1 ? `${kept.length} accounts added. Codes are ready.` : 'Code ready. Click it to copy.');
}

/** A key, an otpauth:// link, an export link, or a pasted list (one account per line, like the bulk tool). */
function addText(raw: string, where: HTMLElement): boolean {
  const lines = raw.split(/\r\n|\r|\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length <= 1) {
    const r = parseLine(lines[0] ?? '', { single: true });
    if (r.status !== 'ok' || !r.accounts.length) { say(where, r.reason || KEY_ERR, 'err'); return false; }
    addItems(toItems(r), where);
    return true;
  }
  const fresh: Item[] = [];
  let bad = 0;
  for (const l of lines) {
    const r = parseLine(l);
    if (r.status === 'ok') fresh.push(...toItems(r)); else if (r.status === 'bad') bad++;
  }
  if (!fresh.length) { say(where, 'No 2FA key found in the pasted lines.', 'err'); return false; }
  addItems(fresh, where);
  if (bad) say(where, `${bad} line${bad > 1 ? 's' : ''} had no usable key and ${bad > 1 ? 'were' : 'was'} skipped.`, 'err');
  return true;
}

function addQrText(text: string, where: HTMLElement) {
  const t = text.trim();
  if (!/^otpauth(-migration)?:/i.test(t)) {
    say(where, `That QR code is not a 2FA code. It contains: ${t.length > 70 ? t.slice(0, 70) + '…' : t}`, 'err');
    return;
  }
  const r = parseLine(t); // a QR code holds exactly one link, read whole (raw spaces allowed)
  if (r.status !== 'ok' || !r.accounts.length) { say(where, r.reason || 'This QR code could not be read as a 2FA code.', 'err'); return; }
  addItems(toItems(r), where);
}

let scanning = false;
async function scanPage() {
  if (scanning) return; // extra clicks while a scan runs are ignored
  scanning = true;
  scanBtn.setAttribute('aria-busy', 'true');
  scanBtn.setAttribute('aria-disabled', 'true');
  say(msgs.scan, 'Looking for a QR code on the page…');
  try {
    // The automated tests point the capture at another window with ?win=; store builds are compiled without it.
    const win = __TEST_HOOKS__ ? Number(new URLSearchParams(location.search).get('win')) || undefined : undefined;
    let shot: string;
    try {
      shot = await api.tabs.captureVisibleTab(win as number, { format: 'png' });
    } catch {
      say(msgs.scan, `Browsers don’t let extensions read this page (for example settings pages or extension stores). Copy the QR image and press ${MOD}+V here instead.`, 'err');
      return;
    }
    const text = await scanDataUrl(shot);
    if (text) addQrText(text, msgs.scan);
    else say(msgs.scan, 'No QR code found on the visible part of the page. Scroll until the whole QR code is on screen, then try again.', 'err');
  } catch {
    say(msgs.scan, `The QR code could not be read. Try again, or copy the QR image and press ${MOD}+V here.`, 'err');
  } finally {
    scanning = false;
    scanBtn.removeAttribute('aria-busy');
    scanBtn.removeAttribute('aria-disabled');
  }
}

async function fromImage(file: Blob, where: HTMLElement) {
  say(where, 'Reading the QR image…');
  try {
    const text = await scanBlob(file);
    if (text) addQrText(text, where);
    else say(where, 'No QR code found in that picture. Try a larger or sharper screenshot of the QR code.', 'err');
  } catch (e) { say(where, (e as Error).message || 'That picture could not be read.', 'err'); }
}

function submitKey() {
  if (!keyIn.value.trim()) {
    // Usually the key was already added by pasting it; only explain when there is nothing yet.
    if (!items.length) say(msgs.key, 'Paste your 2FA secret key into the box first.', 'err');
    keyIn.focus();
    return;
  }
  if (addText(keyIn.value, msgs.key)) keyIn.value = '';
}

// ---------- rendering (DOM calls only, no HTML strings) ----------
const group = (code: string) => (code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : `${code.slice(0, 3)} ${code.slice(3)}`);
const SVG = 'http://www.w3.org/2000/svg';
const R = 18;
const C = 2 * Math.PI * R;
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls = '', text = '') => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  return e;
};
function svgEl(tag: string, attrs: Record<string, string>) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}
function icon(paths: [string, Record<string, string>][]) {
  const svg = svgEl('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' });
  for (const [tag, attrs] of paths) svg.append(svgEl(tag, attrs));
  return svg;
}
const copyIcon = () => icon([['rect', { x: '9', y: '9', width: '12', height: '12', rx: '2' }], ['path', { d: 'M5 15V5a2 2 0 0 1 2-2h10' }]]);
const xIcon = () => icon([['path', { d: 'M6 6l12 12M18 6 6 18' }]]);
const penIcon = () => icon([['path', { d: 'M4 20h4L19 9l-4-4L4 16v4Z' }], ['path', { d: 'm13.5 6.5 4 4' }]]);
const nextIcon = () => icon([['path', { d: 'M21 12a9 9 0 1 1-3-6.7L21 8' }], ['path', { d: 'M21 3v5h-5' }]]);
const setText = (node: Node, text: string) => { if (node.textContent !== text) node.textContent = text; };

/** The two halves of a card's name line: issuer (bold) and account. */
function names(a: OtpAccount) {
  if (a.issuer || a.account) return { issuer: a.issuer, acct: a.account };
  return { issuer: 'Key', acct: `ending in ${a.secret.slice(-4)}` };
}
const matches = (it: Item) => !query || `${it.account.issuer} ${it.account.account} ${it.label}`.toLowerCase().includes(query);

interface Refs { li: HTMLLIElement; code: HTMLButtonElement; nextB: HTMLElement; nextLabel: Text; tag: HTMLElement; num?: HTMLElement; bar?: SVGElement }
const refs = new Map<string, Refs>();

/** Moves a code one place up or down (rename panel buttons, Alt+arrow keys). */
function move(it: Item, to: number) {
  const from = items.indexOf(it);
  if (from < 0 || to < 0 || to >= items.length || to === from) return;
  items.splice(from, 1);
  items.splice(to, 0, it);
  void save();
  render();
  announce(`Moved to position ${to + 1} of ${items.length}.`);
}

// ---------- rename or move (dialog) ----------
const dlg = $<HTMLDialogElement>('edit-dlg');
const edIssuer = $<HTMLInputElement>('ed-issuer');
const edAcct = $<HTMLInputElement>('ed-acct');
const edUp = $<HTMLButtonElement>('ed-up');
const edDown = $<HTMLButtonElement>('ed-down');
let editItem: Item | null = null;

function updatePos() {
  if (!editItem) return;
  const at = items.indexOf(editItem);
  $('ed-pos').textContent = query ? 'Clear the search to move it.' : `Position ${at + 1} of ${items.length}`;
  edUp.disabled = !!query || at <= 0;
  edDown.disabled = !!query || at >= items.length - 1;
}
function openEditor(it: Item) {
  editItem = it;
  edIssuer.value = it.account.issuer;
  edAcct.value = it.account.account;
  updatePos();
  dlg.showModal();
  edIssuer.focus();
  edIssuer.select();
}
for (const [btn, dir] of [[edUp, -1], [edDown, 1]] as const) {
  btn.addEventListener('click', () => {
    if (!editItem) return;
    move(editItem, items.indexOf(editItem) + dir);
    updatePos();
    if (btn.disabled) (dir < 0 ? edDown : edUp).focus();
  });
}
$('ed-form').addEventListener('submit', (e) => {
  e.preventDefault();
  if (!editItem) return;
  editItem.account = { ...editItem.account, issuer: edIssuer.value.trim(), account: edAcct.value.trim() };
  void save();
  render();
  dlg.close();
  announce('Name saved.');
});
$('ed-cancel').addEventListener('click', () => dlg.close());
dlg.addEventListener('close', () => {
  const id = editItem?.id;
  editItem = null;
  if (id) (list.querySelector<HTMLElement>(`li[data-key="${id}"] [data-role="edit"]`) ?? primary()).focus();
});

let dragId: string | null = null;
const clearDrop = () => { for (const x of list.querySelectorAll('.drop-before, .drop-after')) x.classList.remove('drop-before', 'drop-after'); };

function card(it: Item): HTMLLIElement {
  const a = it.account;
  const { issuer, acct } = names(a);
  const name = [issuer, acct].filter(Boolean).join(' · ');
  const li = el('li', `display entry${a.digits >= 8 ? ' d8' : ''}`);
  li.dataset.key = it.id;

  const who = el('div', 'who');
  who.id = `who-${it.id}`;
  who.title = name;
  who.append(el('span', 'dot'));
  if (issuer) who.append(el('span', 'issuer', issuer));
  if (acct) who.append(el('span', 'acct', acct));

  const acts = el('div', 'acts');
  const ed = el('button', 'cardbtn ed');
  ed.type = 'button'; ed.title = 'Rename or move'; ed.dataset.role = 'edit';
  ed.setAttribute('aria-label', `Rename or move ${name}`);
  ed.setAttribute('aria-haspopup', 'dialog');
  ed.append(penIcon());
  ed.addEventListener('click', () => openEditor(it));
  const rm = el('button', 'cardbtn rm');
  rm.type = 'button'; rm.title = 'Remove'; rm.dataset.role = 'rm';
  rm.setAttribute('aria-label', `Remove ${name}`);
  rm.append(xIcon());
  rm.addEventListener('click', () => removeItem(it));
  acts.append(ed, rm);

  const code = el('button', 'code', '––– –––');
  code.type = 'button'; code.title = 'Click to copy'; code.dataset.role = 'code';
  code.setAttribute('aria-describedby', who.id);

  const next = el('div', 'next');
  const nextLabel = document.createTextNode(a.type === 'hotp' ? `Counter ${a.counter} · next ` : 'Next ');
  const nextB = el('b');
  const tag = el('span', 'tag', [a.period !== 30 && a.type === 'totp' ? `${a.period} s` : '', a.algorithm !== 'SHA1' ? ALGO_LABEL[a.algorithm] : ''].filter(Boolean).map((t) => ` · ${t}`).join(''));
  next.append(nextLabel, nextB, tag);

  const side = el('div', 'side');
  const r: Refs = { li, code, nextB, nextLabel, tag };
  if (a.type === 'totp') {
    const box = el('div', 'cring');
    const svg = svgEl('svg', { viewBox: '0 0 44 44', 'aria-hidden': 'true' });
    const bar = svgEl('circle', { class: 'bar', cx: '22', cy: '22', r: String(R), 'stroke-dasharray': String(C), 'stroke-dashoffset': '0' });
    svg.append(svgEl('circle', { class: 'track', cx: '22', cy: '22', r: String(R) }), bar);
    const num = el('span', 'n');
    const label = el('span', 'num');
    label.append(el('span', 'sr-only', 'New code in '), num, el('span', 'sr-only', ' seconds'));
    box.append(svg, label);
    side.append(box);
    r.num = num; r.bar = bar;
  } else {
    // HOTP codes change when used: this shows the next one.
    const nb = el('button', 'copy step-next');
    nb.type = 'button'; nb.dataset.role = 'next';
    nb.setAttribute('aria-label', `Next code for ${name}`);
    nb.append(nextIcon(), el('span', '', 'Next'));
    nb.addEventListener('click', () => {
      it.account = { ...it.account, counter: it.account.counter + 1 };
      void save();
      render();
      announce(`Counter ${it.account.counter}`);
    });
    side.append(nb);
  }
  const copy = el('button', 'copy');
  copy.type = 'button'; copy.dataset.role = 'copy';
  copy.setAttribute('aria-label', `Copy ${name} code`);
  const copyLabel = el('span', 'copy-label', 'Copy');
  copy.append(copyIcon(), copyLabel);
  side.append(copy);
  li.append(who, acts, code, next, side);
  refs.set(it.id, r);

  // Drag a card to a new place (mouse). The keyboard way is Alt+↑/↓ or the arrows in the rename panel.
  if (!query && items.length > 1) {
    li.draggable = true;
    li.addEventListener('dragstart', (e) => {
      dragId = it.id;
      e.dataTransfer?.setData('application/x-otp-card', it.id);
      if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
      li.classList.add('dragging');
    });
    li.addEventListener('dragend', () => { dragId = null; li.classList.remove('dragging'); clearDrop(); });
    li.addEventListener('dragover', (e) => {
      if (!dragId || dragId === it.id) return;
      e.preventDefault();
      const box = li.getBoundingClientRect();
      clearDrop();
      li.classList.add(e.clientY > box.top + box.height / 2 ? 'drop-after' : 'drop-before');
    });
    li.addEventListener('drop', (e) => {
      if (!dragId || dragId === it.id) return;
      e.preventDefault();
      e.stopPropagation();
      const after = li.classList.contains('drop-after');
      const dragged = items.find((x) => x.id === dragId);
      clearDrop();
      dragId = null;
      if (!dragged) return;
      const rest = items.filter((x) => x !== dragged);
      const at = rest.indexOf(it) + (after ? 1 : 0);
      move(dragged, Math.min(at, items.length - 1));
    });
  }

  const doCopy = async () => {
    const value = (code.dataset.code || '').replace(/\s/g, '');
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      announce(`Copied ${value}`);
      copy.classList.add('done');
      copyLabel.textContent = 'Copied';
      setTimeout(() => { copy.classList.remove('done'); copyLabel.textContent = 'Copy'; }, 1500);
      if (keep === 'locked') void touch().catch(() => {});
    } catch { say(msgs.list, `Could not copy automatically. Your code is ${group(value)}.`, 'err'); }
  };
  code.addEventListener('click', doCopy);
  copy.addEventListener('click', doCopy);
  return li;
}

function removeItem(it: Item) {
  const at = items.indexOf(it);
  if (at < 0) return;
  items.splice(at, 1);
  void save();
  render();
  const { issuer, acct } = names(it.account);
  const undo = sayAction(`${issuer || acct} removed.`, 'Undo', () => {
    items.splice(Math.min(at, items.length), 0, it);
    items = items.slice(0, MAX);
    void save();
    render();
    announce('Code restored');
    (list.querySelector<HTMLElement>(`li[data-key="${it.id}"] .code`) ?? primary()).focus();
  });
  undo.focus();
}

clearBtn.addEventListener('click', () => {
  const removed = items;
  items = [];
  void save();
  render();
  const undo = sayAction(removed.length === 1 ? 'Code cleared.' : `All ${removed.length} codes cleared.`, 'Undo', () => {
    items = [...removed, ...items.filter((x) => !removed.some((r) => same(r.account, x.account)))].slice(0, MAX);
    void save();
    render();
    announce('Codes restored');
    (list.querySelector<HTMLElement>('.code') ?? primary()).focus();
  });
  undo.focus();
});

searchIn.addEventListener('input', () => {
  query = searchIn.value.trim().toLowerCase();
  render();
});

// Alt+↑ / Alt+↓ on a focused card moves it.
list.addEventListener('keydown', (e) => {
  if (!e.altKey || (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') || query) return;
  const key = (e.target as HTMLElement).closest<HTMLElement>('li')?.dataset.key;
  const it = items.find((x) => x.id === key);
  if (!it) return;
  e.preventDefault();
  move(it, items.indexOf(it) + (e.key === 'ArrowUp' ? -1 : 1));
});

const updateMore = () => list.classList.toggle('more', list.scrollHeight - list.scrollTop - list.clientHeight > 2);
list.addEventListener('scroll', updateMore, { passive: true });
new ResizeObserver(updateMore).observe(list);

function render(added = 0) {
  // Keep keyboard focus on the same control of the same card when the list is redrawn.
  const active = document.activeElement as HTMLElement | null;
  const focusCard = active && list.contains(active) ? active.closest<HTMLElement>('li')?.dataset.key : undefined;
  const focusRole = active?.dataset.role;
  refs.clear();
  const shown = items.filter(matches);
  if (query && !shown.length) {
    list.replaceChildren(el('li', 'none', 'No code matches your search.'));
  } else {
    list.replaceChildren(...shown.map(card));
  }
  clearBtn.hidden = items.length === 0;
  empty.hidden = items.length > 0;
  searchBox.hidden = items.length < SEARCH_FROM && !query;
  codesLabel.textContent = items.length > 1 ? 'Your codes' : 'Your code';
  for (let i = 0; i < added; i++) list.children[i]?.classList.add('fresh');
  if (added) list.scrollTop = 0;
  if (focusCard !== undefined) {
    const li = list.querySelector<HTMLElement>(`li[data-key="${focusCard}"]`) ?? list.querySelector<HTMLElement>('li');
    const target = li?.querySelector<HTMLElement>(`[data-role="${focusRole}"]:not(:disabled)`) ?? li?.querySelector<HTMLElement>('.code');
    (target ?? primary()).focus();
  }
  updateTip();
  updateMore();
  void tick();
}

async function tick() {
  const now = Date.now();
  await Promise.all(items.map(async (it) => {
    const r = refs.get(it.id);
    if (!r) return;
    const a = it.account;
    try {
      if (a.type === 'hotp') {
        const c = await hotp(a.secret, a.counter, { digits: a.digits, algorithm: a.algorithm });
        const n = await hotp(a.secret, a.counter + 1, { digits: a.digits, algorithm: a.algorithm });
        setText(r.code, group(c)); r.code.dataset.code = c;
        setText(r.nextB, group(n));
        return;
      }
      const { code, remaining, period } = await totp(a.secret, { period: a.period, digits: a.digits, algorithm: a.algorithm, time: now });
      const next = (await totp(a.secret, { period: a.period, digits: a.digits, algorithm: a.algorithm, time: now + period * 1000 })).code;
      setText(r.code, group(code)); r.code.dataset.code = code;
      setText(r.nextB, group(next));
      r.li.classList.toggle('low', remaining <= 5);
      r.bar?.setAttribute('stroke-dashoffset', String(C * (1 - remaining / period)));
      if (r.num) setText(r.num, String(remaining));
    } catch {
      setText(r.code, 'Invalid key');
      delete r.code.dataset.code;
      setText(r.nextB, '');
    }
  }));
}
// Tick just after each whole second, so a new code shows as soon as its 30 seconds start.
function loop() { void tick(); setTimeout(loop, 1000 - (Date.now() % 1000) + 20); }

// ---------- events ----------
scanBtn.addEventListener('click', () => void scanPage());
goBtn.addEventListener('click', submitKey);
keyIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitKey(); } });
keyIn.addEventListener('input', () => { if (keyIn.hasAttribute('aria-invalid')) say(msgs.key, ''); });

document.addEventListener('paste', (e) => {
  if (state === 'locked') return; // the password field gets ordinary pasting
  const target = e.target instanceof Element ? e.target : null; // the document itself when nothing is focused
  if (target && target !== keyIn && target.closest('.search, .dlg')) return; // ordinary pasting into these fields
  const files = [...(e.clipboardData?.files ?? [])];
  const image = files.find((f) => f.type.startsWith('image/'));
  if (image) { e.preventDefault(); void fromImage(image, here()); return; }
  if (files.length) { e.preventDefault(); say(here(), 'That file is not a picture. Copy a picture of the QR code, or the key as text.', 'err'); return; }
  const text = e.clipboardData?.getData('text') ?? '';
  if (!text.trim()) return;
  // Pasting into a half-typed key: let the browser insert it; Enter or "Get code" adds it.
  if (e.target === keyIn && keyIn.value.trim()) return;
  e.preventDefault();
  const fromScan = panels.scan.contains(document.activeElement);
  if (current !== 'key') show('key', { focus: fromScan });
  const single = !/[\r\n]/.test(text.trim());
  if (addText(text, msgs.key)) keyIn.value = '';
  else if (single) keyIn.value = text.trim(); // keep what was pasted so it can be corrected
});

const hasFiles = (e: DragEvent) => [...(e.dataTransfer?.types ?? [])].includes('Files');
document.addEventListener('dragover', (e) => { if (hasFiles(e) && state !== 'locked') e.preventDefault(); });
document.addEventListener('drop', (e) => {
  if (!hasFiles(e) || state === 'locked') return; // text dropped on the key field is inserted as usual
  e.preventDefault();
  const image = [...(e.dataTransfer?.files ?? [])].find((f) => f.type.startsWith('image/'));
  if (image) void fromImage(image, here());
  else say(here(), 'That file is not a picture of a QR code.', 'err');
});

await restore();
render();
setTimeout(loop, 1000 - (Date.now() % 1000) + 20);
