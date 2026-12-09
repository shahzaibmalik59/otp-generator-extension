// OTP Generator extension settings page: how long codes are kept, the password lock, backup files and erasing.
// Everything happens in this browser; the page makes no network requests.
import { MAX, checkPassword, eraseAll, load, lockAfter, lockNow, newId, sameAccount, save, setKeep, setLockAfter, unlock, type Item, type Keep } from './store';
import { MIN_PASSWORD, WrongPassword, type Sealed } from './vault';
import { exportEncrypted, exportLinks, exportPlain, fileName, readEncrypted, readImport, type Entry, type ImportRead } from './backup';

type Api = typeof chrome;
const api: Api = ((globalThis as unknown as { browser?: Api }).browser ?? chrome);
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

let keep: Keep = 'session';
let locked = false;
let items: Item[] = [];
/** The choice waiting for a password (lock, or remove the lock). */
let pending: Keep | null = null;
/** An encrypted backup waiting for its password. */
let pendingBackup: Sealed | null = null;

const KEEP_LABEL: Record<Keep, string> = {
  session: 'kept until you quit the browser',
  device: 'saved on this computer',
  locked: 'saved on this computer, locked with your password',
};

function say(id: string, text: string, kind: '' | 'ok' | 'err' = '') {
  const m = $(id);
  m.textContent = text;
  m.className = `msg ${kind}`.trim();
}
function busy(btn: HTMLButtonElement | null, on: boolean) {
  if (!btn) return;
  if (on) btn.setAttribute('aria-busy', 'true'); else btn.removeAttribute('aria-busy');
  btn.disabled = on;
}
const submitter = (f: HTMLFormElement) => f.querySelector<HTMLButtonElement>('button[type="submit"]');
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** Marks password fields as invalid (or not) so screen readers and the red border agree with the message. */
function invalid(fields: HTMLInputElement[], on: boolean) {
  for (const f of fields) { if (on) f.setAttribute('aria-invalid', 'true'); else f.removeAttribute('aria-invalid'); }
}
function newPasswordProblem(a: HTMLInputElement, b: HTMLInputElement): string {
  if (a.value.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (a.value !== b.value) return 'The two passwords are not the same.';
  return '';
}

// ---------- page state ----------
function render() {
  $('status').textContent = locked
    ? 'Your codes are locked'
    : `${plural(items.length, 'code')} · ${KEEP_LABEL[keep]}`;
  $('sec-unlock').hidden = !locked;
  ($('keep-set') as HTMLFieldSetElement).disabled = locked;
  ($('export-set') as HTMLFieldSetElement).disabled = locked;
  ($('import-set') as HTMLFieldSetElement).disabled = locked;
  for (const r of document.querySelectorAll<HTMLInputElement>('input[name="keep"]')) r.checked = r.value === (pending ?? keep);
  $('pw-new').hidden = pending !== 'locked';
  $('pw-off').hidden = !(keep === 'locked' && pending !== null && pending !== 'locked');
  $('lock-opts').hidden = keep !== 'locked' || locked || pending !== null;
  const fmt = document.querySelector<HTMLInputElement>('input[name="fmt"]:checked')?.value;
  $('exp-pw').hidden = fmt !== 'enc';
  $('exp-warn').hidden = fmt === 'enc';
}

async function refresh() {
  const r = await load(false);
  keep = r.keep;
  locked = r.state === 'locked';
  items = r.items;
  ($('lock-after') as HTMLSelectElement).value = String(await lockAfter());
  render();
}

// ---------- unlock ----------
$('unlock-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $<HTMLInputElement>('unlock-pw');
  const btn = submitter(e.target as HTMLFormElement);
  if (!pw.value) { say('msg-unlock', 'Enter your password.', 'err'); invalid([pw], true); pw.focus(); return; }
  busy(btn, true);
  say('msg-unlock', 'Unlocking…');
  try {
    items = await unlock(pw.value);
    locked = false;
    pw.value = '';
    invalid([pw], false);
    say('msg-unlock', '');
    render();
    say('msg-keep', 'Unlocked.', 'ok');
    document.querySelector<HTMLInputElement>('input[name="keep"]:checked')?.focus();
  } catch (err) {
    say('msg-unlock', err instanceof WrongPassword ? 'That password is not right. Try again.' : (err as Error).message, 'err');
    invalid([pw], true);
    pw.select();
  } finally { busy(btn, false); }
});

// ---------- keep your codes ----------
for (const r of document.querySelectorAll<HTMLInputElement>('input[name="keep"]')) {
  r.addEventListener('change', async () => {
    const next = r.value as Keep;
    say('msg-keep', '');
    if (next === keep) { pending = null; render(); return; }
    if (next === 'locked' || keep === 'locked') {
      // Locking needs a new password; leaving the lock needs the current one.
      pending = next;
      render();
      $<HTMLInputElement>(next === 'locked' ? 'pw-new-1' : 'pw-off-1').focus();
      return;
    }
    try {
      await setKeep(next, items);
      keep = next;
      pending = null;
      render();
      say('msg-keep', next === 'device' ? 'Done. Your codes are now saved on this computer.' : 'Done. Your codes are now kept only until you quit the browser.', 'ok');
    } catch { say('msg-keep', 'That could not be changed. Try again.', 'err'); await refresh(); }
  });
}
for (const id of ['pw-new', 'pw-off']) {
  $(id).querySelector('[data-cancel]')!.addEventListener('click', () => {
    pending = null;
    for (const f of $(id).querySelectorAll('input')) { f.value = ''; f.removeAttribute('aria-invalid'); }
    say('msg-keep', '');
    render();
    document.querySelector<HTMLInputElement>('input[name="keep"]:checked')?.focus();
  });
}

$('pw-new').addEventListener('submit', async (e) => {
  e.preventDefault();
  const a = $<HTMLInputElement>('pw-new-1'), b = $<HTMLInputElement>('pw-new-2');
  const problem = newPasswordProblem(a, b);
  invalid([a, b], !!problem);
  if (problem) { say('msg-keep', problem, 'err'); (a.value.length < MIN_PASSWORD ? a : b).focus(); return; }
  const btn = submitter(e.target as HTMLFormElement);
  busy(btn, true);
  say('msg-keep', 'Encrypting your codes…');
  try {
    await setKeep('locked', items, a.value);
    keep = 'locked';
    pending = null;
    a.value = ''; b.value = '';
    render();
    say('msg-keep', 'Done. Your codes are now encrypted with your password. The extension asks for it after the browser restarts or when the codes have not been used for a while.', 'ok');
    $<HTMLSelectElement>('lock-after').focus();
  } catch { say('msg-keep', 'The codes could not be locked. Try again.', 'err'); }
  finally { busy(btn, false); }
});

$('pw-off').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $<HTMLInputElement>('pw-off-1');
  const btn = submitter(e.target as HTMLFormElement);
  if (!pw.value) { say('msg-keep', 'Enter your current password.', 'err'); invalid([pw], true); pw.focus(); return; }
  busy(btn, true);
  try {
    const current = await checkPassword(pw.value);
    const next = pending === 'session' ? 'session' : 'device';
    await setKeep(next, current);
    items = current;
    keep = next;
    pending = null;
    pw.value = '';
    invalid([pw], false);
    render();
    say('msg-keep', next === 'device' ? 'Done. The lock is off; your codes are saved on this computer without a password.' : 'Done. The lock is off; your codes are kept only until you quit the browser.', 'ok');
  } catch (err) {
    say('msg-keep', err instanceof WrongPassword ? 'That password is not right.' : (err as Error).message, 'err');
    invalid([pw], true);
    pw.select();
  } finally { busy(btn, false); }
});

$('lock-after').addEventListener('change', async () => {
  const minutes = Number($<HTMLSelectElement>('lock-after').value);
  await setLockAfter(minutes);
  say('msg-keep', minutes ? `Saved. The codes lock after ${minutes === 60 ? '1 hour' : `${minutes} minutes`} without use.` : 'Saved. The codes lock when the browser quits.', 'ok');
});
$('lock-now').addEventListener('click', async () => {
  await lockNow();
  locked = true;
  items = [];
  render();
  say('msg-keep', 'Locked.', 'ok');
  $<HTMLInputElement>('unlock-pw').focus();
});
$('pw-change-open').addEventListener('click', () => {
  const f = $('pw-change');
  f.hidden = !f.hidden;
  $('pw-change-open').setAttribute('aria-expanded', String(!f.hidden));
  if (!f.hidden) $<HTMLInputElement>('pw-cur').focus();
});
$('pw-change').addEventListener('submit', async (e) => {
  e.preventDefault();
  const cur = $<HTMLInputElement>('pw-cur'), a = $<HTMLInputElement>('pw-chg-1'), b = $<HTMLInputElement>('pw-chg-2');
  if (!cur.value) { say('msg-keep', 'Enter your current password.', 'err'); invalid([cur], true); cur.focus(); return; }
  const problem = newPasswordProblem(a, b);
  invalid([a, b], !!problem);
  if (problem) { say('msg-keep', problem, 'err'); (a.value.length < MIN_PASSWORD ? a : b).focus(); return; }
  const btn = submitter(e.target as HTMLFormElement);
  busy(btn, true);
  try {
    const current = await checkPassword(cur.value);
    await setKeep('locked', current, a.value);
    items = current;
    for (const f of [cur, a, b]) { f.value = ''; f.removeAttribute('aria-invalid'); }
    $('pw-change').hidden = true;
    $('pw-change-open').setAttribute('aria-expanded', 'false');
    say('msg-keep', 'Done. Your password has been changed.', 'ok');
    $('pw-change-open').focus();
  } catch (err) {
    say('msg-keep', err instanceof WrongPassword ? 'The current password is not right.' : (err as Error).message, 'err');
    if (err instanceof WrongPassword) { invalid([cur], true); cur.select(); }
  } finally { busy(btn, false); }
});

// ---------- backup: save a file ----------
for (const r of document.querySelectorAll<HTMLInputElement>('input[name="fmt"]')) r.addEventListener('change', () => { say('msg-export', ''); render(); });

function download(text: string, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.hidden = true;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
const entries = (): Entry[] => items.map((it) => ({ account: it.account, label: it.label }));

$('export').addEventListener('click', async () => {
  const btn = $<HTMLButtonElement>('export');
  if (!items.length) { say('msg-export', 'There are no codes to back up yet. Add some in the extension first.', 'err'); return; }
  const fmt = document.querySelector<HTMLInputElement>('input[name="fmt"]:checked')?.value ?? 'enc';
  try {
    if (fmt === 'enc') {
      const a = $<HTMLInputElement>('exp-pw-1'), b = $<HTMLInputElement>('exp-pw-2');
      const problem = newPasswordProblem(a, b);
      invalid([a, b], !!problem);
      if (problem) { say('msg-export', problem, 'err'); (a.value.length < MIN_PASSWORD ? a : b).focus(); return; }
      busy(btn, true);
      say('msg-export', 'Encrypting…');
      download(await exportEncrypted(entries(), a.value), fileName('json'), 'application/json');
      a.value = ''; b.value = '';
    } else if (fmt === 'plain') {
      download(exportPlain(entries()), fileName('json'), 'application/json');
    } else {
      download(exportLinks(entries()), fileName('txt'), 'text/plain');
    }
    say('msg-export', `Saved ${plural(items.length, 'code')} to your Downloads folder${fmt === 'enc' ? '. You need the file’s password to open it.' : '.'}`, 'ok');
  } catch { say('msg-export', 'The backup could not be made. Try again.', 'err'); }
  finally { busy(btn, false); }
});

// ---------- backup: import ----------
async function merge(found: Entry[], from: string, notes: string[]) {
  let dup = 0;
  const fresh: Item[] = [];
  for (const e of found) {
    if (items.some((x) => sameAccount(x.account, e.account)) || fresh.some((x) => sameAccount(x.account, e.account))) { dup++; continue; }
    fresh.push({ id: newId(), account: e.account, label: e.label });
  }
  const room = Math.max(0, MAX - items.length);
  const added = fresh.slice(0, room);
  items = [...items, ...added]; // imported codes go to the end, after the ones already here
  await save(items, keep, false);
  render();
  const parts = [added.length ? `Added ${plural(added.length, 'code')} from ${from === 'pasted' ? 'the pasted lines' : `the ${from} file`}.` : 'No new codes were added.'];
  if (dup) parts.push(`${plural(dup, 'code was', 'codes were')} already here.`);
  if (fresh.length > added.length) parts.push(`${fresh.length - added.length} did not fit: the extension keeps up to ${MAX} codes.`);
  parts.push(...notes);
  if (added.length && keep === 'session') parts.push('They are kept until you quit the browser; choose “On this computer” above to keep them longer.');
  say('msg-import', parts.join(' '), added.length ? 'ok' : '');
}

async function handle(read: ImportRead) {
  if (read.kind === 'error') { say('msg-import', read.message, 'err'); return; }
  if (read.kind === 'password') {
    pendingBackup = read.sealed;
    $('imp-pw').hidden = false;
    say('msg-import', '');
    $<HTMLInputElement>('imp-pw-1').focus();
    return;
  }
  await merge(read.result.entries, read.result.from, read.result.notes);
}

$<HTMLInputElement>('import-file').addEventListener('change', async (e) => {
  const input = e.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = ''; // the same file can be chosen again
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) { say('msg-import', 'This file is too large to be a 2FA backup (over 5 MB).', 'err'); return; }
  try { await handle(readImport(await file.text())); } catch { say('msg-import', 'This file could not be read.', 'err'); }
});
$('paste-open').addEventListener('click', () => {
  const p = $('paste-panel');
  p.hidden = !p.hidden;
  $('paste-open').setAttribute('aria-expanded', String(!p.hidden));
  if (!p.hidden) $<HTMLTextAreaElement>('import-text').focus();
});
$('import-paste').addEventListener('click', async () => {
  const t = $<HTMLTextAreaElement>('import-text');
  const read = readImport(t.value);
  await handle(read);
  if (read.kind === 'ok') t.value = '';
});
$('imp-pw').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $<HTMLInputElement>('imp-pw-1');
  if (!pendingBackup) return;
  if (!pw.value) { say('msg-import', 'Enter the backup’s password.', 'err'); invalid([pw], true); pw.focus(); return; }
  const btn = submitter(e.target as HTMLFormElement);
  busy(btn, true);
  say('msg-import', 'Opening the backup…');
  try {
    const read = await readEncrypted(pendingBackup, pw.value);
    pendingBackup = null;
    pw.value = '';
    invalid([pw], false);
    $('imp-pw').hidden = true;
    await handle(read);
  } catch (err) {
    say('msg-import', err instanceof WrongPassword ? 'That password is not right for this backup.' : (err as Error).message, 'err');
    invalid([pw], true);
    pw.select();
  } finally { busy(btn, false); }
});
$('imp-pw').querySelector('[data-cancel]')!.addEventListener('click', () => {
  pendingBackup = null;
  $<HTMLInputElement>('imp-pw-1').value = '';
  $('imp-pw').hidden = true;
  say('msg-import', '');
});

// ---------- remove all codes (two clicks) ----------
let armTimer = 0;
$('erase').addEventListener('click', async () => {
  const btn = $<HTMLButtonElement>('erase');
  if (btn.dataset.armed !== 'true') {
    btn.dataset.armed = 'true';
    btn.textContent = 'Click again to remove all codes';
    say('msg-erase', 'This removes every code from this computer and can’t be undone.', 'err');
    armTimer = window.setTimeout(() => { btn.dataset.armed = 'false'; btn.textContent = 'Remove all codes'; say('msg-erase', ''); }, 6000);
    return;
  }
  clearTimeout(armTimer);
  btn.dataset.armed = 'false';
  btn.textContent = 'Remove all codes';
  await eraseAll();
  pending = null;
  pendingBackup = null;
  await refresh();
  say('msg-erase', 'All codes were removed from this computer.', 'ok');
});

// ---------- start ----------
$('version').textContent = `OTP Generator ${api.runtime.getManifest().version}`;
await refresh();
if (location.hash === '#forgot') {
  $('forgot-note').hidden = false;
  $('sec-erase').scrollIntoView({ block: 'center' });
  $('erase').focus();
}
