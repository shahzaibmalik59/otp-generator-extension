// Where the codes are kept. Every choice stays on this computer: storage.sync is never used and nothing is uploaded.
//   session  memory-only storage.session, forgotten when the browser quits (the default, and how version 1.0 worked)
//   device   storage.local in this browser profile, until removed
//   locked   storage.local, encrypted with a password (vault.ts). Once unlocked, the codes and the key stay in
//            memory-only storage.session until the lock time passes without use, or the browser quits.
// In a private window nothing is read or saved.
import type { OtpAccount } from '../src/lib/otp';
import { exportKey, fromB64, importKey, isSealed, seal, sealWithPassword, unsealWithPassword } from './vault';

export type Keep = 'session' | 'device' | 'locked';
export type State = 'open' | 'locked' | 'private';
export interface Item { id: string; account: OtpAccount; label: string; plain?: boolean }

export const MAX = 200;
/** Lock-time choices in minutes; 0 = only when the browser quits. */
export const LOCK_CHOICES = [5, 15, 60, 0];
export const DEFAULT_LOCK = 15;

type Api = typeof chrome;
const api: Api = ((globalThis as unknown as { browser?: Api }).browser ?? chrome);
const local = () => api.storage.local;
const session = () => api.storage.session;

export const newId = () => (crypto.randomUUID?.() ?? `${Date.now()}-${Math.random()}`);
export const validItem = (x: unknown): x is Item => {
  const a = (x as Item)?.account;
  return !!a && typeof a.secret === 'string' && /^[A-Z2-7]+$/.test(a.secret) && (a.type === 'totp' || a.type === 'hotp');
};
const clean = (saved: unknown): Item[] =>
  (Array.isArray(saved) ? saved.filter(validItem) : []).slice(0, MAX).map((it) => ({ ...it, id: it.id || newId() }));

export const sameAccount = (a: OtpAccount, b: OtpAccount) =>
  a.type === b.type && a.secret === b.secret && a.issuer === b.issuer && a.account === b.account;

export async function keepMode(): Promise<Keep> {
  const k = (await local().get('keep')).keep;
  return k === 'device' || k === 'locked' ? k : 'session';
}
export async function lockAfter(): Promise<number> {
  const m = Number((await local().get('lockAfter')).lockAfter);
  return LOCK_CHOICES.includes(m) ? m : DEFAULT_LOCK;
}
export const setLockAfter = (minutes: number) => local().set({ lockAfter: LOCK_CHOICES.includes(minutes) ? minutes : DEFAULT_LOCK });
export const hasVault = async () => isSealed((await local().get('vault')).vault);

/** Marks the codes as just used, so the lock time starts again. */
export const touch = () => session().set({ lastUsed: Date.now() });
export const lockNow = () => session().remove(['items', 'vaultKey', 'lastUsed']);

export async function load(isPrivate: boolean): Promise<{ state: State; keep: Keep; items: Item[] }> {
  const keep = await keepMode();
  if (isPrivate) return { state: 'private', keep, items: [] };
  if (keep === 'session') return { state: 'open', keep, items: clean((await session().get('items')).items) };
  if (keep === 'device') return { state: 'open', keep, items: clean((await local().get('items')).items) };
  const s = await session().get(['items', 'vaultKey', 'lastUsed']);
  const minutes = await lockAfter();
  const recent = typeof s.lastUsed === 'number' && (minutes === 0 || Date.now() - s.lastUsed < minutes * 60_000);
  if (typeof s.vaultKey === 'string' && Array.isArray(s.items) && recent) {
    await touch();
    return { state: 'open', keep, items: clean(s.items) };
  }
  await lockNow();
  return { state: 'locked', keep, items: [] };
}

export async function save(items: Item[], keep: Keep, isPrivate: boolean): Promise<void> {
  if (isPrivate) return;
  const list = items.slice(0, MAX);
  if (keep === 'session') return session().set({ items: list });
  if (keep === 'device') return local().set({ items: list });
  const raw = (await session().get('vaultKey')).vaultKey;
  const vault = (await local().get('vault')).vault;
  if (typeof raw !== 'string' || !isSealed(vault)) throw new Error('The codes are locked. Unlock them to make changes.');
  await local().set({ vault: await seal(await importKey(raw), fromB64(vault.salt), list, vault.iter) });
  await session().set({ items: list, lastUsed: Date.now() });
}

/** Opens locked codes. Throws WrongPassword for a wrong password. */
export async function unlock(password: string): Promise<Item[]> {
  const vault = (await local().get('vault')).vault;
  if (!isSealed(vault)) throw new Error('No locked codes were found on this computer.');
  const { value, key } = await unsealWithPassword<unknown>(password, vault);
  const items = clean(value);
  await session().set({ items, vaultKey: await exportKey(key), lastUsed: Date.now() });
  return items;
}

/** Checks the password of the locked codes without changing anything. Throws WrongPassword. */
export async function checkPassword(password: string): Promise<Item[]> {
  const vault = (await local().get('vault')).vault;
  if (!isSealed(vault)) throw new Error('No locked codes were found on this computer.');
  return clean((await unsealWithPassword<unknown>(password, vault)).value);
}

/**
 * Moves the codes to another way of keeping them. Locking needs the new password. Each step writes the new copy
 * before removing the old one, so an interrupted change never loses codes.
 */
export async function setKeep(next: Keep, items: Item[], password?: string): Promise<void> {
  const list = items.slice(0, MAX);
  if (next === 'locked') {
    if (!password) throw new Error('A password is needed to lock the codes.');
    const { sealed, key } = await sealWithPassword(password, list);
    await local().set({ vault: sealed, keep: 'locked' });
    await session().set({ items: list, vaultKey: await exportKey(key), lastUsed: Date.now() });
    await local().remove('items');
    return;
  }
  if (next === 'device') {
    await local().set({ items: list, keep: 'device' });
    await local().remove('vault');
    await session().remove(['items', 'vaultKey', 'lastUsed']);
    return;
  }
  await session().set({ items: list });
  await local().set({ keep: 'session' });
  await local().remove(['items', 'vault']);
  await session().remove(['vaultKey', 'lastUsed']);
}

/** Removes every code this extension keeps on this computer, locked ones included. */
export async function eraseAll(): Promise<void> {
  await local().remove(['items', 'vault']);
  await local().set({ keep: 'session' });
  await session().remove(['items', 'vaultKey', 'lastUsed']);
}
