// Reads a QR code from a screenshot (data URL) or a pasted/dropped picture. The search runs in qr-worker.ts, so the
// popup never freezes; jsQR is bundled only into the worker (every supported browser runs module workers).

const UNREADABLE = 'That picture could not be read. Try a PNG or JPG screenshot of the QR code.';
const TIMEOUT = 20000;

let worker: Worker | null = null;
let seq = 0;

const loadImage = (src: string) => new Promise<HTMLImageElement>((resolve, reject) => {
  const img = new Image();
  img.onload = () => resolve(img);
  img.onerror = () => reject(new Error(UNREADABLE));
  img.src = src;
});

/** createImageBitmap, with a detour through <img> for SVG and other formats it cannot open directly. */
async function toBitmap(blob: Blob): Promise<ImageBitmap> {
  try {
    return await createImageBitmap(blob);
  } catch {
    const url = URL.createObjectURL(blob);
    try {
      const img = await loadImage(url);
      // An SVG may have no size of its own; draw it large enough for a QR code to be readable.
      const w = img.naturalWidth || 1024, h = img.naturalHeight || 1024;
      const k = blob.type.includes('svg') ? Math.max(1, 1024 / Math.max(w, h)) : 1;
      const c = document.createElement('canvas');
      c.width = Math.round(w * k); c.height = Math.round(h * k);
      const g = c.getContext('2d')!;
      g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
      g.drawImage(img, 0, 0, c.width, c.height);
      return await createImageBitmap(c);
    } catch {
      throw new Error(UNREADABLE);
    } finally {
      URL.revokeObjectURL(url);
    }
  }
}

function inWorker(bitmap: ImageBitmap): Promise<string | null> {
  worker ??= new Worker(new URL('./qr-worker.ts', import.meta.url), { type: 'module' });
  const w = worker;
  const id = ++seq;
  return new Promise((resolve, reject) => {
    const stop = () => { clearTimeout(timer); w.removeEventListener('message', onMessage); w.removeEventListener('error', onError); };
    const onMessage = (e: MessageEvent) => {
      if (e.data?.id !== id) return;
      stop();
      if (e.data.error) reject(new Error(e.data.error)); else resolve(e.data.text ?? null);
    };
    const onError = (e: Event) => { stop(); e.preventDefault(); worker = null; reject(new Error('worker')); };
    // A search that takes this long will not succeed; give up so the popup can say so.
    const timer = setTimeout(() => { stop(); w.terminate(); worker = null; resolve(null); }, TIMEOUT);
    w.addEventListener('message', onMessage);
    w.addEventListener('error', onError);
    w.postMessage({ id, bitmap }, [bitmap]);
  });
}

/** Text of the 2FA QR code in the picture (or of another QR code when there is no 2FA one), or null. */
export async function scanBlob(blob: Blob): Promise<string | null> {
  try {
    return await inWorker(await toBitmap(blob));
  } catch (e) {
    if ((e as Error).message !== 'worker') throw e;
    throw new Error('The QR reader could not start. Close the popup, open it again and retry.');
  }
}

export async function scanDataUrl(dataUrl: string): Promise<string | null> {
  return scanBlob(await (await fetch(dataUrl)).blob());
}
