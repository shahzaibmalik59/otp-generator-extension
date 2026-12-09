// Web Worker: decodes QR codes off the popup's main thread, so the popup and its countdowns keep running.
import { findQr } from './qr-scan';

const canvas = new OffscreenCanvas(1, 1);
const ctx = canvas.getContext('2d', { willReadFrequently: true })!;

self.onmessage = (e: MessageEvent<{ id: number; bitmap: ImageBitmap }>) => {
  const { id, bitmap } = e.data;
  try {
    self.postMessage({ id, text: findQr(bitmap, { canvas, ctx }) });
  } catch (err) {
    self.postMessage({ id, error: String((err as Error)?.message || err) });
  } finally {
    bitmap.close();
  }
};
