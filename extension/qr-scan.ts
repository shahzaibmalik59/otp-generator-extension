// Finds a 2FA QR code in an image with jsQR (the same decoder as the website). Used by qr-worker.ts, so the search
// never freezes the popup, and as a fallback on the page itself.
import jsQR from 'jsqr';

/** otpauth:// and Google Authenticator export links are the only QR codes this extension can use. */
export const is2fa = (text: string) => /^\s*otpauth(-migration)?:/i.test(text);

// The parts of a 2D canvas context used here: the same in a worker (OffscreenCanvas) and on the page (<canvas>).
interface Ctx2D {
  fillStyle: string | object;
  fillRect(x: number, y: number, w: number, h: number): void;
  drawImage(img: CanvasImageSource, sx: number, sy: number, sw: number, sh: number, dx: number, dy: number, dw: number, dh: number): void;
  getImageData(x: number, y: number, w: number, h: number): ImageData;
  beginPath(): void; moveTo(x: number, y: number): void; lineTo(x: number, y: number): void; closePath(): void; fill(): void;
}
export interface Surface { canvas: { width: number; height: number }; ctx: Ctx2D }
type Img = CanvasImageSource & { width: number; height: number };

/**
 * Text of the first 2FA QR code in the image. When the image only has other QR codes (an app-store link, Wi-Fi…),
 * the text of the first one, so the popup can say what it found; null when there is no QR code at all.
 * A non-2FA code does not stop the search: a page may show an app link next to the 2FA code.
 */
export function findQr(img: Img, surface: Surface): string | null {
  const W = img.width, H = img.height;
  let other: string | null = null;
  const scan = (sx: number, sy: number, sw: number, sh: number, scale: number, invert: boolean): string | null => {
    const cw = Math.round(sw * scale), ch = Math.round(sh * scale);
    if (cw < 40 || ch < 40 || cw * ch > 12e6) return null;
    const { canvas, ctx } = surface;
    canvas.width = cw; canvas.height = ch;
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, cw, ch);
    ctx.drawImage(img, sx, sy, sw, sh, 0, 0, cw, ch);
    // jsQR reads one code per call and keeps picking the same one, so a code that is not for 2FA (an app-store link
    // next to the 2FA code) is painted over and the same picture is searched again.
    for (let round = 0; round < 4; round++) {
      const hit = jsQR(ctx.getImageData(0, 0, cw, ch).data, cw, ch, { inversionAttempts: invert ? 'attemptBoth' : 'dontInvert' });
      if (!hit?.data) return null;
      if (is2fa(hit.data)) return hit.data;
      other ??= hit.data;
      const l = hit.location;
      const pts = [l.topLeftCorner, l.topRightCorner, l.bottomRightCorner, l.bottomLeftCorner];
      const mx = pts.reduce((s, q) => s + q.x, 0) / 4, my = pts.reduce((s, q) => s + q.y, 0) / 4;
      ctx.fillStyle = '#fff';
      ctx.beginPath();
      pts.forEach((q, i) => { const x = mx + (q.x - mx) * 1.2, y = my + (q.y - my) * 1.2; if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y); });
      ctx.closePath();
      ctx.fill();
    }
    return null;
  };

  // 1. The whole image. Photos larger than 12 MP start smaller; small pictures are also tried enlarged.
  const s0 = Math.min(1, Math.sqrt(12e6 / (W * H)));
  const passes = [s0, s0 / 2, ...(Math.max(W, H) < 600 ? [2, 3] : [])];
  for (const s of passes) { const hit = scan(0, 0, W, H, s, true); if (hit) return hit; }

  // 2. Overlapping tiles of half the width and height, where a small code takes up more of the picture.
  // Enlarged 2x only for screenshots of a normal-density screen; on a high-DPI screen the code already has the pixels.
  const tw = W / 2, th = H / 2;
  const tileScales = W * H * s0 * s0 <= 3.2e6 ? [s0, 2 * s0] : [s0];
  for (const s of tileScales) {
    for (const fy of [0, 0.25, 0.5]) {
      for (const fx of [0, 0.25, 0.5]) {
        const hit = scan(W * fx, H * fy, tw, th, s, false);
        if (hit) return hit;
      }
    }
  }
  return other;
}
