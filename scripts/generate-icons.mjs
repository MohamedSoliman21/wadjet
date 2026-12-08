import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const iconsDir = resolve(__dirname, '../public/icons');

// Pure-Node PNG encoder for deterministic extension icons (no native deps required)
function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) {
    c ^= byte;
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  const combined = Buffer.concat([typeBuf, data]);
  crcBuf.writeUInt32BE(crc32(combined), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function encodePNG(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const raw = Buffer.alloc(height * (1 + width * 4));
  for (let y = 0; y < height; y++) {
    const rowStart = y * (1 + width * 4);
    raw[rowStart] = 0; // filter None
    rgba.copy(raw, rowStart + 1, y * width * 4, (y + 1) * width * 4);
  }

  const compressed = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function cubicBezier(p0, p1, p2, p3, t) {
  const u = 1 - t;
  return u * u * u * p0 + 3 * u * u * t * p1 + 3 * u * t * t * p2 + t * t * t * p3;
}

// Exact SVG shield path: M64 8 C48 15 30 19 16 20 V63 C16 91 37 110 64 120 ...
// Precompute lookup for topY(ax) and bottomHalfWidth(ny) in normalized [-1, 1] coords
function getShieldTopY(ax) {
  const targetX = 64 + Math.min(0.75, ax) * 64;
  let lo = 0, hi = 1;
  for (let i = 0; i < 16; i++) {
    const mid = (lo + hi) * 0.5;
    if (cubicBezier(64, 80, 98, 112, mid) < targetX) lo = mid;
    else hi = mid;
  }
  const y = cubicBezier(8, 15, 19, 20, (lo + hi) * 0.5);
  return (y - 64) / 64;
}

function computeShieldHalfWidth(ax, ny) {
  if (ny < -0.875 || ny > 0.875) {
    return -1;
  }
  if (ny <= -0.015625) {
    if (ax > 0.75) return 0.75;
    return ny < getShieldTopY(ax) ? -1 : 0.75;
  }
  // Bottom curve: y from 63 (-0.015625) to 120 (0.875)
  const targetY = 64 + ny * 64;
  let lo = 0, hi = 1;
  for (let i = 0; i < 16; i++) {
    const mid = (lo + hi) * 0.5;
    if (cubicBezier(63, 91, 110, 120, mid) < targetY) lo = mid;
    else hi = mid;
  }
  const x = cubicBezier(112, 112, 91, 64, (lo + hi) * 0.5);
  return (x - 64) / 64;
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) return Math.hypot(px - x1, py - y1);
  const t = Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / lenSq));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function sampleEmblemColor(nx, ny) {
  // Eye of Horus (Wedjat) emblem centered around (0, -0.08)
  const ey = ny + 0.08;
  const ex = nx;

  // Brow arc above the eye
  if (Math.abs(ex) <= 0.48) {
    const browY = -0.34 + 0.14 * Math.pow(ex / 0.48, 2);
    if (Math.abs(ey - browY) <= 0.036) {
      return [52, 211, 153, 255]; // #34D399
    }
  }

  // Almond eye outline
  if (Math.abs(ex) <= 0.46) {
    const eyeH = 0.25 * Math.max(0, 1 - Math.pow(ex / 0.46, 2));
    const innerEyeH = 0.165 * Math.max(0, 1 - Math.pow(ex / 0.38, 2));
    if (Math.abs(ey) <= eyeH && Math.abs(ey) >= innerEyeH) {
      return [52, 211, 153, 255];
    }
  }

  // Iris & pupil
  const dist = Math.hypot(ex, ey);
  if (dist <= 0.14) {
    return dist <= 0.06 ? [236, 254, 255, 255] : [16, 185, 129, 255];
  }

  // Wedjat vertical tear drop
  if (distToSegment(ex, ey, 0, 0.23, 0, 0.54) <= 0.036) {
    return [52, 211, 153, 255];
  }

  // Wedjat falcon cheek spiral
  if (
    distToSegment(ex, ey, 0.14, 0.22, 0.36, 0.42) <= 0.036 ||
    distToSegment(ex, ey, 0.36, 0.42, 0.48, 0.34) <= 0.036
  ) {
    return [16, 185, 129, 255];
  }

  return null;
}

function samplePoint(nx, ny) {
  // Normalized coordinates in [-1, 1]
  // Rounded shield polygon shape:
  // Top curve near ny = -0.82, sides at |nx| = 0.78 tapering down to point at (0, 0.88)
  const ax = Math.abs(nx);
  const shieldHalfWidth = computeShieldHalfWidth(ax, ny);

  const insideOuter = shieldHalfWidth > 0 && ax <= shieldHalfWidth;
  if (!insideOuter) {
    return [0, 0, 0, 0];
  }

  // Inner border thickness (uniform perpendicular width matching SVG stroke-width="7")
  const border = 0.11;
  const sideInset = ny > -0.015625 ? border * 1.25 : border;
  const insideInner =
    ny >= getShieldTopY(ax) + border &&
    ax <= Math.max(0, shieldHalfWidth - sideInset);

  if (!insideInner) {
    // Emerald / Teal metallic border gradient (#10B981 -> #0F766E)
    const g = Math.max(0, Math.min(1, (ny + 0.875) / 1.75));
    const r = Math.round(16 * (1 - g) + 15 * g);
    const gr = Math.round(185 * (1 - g) + 118 * g);
    const b = Math.round(129 * (1 - g) + 110 * g);
    return [r, gr, b, 255];
  }

  const emblemColor = sampleEmblemColor(nx, ny);
  if (emblemColor) {
    return emblemColor;
  }

  // Inside shield: Deep Navy gradient (#0B1221 -> #162544)
  const bgG = Math.max(0, Math.min(1, (ny + 0.75) / 1.5));
  let r = Math.round(15 * (1 - bgG) + 10 * bgG);
  let g = Math.round(27 * (1 - bgG) + 18 * bgG);
  let b = Math.round(51 * (1 - bgG) + 36 * bgG);

  // Subtle vertical split highlight on left half
  if (nx < 0) {
    r += 4;
    g += 7;
    b += 12;
  }

  return [r, g, b, 255];
}

// Render Wadjet Shield + Sentinel Eye emblem with 4x supersampling anti-aliasing
function renderWadjetIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const samples = 4;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let sr = 0, sg = 0, sb = 0, sa = 0;
      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const px = (x + (sx + 0.5) / samples) / size * 2 - 1;
          const py = (y + (sy + 0.5) / samples) / size * 2 - 1;
          const [r, g, b, a] = samplePoint(px, py);
          sr += r * (a / 255);
          sg += g * (a / 255);
          sb += b * (a / 255);
          sa += a;
        }
      }
      const n = samples * samples;
      const outA = Math.round(sa / n);
      const idx = (y * size + x) * 4;
      if (outA > 0) {
        rgba[idx] = Math.min(255, Math.round((sr / n) / (outA / 255)));
        rgba[idx + 1] = Math.min(255, Math.round((sg / n) / (outA / 255)));
        rgba[idx + 2] = Math.min(255, Math.round((sb / n) / (outA / 255)));
        rgba[idx + 3] = outA;
      } else {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
      }
    }
  }

  return encodePNG(size, size, rgba);
}

mkdirSync(iconsDir, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  const png = renderWadjetIcon(size);
  writeFileSync(resolve(iconsDir, `icon${size}.png`), png);
  console.log(`[Wadjet] Generated icon${size}.png (${png.length} bytes)`);
}
