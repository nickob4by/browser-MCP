/**
 * Pure Node.js PNG icon generator (zero external dependencies).
 * Renders 16x16, 48x48, and 128x128 RGBA PNG icons for Browser MCP.
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, "..", "extension", "icons");

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", compressed),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function clamp(v) {
  return Math.max(0, Math.min(1, v));
}

function smoothstep(edge0, edge1, x) {
  const t = clamp((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

function sdRoundedBox(px, py, bx, by, r) {
  const qx = Math.abs(px) - bx + r;
  const qy = Math.abs(py) - by + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

function samplePixel(u, v) {
  // Normalized coords in [-1, 1]
  const x = u * 2 - 1;
  const y = v * 2 - 1;

  // Outer squircle badge
  const dTile = sdRoundedBox(x, y, 0.9, 0.9, 0.34);
  if (dTile > 0.02) return [0, 0, 0, 0];
  const tileAlpha = 1 - smoothstep(-0.02, 0.02, dTile);

  // Indigo -> Violet gradient background
  const grad = clamp((u + v) * 0.5);
  let r = 49 + (99 - 49) * grad;
  let g = 46 + (102 - 46) * grad;
  let b = 129 + (241 - 129) * grad;

  // Subtle top highlight
  const glow = Math.exp(-((x + 0.25) ** 2 + (y + 0.35) ** 2) * 2.2) * 0.18;
  r += (255 - r) * glow;
  g += (255 - g) * glow;
  b += (255 - b) * glow;

  // White browser window outline
  const dWinOuter = sdRoundedBox(x, y, 0.58, 0.46, 0.14);
  const dWinInner = sdRoundedBox(x, y - 0.05, 0.46, 0.29, 0.07);
  const inWinFrame = (1 - smoothstep(-0.02, 0.02, dWinOuter)) * smoothstep(-0.02, 0.02, dWinInner);
  const topBar = (1 - smoothstep(-0.02, 0.02, dWinOuter)) * (1 - smoothstep(-0.32, -0.28, y));
  const winMask = clamp(Math.max(inWinFrame, topBar));

  r = r * (1 - winMask) + 248 * winMask;
  g = g * (1 - winMask) + 250 * winMask;
  b = b * (1 - winMask) + 255 * winMask;

  // Mint/Emerald MCP bridge node in center of browser window
  const dNode = Math.hypot(x, y - 0.07) - 0.16;
  const nodeAlpha = 1 - smoothstep(-0.02, 0.02, dNode);
  r = r * (1 - nodeAlpha) + 52 * nodeAlpha;
  g = g * (1 - nodeAlpha) + 211 * nodeAlpha;
  b = b * (1 - nodeAlpha) + 153 * nodeAlpha;

  return [Math.round(r), Math.round(g), Math.round(b), Math.round(tileAlpha * 255)];
}

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const samples = 4;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let sr = 0;
      let sg = 0;
      let sb = 0;
      let sa = 0;
      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          const u = (x + (sx + 0.5) / samples) / size;
          const v = (y + (sy + 0.5) / samples) / size;
          const [pr, pg, pb, pa] = samplePixel(u, v);
          sr += pr;
          sg += pg;
          sb += pb;
          sa += pa;
        }
      }
      const n = samples * samples;
      const idx = (y * size + x) * 4;
      rgba[idx] = Math.round(sr / n);
      rgba[idx + 1] = Math.round(sg / n);
      rgba[idx + 2] = Math.round(sb / n);
      rgba[idx + 3] = Math.round(sa / n);
    }
  }
  return encodePng(size, size, rgba);
}

fs.mkdirSync(OUT_DIR, { recursive: true });
for (const size of [16, 48, 128]) {
  const outPath = path.join(OUT_DIR, `icon-${size}.png`);
  fs.writeFileSync(outPath, renderIcon(size));
  console.log(`Generated ${outPath}`);
}
