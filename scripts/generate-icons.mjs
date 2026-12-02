import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

// Pure-Node zero-dependency PNG + ICO generator for PacketWeir icons
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crcBuf]);
}

function renderIconRGBA(size) {
  const rgba = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const nx = (x + 0.5) / size * 2 - 1; // -1..1
      const ny = (y + 0.5) / size * 2 - 1; // -1..1
      const idx = (y * size + x) * 4;

      // Shield silhouette: rounded top + tapered bottom
      const topOk = ny >= -0.86;
      const sideLimit = ny < 0.05 ? 0.78 : Math.max(0, 0.78 * (1 - Math.pow((ny - 0.05) / 0.88, 1.45)));
      const inShield = topOk && ny <= 0.90 && Math.abs(nx) <= sideLimit;
      const borderDist = sideLimit - Math.abs(nx);
      const isBorder = inShield && (borderDist < 0.09 || ny < -0.77 || (ny > 0.78 && Math.abs(nx) < 0.25));

      if (!inShield) {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
        continue;
      }

      // Packet-weir glowing cyan wave + horizontal weir bars inside shield
      const waveY = Math.sin(nx * 5.2) * 0.16;
      const onWave = Math.abs(ny - waveY) < 0.09 && Math.abs(nx) < 0.56;
      const onWeirBar = (Math.abs(ny + 0.34) < 0.055 || Math.abs(ny - 0.34) < 0.055) && Math.abs(nx) < 0.44;

      if (onWave) {
        rgba[idx] = 56;
        rgba[idx + 1] = 232;
        rgba[idx + 2] = 255;
        rgba[idx + 3] = 255;
      } else if (onWeirBar) {
        rgba[idx] = 16;
        rgba[idx + 1] = 185;
        rgba[idx + 2] = 129;
        rgba[idx + 3] = 255;
      } else if (isBorder) {
        rgba[idx] = 34;
        rgba[idx + 1] = 211;
        rgba[idx + 2] = 238;
        rgba[idx + 3] = 255;
      } else {
        // Deep slate-navy gradient inside shield
        const t = (ny + 1) * 0.5;
        rgba[idx] = Math.round(12 + t * 10);
        rgba[idx + 1] = Math.round(22 + t * 18);
        rgba[idx + 2] = Math.round(38 + t * 28);
        rgba[idx + 3] = 255;
      }
    }
  }
  return rgba;
}

function encodePNG(size) {
  const rgba = renderIconRGBA(size);
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0; // filter None
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", zlib.deflateSync(raw, { level: 9 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function encodeICO(png32, png128) {
  const entries = [
    { size: 32, data: png32 },
    { size: 128, data: png128 },
  ];
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // ICO
  header.writeUInt16LE(entries.length, 4);

  let offset = 6 + entries.length * 16;
  const dirBuffers = [];
  for (const e of entries) {
    const dir = Buffer.alloc(16);
    dir[0] = e.size >= 256 ? 0 : e.size;
    dir[1] = e.size >= 256 ? 0 : e.size;
    dir[2] = 0;
    dir[3] = 0;
    dir.writeUInt16LE(1, 4);
    dir.writeUInt16LE(32, 6);
    dir.writeUInt32LE(e.data.length, 8);
    dir.writeUInt32LE(offset, 12);
    offset += e.data.length;
    dirBuffers.push(dir);
  }
  return Buffer.concat([header, ...dirBuffers, ...entries.map((e) => e.data)]);
}

const outDir = path.resolve("crates/packetweir-ui/icons");
fs.mkdirSync(outDir, { recursive: true });

const png32 = encodePNG(32);
const png128 = encodePNG(128);
const png256 = encodePNG(256);
const ico = encodeICO(png32, png128);

fs.writeFileSync(path.join(outDir, "32x32.png"), png32);
fs.writeFileSync(path.join(outDir, "128x128.png"), png128);
fs.writeFileSync(path.join(outDir, "128x128@2x.png"), png256);
fs.writeFileSync(path.join(outDir, "icon.png"), png256);
fs.writeFileSync(path.join(outDir, "icon.ico"), ico);
console.log("Generated PacketWeir icons in", outDir);
