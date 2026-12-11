import zlib from 'node:zlib';
import { crc32 } from './zip.js';

const PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

/**
 * Encodes an RGBA pixel buffer into a valid PNG Buffer.
 * @param {number} width
 * @param {number} height
 * @param {Uint8Array} rgba
 * @returns {Buffer}
 */
export function encodePng(width, height, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type: RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type None
    raw.set(rgba.subarray(y * stride, (y + 1) * stride), rowStart + 1);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    PNG_SIG,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

/**
 * Draws a crisp default icon (navy tile with red/blue accent stripes) for Apple Wallet passes.
 * @param {number} size
 * @returns {Buffer}
 */
export function generateDefaultIconPng(size) {
  const rgba = new Uint8Array(size * size * 4);
  const rCorner = size * 0.18;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      // Rounded-square alpha
      const dx = Math.max(rCorner - x, 0, x - (size - 1 - rCorner));
      const dy = Math.max(rCorner - y, 0, y - (size - 1 - rCorner));
      const dist = Math.hypot(dx, dy);
      const alpha = dist <= rCorner ? 255 : 0;

      // Deep navy background (#112240)
      let r = 17, g = 34, b = 64;

      // Red horizontal accent bar (#E31837) across upper middle
      const ny = y / size;
      const nx = x / size;
      if (nx >= 0.16 && nx <= 0.84) {
        if (ny >= 0.30 && ny <= 0.44) {
          r = 227; g = 24; b = 55;
        } else if (ny >= 0.52 && ny <= 0.62) {
          // Bright blue bar (#0077CC)
          r = 0; g = 119; b = 204;
        } else if (ny >= 0.68 && ny <= 0.75) {
          // Crisp white bar
          r = 240; g = 244; b = 250;
        }
      }

      const idx = (y * size + x) * 4;
      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = alpha;
    }
  }
  return encodePng(size, size, rgba);
}

/**
 * Generates the minimal set of Apple-required PNG pass assets (icon@1x/2x/3x and logo@1x/2x).
 * @returns {Record<string, Buffer>}
 */
export function generateDefaultPassAssets() {
  return {
    'icon.png': generateDefaultIconPng(29),
    'icon@2x.png': generateDefaultIconPng(58),
    'icon@3x.png': generateDefaultIconPng(87),
    'logo.png': generateDefaultIconPng(50),
    'logo@2x.png': generateDefaultIconPng(100),
  };
}
