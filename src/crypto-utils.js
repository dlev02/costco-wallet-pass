import crypto from 'node:crypto';

const ENC_PREFIX = 'enc:v1:';

/**
 * Generates a cryptographically strong hex token.
 * @param {number} bytes
 * @returns {string}
 */
export function generateSecretToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Computes SHA-256 hex digest of a UTF-8 string.
 * @param {string} value
 * @returns {string}
 */
export function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * Computes SHA-1 hex digest of a Buffer (required by Apple Wallet manifest.json).
 * @param {Buffer} buffer
 * @returns {string}
 */
export function sha1Hex(buffer) {
  return crypto.createHash('sha1').update(buffer).digest('hex');
}

/**
 * Constant-time string comparison (hashes both inputs to fixed-length 32-byte digests
 * so length differences never leak via timing).
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

/**
 * Parses a 64-char hex encryption key into a 32-byte Buffer, or returns null if unset.
 * @param {string | undefined | null} hexKey
 * @returns {Buffer | null}
 */
export function parseEncryptionKey(hexKey) {
  if (!hexKey || !hexKey.trim()) return null;
  const trimmed = hexKey.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error('DATA_ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes)');
  }
  return Buffer.from(trimmed, 'hex');
}

/**
 * Encrypts a UTF-8 secret with AES-256-GCM if key is provided; otherwise returns plaintext.
 * @param {string} plaintext
 * @param {Buffer | null} key
 * @returns {string}
 */
export function encryptAtRest(plaintext, key) {
  if (!key) return plaintext;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString('hex')}:${tag.toString('hex')}:${ciphertext.toString('hex')}`;
}

/**
 * Decrypts a value produced by encryptAtRest.
 * @param {string} stored
 * @param {Buffer | null} key
 * @returns {string}
 */
export function decryptAtRest(stored, key) {
  if (!stored.startsWith(ENC_PREFIX)) return stored;
  if (!key) {
    throw new Error('Database contains encrypted fields, but DATA_ENCRYPTION_KEY is not set');
  }
  const rest = stored.slice(ENC_PREFIX.length);
  const parts = rest.split(':');
  if (parts.length !== 3) {
    throw new Error('Corrupted encrypted field format in database');
  }
  const [ivHex, tagHex, dataHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error('Corrupted encrypted field IV or auth tag length');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([
    decipher.update(Buffer.from(dataHex, 'hex')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}

/**
 * Strips CR/LF/control chars for safe single-line logging.
 * @param {unknown} input
 * @param {number} maxLen
 * @returns {string}
 */
export function sanitizeLogString(input, maxLen = 500) {
  const str = String(input ?? '')
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')
    .trim();
  return str.length > maxLen ? `${str.slice(0, maxLen)}…` : str;
}
