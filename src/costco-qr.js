import crypto from 'node:crypto';

export const DEFAULT_QR_OPTIONS = Object.freeze({
  applicationId: '96',
  subType: '000',
  reserved: '00',
  version: '01',
  salt: 'SCOTTJOHN',
  windowMs: 300_000, // 5 minutes
  memberNumberLength: 13,
  tokenLength: 8,
});

/**
 * Normalizes and validates a Costco membership number (digits only, 1..13 digits).
 * @param {string} memberNumber
 * @returns {string} 13-digit zero-padded string
 */
export function normalizeMemberNumber(memberNumber) {
  if (typeof memberNumber !== 'string') {
    throw new Error('Membership number must be a string');
  }
  const digits = memberNumber.replace(/[\s-]/g, '');
  if (!/^\d{1,13}$/.test(digits)) {
    throw new Error('Membership number must contain 1 to 13 digits');
  }
  return digits.padStart(DEFAULT_QR_OPTIONS.memberNumberLength, '0');
}

/**
 * Computes the current Costco 5-minute time bucket and its start/end timestamps.
 * @param {number} [nowMs=Date.now()]
 * @param {number} [windowMs=300000]
 */
export function getTimeWindow(nowMs = Date.now(), windowMs = DEFAULT_QR_OPTIONS.windowMs) {
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new Error('nowMs must be a non-negative finite number');
  }
  if (!Number.isInteger(windowMs) || windowMs < 1000) {
    throw new Error('windowMs must be an integer >= 1000');
  }
  const bucket = Math.floor(nowMs / windowMs);
  const startsAtMs = bucket * windowMs;
  const endsAtMs = startsAtMs + windowMs;
  return {
    bucket,
    startsAtMs,
    endsAtMs,
    remainingMs: Math.max(0, endsAtMs - nowMs),
    startsAt: new Date(startsAtMs),
    endsAt: new Date(endsAtMs),
  };
}

/**
 * Computes the 8-digit Costco dynamic token for a given deviceId and time bucket.
 *
 * Algorithm (Costco Digital Membership Card):
 *   SHA-256(deviceId + salt + String(bucket))
 *   -> first 6 hex chars -> parseInt(hex6, 16) (24-bit unsigned int: 0..16,777,215)
 *   -> decimal string zero-padded to 8 digits.
 *
 * @param {string} deviceId
 * @param {number} bucket
 * @param {{ salt?: string, tokenLength?: number }} [opts]
 * @returns {string}
 */
export function computeDynamicToken(deviceId, bucket, opts = {}) {
  if (typeof deviceId !== 'string' || deviceId.trim().length === 0) {
    throw new Error('deviceId must be a non-empty string');
  }
  if (!Number.isInteger(bucket) || bucket < 0) {
    throw new Error('bucket must be a non-negative integer');
  }
  const salt = opts.salt ?? DEFAULT_QR_OPTIONS.salt;
  const tokenLength = opts.tokenLength ?? DEFAULT_QR_OPTIONS.tokenLength;

  const digestHex = crypto
    .createHash('sha256')
    .update(`${deviceId}${salt}${bucket}`, 'utf8')
    .digest('hex');

  const value24Bit = parseInt(digestHex.slice(0, 6), 16);
  return String(value24Bit).padStart(tokenLength, '0');
}

/**
 * Generates the full 30-digit Costco Digital Membership QR payload.
 * Format: 96 + 000 + MMMMMMMMMMMMM (13) + 00 + VV (2) + TTTTTTTT (8)
 *
 * @param {{
 *   memberNumber: string,
 *   deviceId: string,
 *   nowMs?: number,
 *   salt?: string,
 *   version?: string,
 *   windowMs?: number
 * }} params
 */
export function generateCostcoQrPayload({
  memberNumber,
  deviceId,
  nowMs = Date.now(),
  salt = DEFAULT_QR_OPTIONS.salt,
  version = DEFAULT_QR_OPTIONS.version,
  windowMs = DEFAULT_QR_OPTIONS.windowMs,
}) {
  if (!/^\d{2}$/.test(version)) {
    throw new Error('version must be a 2-digit string (e.g. "01")');
  }
  const paddedMember = normalizeMemberNumber(memberNumber);
  const window = getTimeWindow(nowMs, windowMs);
  const dynamicToken = computeDynamicToken(deviceId, window.bucket, { salt });
  const payload = `${DEFAULT_QR_OPTIONS.applicationId}${DEFAULT_QR_OPTIONS.subType}${paddedMember}${DEFAULT_QR_OPTIONS.reserved}${version}${dynamicToken}`;

  return {
    payload,
    paddedMemberNumber: paddedMember,
    version,
    dynamicToken,
    ...window,
  };
}

/**
 * Parses a scanned Costco QR string and checks whether it matches the expected 30-digit structure.
 * @param {string} qrString
 */
export function parseCostcoQrPayload(qrString) {
  const cleaned = String(qrString ?? '').trim();
  const issues = [];

  if (!/^\d+$/.test(cleaned)) {
    issues.push('Payload contains non-digit characters');
  }
  if (cleaned.length !== 30) {
    issues.push(`Expected 30 digits, got ${cleaned.length}`);
  }

  if (issues.length > 0) {
    return { validFormat: false, raw: cleaned, issues };
  }

  const applicationId = cleaned.slice(0, 2);
  const subType = cleaned.slice(2, 5);
  const paddedMemberNumber = cleaned.slice(5, 18);
  const reserved = cleaned.slice(18, 20);
  const version = cleaned.slice(20, 22);
  const dynamicToken = cleaned.slice(22, 30);
  const tokenInt = Number.parseInt(dynamicToken, 10);

  if (applicationId !== DEFAULT_QR_OPTIONS.applicationId) {
    issues.push(`Expected applicationId "96", got "${applicationId}"`);
  }
  if (subType !== DEFAULT_QR_OPTIONS.subType) {
    issues.push(`Expected subType "000", got "${subType}"`);
  }
  if (reserved !== DEFAULT_QR_OPTIONS.reserved) {
    issues.push(`Expected reserved "00", got "${reserved}"`);
  }
  if (tokenInt > 0xffffff) {
    issues.push(`Dynamic token ${dynamicToken} exceeds 24-bit max (16777215) - algorithm may have changed`);
  }

  return {
    validFormat: issues.length === 0,
    raw: cleaned,
    applicationId,
    subType,
    paddedMemberNumber,
    memberNumberUnpadded: paddedMemberNumber.replace(/^0+/, '') || '0',
    reserved,
    version,
    dynamicToken,
    tokenInt,
    fits24Bit: tokenInt <= 0xffffff,
    issues,
  };
}

/**
 * Verifies whether a candidate deviceId reproduces a scanned live Costco QR payload
 * within +/- toleranceBuckets of the reference timestamp.
 *
 * @param {{
 *   qrString: string,
 *   deviceId: string,
 *   scannedAtMs?: number,
 *   toleranceBuckets?: number,
 *   salt?: string,
 *   windowMs?: number
 * }} params
 */
export function verifyDeviceIdAgainstQr({
  qrString,
  deviceId,
  scannedAtMs = Date.now(),
  toleranceBuckets = 2,
  salt = DEFAULT_QR_OPTIONS.salt,
  windowMs = DEFAULT_QR_OPTIONS.windowMs,
}) {
  const parsed = parseCostcoQrPayload(qrString);
  if (!parsed.validFormat) {
    return { matched: false, parsed, reason: `QR format invalid: ${parsed.issues.join('; ')}` };
  }

  const baseWindow = getTimeWindow(scannedAtMs, windowMs);
  for (let offset = 0; offset <= toleranceBuckets; offset++) {
    const candidates = offset === 0 ? [0] : [-offset, offset];
    for (const delta of candidates) {
      const bucket = baseWindow.bucket + delta;
      if (bucket < 0) continue;
      const expectedToken = computeDynamicToken(deviceId, bucket, { salt });
      if (expectedToken === parsed.dynamicToken) {
        return {
          matched: true,
          bucketOffset: delta,
          matchedBucket: bucket,
          parsed,
        };
      }
    }
  }

  return {
    matched: false,
    parsed,
    reason: `No token match within +/-${toleranceBuckets} five-minute buckets for the given deviceId and salt`,
  };
}
