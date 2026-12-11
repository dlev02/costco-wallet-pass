import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  computeDynamicToken,
  generateCostcoQrPayload,
  getTimeWindow,
  normalizeMemberNumber,
  parseCostcoQrPayload,
  verifyDeviceIdAgainstQr,
} from '../src/costco-qr.js';

test('normalizeMemberNumber pads to 13 digits and strips spaces/hyphens', () => {
  assert.equal(normalizeMemberNumber('111812345678'), '0111812345678');
  assert.equal(normalizeMemberNumber('1118-1234-5678'), '0111812345678');
  assert.equal(normalizeMemberNumber('1234567890123'), '1234567890123');
  assert.throws(() => normalizeMemberNumber('12345678901234'));
  assert.throws(() => normalizeMemberNumber('abc123'));
});

test('computeDynamicToken matches exact SHA-256(deviceId + SCOTTJOHN + bucket) 24-bit spec', () => {
  const deviceId = 'deadbeef01234567';
  const bucket = 5765432;
  const expectedHex = crypto
    .createHash('sha256')
    .update(`${deviceId}SCOTTJOHN${bucket}`, 'utf8')
    .digest('hex');
  const expectedDec = String(parseInt(expectedHex.slice(0, 6), 16)).padStart(8, '0');

  assert.equal(computeDynamicToken(deviceId, bucket), expectedDec);
  assert.equal(computeDynamicToken(deviceId, bucket).length, 8);
});

test('generateCostcoQrPayload builds valid 30-digit string and rotates every 5 minutes', () => {
  const t1 = 1_765_440_000_000; // exact 300_000ms boundary
  const t1SameBucket = t1 + 299_999;
  const t2NextBucket = t1 + 300_000;

  const q1 = generateCostcoQrPayload({
    memberNumber: '111812345678',
    deviceId: 'test-device-1',
    nowMs: t1,
  });
  const q1b = generateCostcoQrPayload({
    memberNumber: '111812345678',
    deviceId: 'test-device-1',
    nowMs: t1SameBucket,
  });
  const q2 = generateCostcoQrPayload({
    memberNumber: '111812345678',
    deviceId: 'test-device-1',
    nowMs: t2NextBucket,
  });

  assert.equal(q1.payload.length, 30);
  assert.ok(q1.payload.startsWith('9600001118123456780001'));
  assert.equal(q1.payload, q1b.payload);
  assert.notEqual(q1.payload, q2.payload);
  assert.equal(q2.bucket, q1.bucket + 1);
});

test('parseCostcoQrPayload validates format and detects out-of-range tokens', () => {
  const q = generateCostcoQrPayload({
    memberNumber: '111898765432',
    deviceId: 'device-xyz',
    nowMs: 1_765_440_120_000,
  });

  const parsed = parseCostcoQrPayload(q.payload);
  assert.equal(parsed.validFormat, true);
  assert.equal(parsed.memberNumberUnpadded, '111898765432');
  assert.equal(parsed.version, '01');
  assert.equal(parsed.dynamicToken, q.dynamicToken);
  assert.equal(parsed.fits24Bit, true);

  // Token > 16,777,215 (2^24 - 1) should be flagged
  const badToken = '960000111898765432000199999999';
  const parsedBad = parseCostcoQrPayload(badToken);
  assert.equal(parsedBad.validFormat, false);
  assert.equal(parsedBad.fits24Bit, false);

  // Wrong length
  assert.equal(parseCostcoQrPayload('12345').validFormat, false);
});

test('verifyDeviceIdAgainstQr matches exact bucket and clock-skewed adjacent bucket', () => {
  const nowMs = 1_765_440_100_000;
  const q = generateCostcoQrPayload({
    memberNumber: '111812345678',
    deviceId: 'real-device-abc',
    nowMs,
  });

  const exact = verifyDeviceIdAgainstQr({
    qrString: q.payload,
    deviceId: 'real-device-abc',
    scannedAtMs: nowMs,
  });
  assert.equal(exact.matched, true);
  assert.equal(exact.bucketOffset, 0);

  // Skewed by 1 bucket (5 minutes later)
  const skewed = verifyDeviceIdAgainstQr({
    qrString: q.payload,
    deviceId: 'real-device-abc',
    scannedAtMs: nowMs + 300_000,
  });
  assert.equal(skewed.matched, true);
  assert.equal(skewed.bucketOffset, -1);

  // Wrong device ID
  const wrong = verifyDeviceIdAgainstQr({
    qrString: q.payload,
    deviceId: 'wrong-device-999',
    scannedAtMs: nowMs,
  });
  assert.equal(wrong.matched, false);
});

test('getTimeWindow computes accurate remainingMs', () => {
  const w = getTimeWindow(1_765_440_060_000, 300_000);
  assert.equal(w.startsAtMs, 1_765_440_000_000);
  assert.equal(w.endsAtMs, 1_765_440_300_000);
  assert.equal(w.remainingMs, 240_000);
});
