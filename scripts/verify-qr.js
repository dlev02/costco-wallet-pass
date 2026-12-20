#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import {
  DEFAULT_QR_OPTIONS,
  parseCostcoQrPayload,
  verifyDeviceIdAgainstQr,
} from '../src/costco-qr.js';

function printUsage() {
  console.log(`
Costco QR Verifier (Step 1: confirm Costco's live QR format & device_id before deploying)

Usage:
  npm run verify-qr -- <qr1> [qr2] [--device-id <id> | --candidates <file>] [--time <ISO-or-epoch-ms>] [--salt <salt>] [--tolerance <buckets>]

Examples:
  # 1. Inspect a single scanned Costco QR code:
  npm run verify-qr -- 960000111812345678000108412915

  # 2. Compare two QR codes scanned 6+ minutes apart:
  npm run verify-qr -- 960000111812345678000108412915 960000111812345678000114203891

  # 3. Verify that your extracted device_id reproduces a live scanned QR code:
  npm run verify-qr -- 960000111812345678000108412915 --device-id a1b2c3d4e5f60708

  # 4. Test every captured candidate (one per line, e.g. from scripts/capture-device-id.py)
  #    against a QR photographed at a known time:
  npm run verify-qr -- 960000111812345678000108412915 --candidates device-id-candidates.txt --time 2026-12-20T01:52:30Z
`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  printUsage();
  process.exit(0);
}

const qrStrings = [];
let deviceId = null;
let candidatesFile = null;
let scannedAtMs = Date.now();
let salt = DEFAULT_QR_OPTIONS.salt;
let toleranceBuckets = 2;

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '--device-id') {
    deviceId = args[++i];
  } else if (arg === '--candidates') {
    candidatesFile = args[++i];
  } else if (arg === '--time') {
    const raw = args[++i];
    const parsed = /^\d+$/.test(raw) ? Number(raw) : Date.parse(raw);
    if (!Number.isFinite(parsed)) {
      console.error(`Invalid --time value: ${raw}`);
      process.exit(1);
    }
    scannedAtMs = parsed;
  } else if (arg === '--salt') {
    salt = args[++i];
  } else if (arg === '--tolerance') {
    const rawTol = args[++i];
    if (!/^\d+$/.test(String(rawTol ?? ''))) {
      console.error(`Invalid --tolerance value (must be a non-negative integer): ${rawTol}`);
      process.exit(1);
    }
    toleranceBuckets = Number.parseInt(rawTol, 10);
  } else if (arg.startsWith('-')) {
    console.error(`Unknown option: ${arg}`);
    process.exit(1);
  } else {
    qrStrings.push(arg);
  }
}

if (qrStrings.length === 0) {
  console.error('Please provide at least one scanned QR string.');
  process.exit(1);
}

const parsedList = qrStrings.map((raw, idx) => {
  const parsed = parseCostcoQrPayload(raw);
  console.log(`\n--- QR #${idx + 1} ---`);
  console.log(`Raw:             ${parsed.raw}`);
  console.log(`Valid 30-digit?: ${parsed.validFormat ? 'YES' : 'NO'}`);
  if (parsed.validFormat) {
    console.log(`Prefix:          ${parsed.applicationId}${parsed.subType}`);
    console.log(`Member number:   ${parsed.memberNumberUnpadded} (padded: ${parsed.paddedMemberNumber})`);
    console.log(`Reserved/Ver:    ${parsed.reserved}${parsed.version}`);
    console.log(`Dynamic token:   ${parsed.dynamicToken} (int=${parsed.tokenInt}, fits 24-bit=${parsed.fits24Bit})`);
  } else {
    for (const issue of parsed.issues) {
      console.log(`  ! ${issue}`);
    }
  }
  return parsed;
});

if (parsedList.length >= 2 && parsedList[0].validFormat && parsedList[1].validFormat) {
  console.log('\n--- Comparison ---');
  const sameMember = parsedList[0].paddedMemberNumber === parsedList[1].paddedMemberNumber;
  const sameVersion = parsedList[0].version === parsedList[1].version;
  const tokenChanged = parsedList[0].dynamicToken !== parsedList[1].dynamicToken;
  console.log(`Same member number: ${sameMember ? 'YES' : 'NO'}`);
  console.log(`Same token version: ${sameVersion ? `YES (${parsedList[0].version})` : 'NO'}`);
  console.log(`Token rotated:      ${tokenChanged ? 'YES (expected when scanned 5+ min apart)' : 'NO (scanned in same 5-min window?)'}`);
}

if (candidatesFile) {
  console.log('\n--- Candidate Device ID Search ---');
  let lines;
  try {
    lines = readFileSync(candidatesFile, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  } catch (err) {
    console.error(`Cannot read --candidates file: ${err.message}`);
    process.exit(1);
  }
  // The iOS device_id is an uppercase UUID, but try case variants in case a log normalized it.
  const variants = [...new Set(lines.flatMap((l) => [l, l.toUpperCase(), l.toLowerCase()]))];
  const matches = [];
  for (const candidate of variants) {
    const result = verifyDeviceIdAgainstQr({ qrString: qrStrings[0], deviceId: candidate, scannedAtMs, toleranceBuckets, salt });
    if (result.matched) matches.push({ candidate, offset: result.bucketOffset });
  }
  console.log(`Tested ${lines.length} candidates (${variants.length} with case variants) at ${new Date(scannedAtMs).toISOString()} +/-${toleranceBuckets} buckets.`);
  if (matches.length === 0) {
    console.log('NO MATCH. Capture more traffic (reopen the app, open the card, tap around, wait a minute) or check --time.');
    process.exit(2);
  }
  for (const m of matches) {
    console.log(`MATCHED! device_id = ${m.candidate} (bucket offset ${m.offset})`);
  }
  if (matches.length > 1) {
    console.log('More than one match: rerun with --tolerance 0 and an accurate --time, or verify with a second QR.');
    process.exit(3);
  }
  process.exit(0);
}

if (deviceId) {
  console.log('\n--- Device ID Verification ---');
  const result = verifyDeviceIdAgainstQr({
    qrString: qrStrings[0],
    deviceId,
    scannedAtMs,
    toleranceBuckets,
    salt,
  });
  if (result.matched) {
    console.log(`MATCHED! Your device_id reproduces this live Costco QR code.`);
    console.log(`  Matched bucket: ${result.matchedBucket} (offset ${result.bucketOffset} from ${new Date(scannedAtMs).toISOString()})`);
    process.exit(0);
  } else {
    console.log(`NO MATCH: ${result.reason}`);
    console.log(`  Reference time: ${new Date(scannedAtMs).toISOString()} (tolerance +/-${toleranceBuckets} buckets)`);
    process.exit(2);
  }
}
