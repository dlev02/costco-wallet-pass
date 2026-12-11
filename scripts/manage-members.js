#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, loadDotEnv } from '../src/config.js';
import { verifyDeviceIdAgainstQr } from '../src/costco-qr.js';
import { WalletStore } from '../src/db.js';

loadDotEnv();

const PNG_MAGIC = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const MAX_PHOTO_BYTES = 2 * 1024 * 1024;

function printUsage() {
  console.log(`
Costco Wallet Pass - Member Management CLI

Usage:
  npm run members -- list
  npm run members -- add --serial <id> --name <Full Name> --member-number <digits> [--device-id <id> | COSTCO_DEVICE_ID env] [--tier EXECUTIVE] [--photo ./assets/member.png] [--verify-qr <live30DigitQr>]
  npm run members -- update-device --serial <id> [--device-id <newId> | COSTCO_DEVICE_ID env]
  npm run members -- update-photo --serial <id> (--photo ./assets/member.png | --clear)
  npm run members -- rotate --serial <id> [--refresh-only | --install-only | --pass-auth]
  npm run members -- remove --serial <id>
  npm run members -- logs [limit]
`);
}

function requireStringFlag(flags, name) {
  const val = flags[name];
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Missing or empty --${name} <value>`);
  }
  return val.trim();
}

function validatePhotoPath(photoFlag) {
  if (!photoFlag) return null;
  if (typeof photoFlag !== 'string') throw new Error('--photo requires a file path');
  const resolved = path.resolve(photoFlag);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new Error(`Photo file not found: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.size > MAX_PHOTO_BYTES) {
    throw new Error(`Photo file exceeds 2 MB limit (${stat.size} bytes): ${resolved}`);
  }
  const header = Buffer.alloc(8);
  const fd = fs.openSync(resolved, 'r');
  try {
    fs.readSync(fd, header, 0, 8, 0);
  } finally {
    fs.closeSync(fd);
  }
  if (!header.equals(PNG_MAGIC)) {
    throw new Error(`Photo must be a valid PNG file (Apple Wallet requires PNG thumbnails): ${resolved}`);
  }
  return resolved;
}

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(token);
    }
  }
  return { flags, positional };
}

function printMemberSetup(config, serialNumber, refreshToken, installToken) {
  console.log('\n==============================================================');
  console.log(`Setup credentials for ${serialNumber} (shown ONCE - save now!)`);
  console.log('==============================================================');
  if (installToken) {
    console.log('\n1) Single-Use iPhone Safari Install Link (token stays in #fragment, auto-invalidated after install):');
    console.log(`   ${config.webServiceUrl}/install/${encodeURIComponent(serialNumber)}#token=${installToken}`);
  }
  if (refreshToken) {
    console.log('\n2) Apple Shortcut Configuration ("Get Contents of URL"):');
    console.log(`   URL:    ${config.webServiceUrl}/api/refresh`);
    console.log('   Method: POST');
    console.log('   Header: Authorization = Bearer ' + refreshToken);
    console.log('   Header: Content-Type  = application/json');
    console.log('   Body:   {"mode":"burst"}   (or {"mode":"single"} for 1 push per tap)');
  }
  console.log('');
}

const [command, ...rest] = process.argv.slice(2);
if (!command || command === '-h' || command === '--help') {
  printUsage();
  process.exit(0);
}

const config = loadConfig();
const store = new WalletStore(config.dbPath, { encryptionKey: config.encryptionKey });

try {
  const { flags, positional } = parseFlags(rest);

  if (command === 'list') {
    const members = store.listMembers();
    if (members.length === 0) {
      console.log('No members configured yet.');
    } else {
      for (const m of members) {
        console.log(
          `- ${m.serialNumber} | ${m.displayName} | #${m.memberNumber} | ${m.tier} | devices=${m.deviceCount} | updated=${new Date(m.updatedAtMs).toISOString()}`
        );
      }
    }
  } else if (command === 'add') {
    const serialNumber = requireStringFlag(flags, 'serial');
    const displayName = requireStringFlag(flags, 'name');
    const memberNumber = requireStringFlag(flags, 'member-number');
    const costcoDeviceId =
      typeof flags['device-id'] === 'string' && flags['device-id'].trim()
        ? flags['device-id'].trim()
        : (process.env.COSTCO_DEVICE_ID || '').trim();
    if (!costcoDeviceId) {
      throw new Error('Provide --device-id <id> or set COSTCO_DEVICE_ID in your environment');
    }
    const tier = typeof flags.tier === 'string' ? flags.tier.trim() : 'EXECUTIVE';
    const photoPath = validatePhotoPath(flags.photo);

    if (typeof flags['verify-qr'] === 'string' && flags['verify-qr'].trim()) {
      const check = verifyDeviceIdAgainstQr({
        qrString: flags['verify-qr'].trim(),
        deviceId: costcoDeviceId,
        salt: config.costcoQr.salt,
        windowMs: config.costcoQr.windowMs,
      });
      if (!check.matched) {
        throw new Error(`--verify-qr mismatch: ${check.reason}`);
      }
      console.log(`Verified device_id against live Costco QR (bucket offset ${check.bucketOffset}).`);
    }

    const { member, refreshToken, installToken } = store.addMember({
      serialNumber,
      displayName,
      memberNumber,
      costcoDeviceId,
      tier,
      photoPath,
    });
    console.log(`Added member "${member.displayName}" (serial: ${member.serialNumber}).`);
    printMemberSetup(config, member.serialNumber, refreshToken, installToken);
  } else if (command === 'update-device') {
    const serialNumber = requireStringFlag(flags, 'serial');
    const newDeviceId =
      typeof flags['device-id'] === 'string' && flags['device-id'].trim()
        ? flags['device-id'].trim()
        : (process.env.COSTCO_DEVICE_ID || '').trim();
    if (!newDeviceId) {
      throw new Error('Provide --device-id <newId> or set COSTCO_DEVICE_ID in your environment');
    }
    store.updateMemberDeviceId(serialNumber, newDeviceId);
    console.log(`Updated Costco device_id for ${serialNumber}.`);
  } else if (command === 'update-photo') {
    const serialNumber = requireStringFlag(flags, 'serial');
    const photoPath = flags.clear ? null : validatePhotoPath(requireStringFlag(flags, 'photo'));
    store.updateMemberPhoto(serialNumber, photoPath);
    console.log(photoPath ? `Updated photo for ${serialNumber} -> ${photoPath}` : `Cleared photo for ${serialNumber}.`);
  } else if (command === 'rotate') {
    const serialNumber = requireStringFlag(flags, 'serial');
    const passAuthOnly = Boolean(flags['pass-auth']) && !flags['refresh-only'] && !flags['install-only'];
    const rotateRefresh = passAuthOnly ? false : !flags['install-only'];
    const rotateInstall = passAuthOnly ? false : !flags['refresh-only'];
    const rotatePassAuth = Boolean(flags['pass-auth']);
    const tokens = store.rotateMemberTokens(serialNumber, {
      rotateRefresh,
      rotateInstall,
      rotatePassAuth,
    });
    console.log(`Rotated tokens for ${serialNumber}.`);
    if (tokens.passAuthRotated) {
      console.log('PassKit auth token rotated (old token accepted for 1 final update fetch so installed Wallet passes pick up the new token seamlessly).');
    }
    if (tokens.refreshToken || tokens.installToken) {
      printMemberSetup(config, serialNumber, tokens.refreshToken, tokens.installToken);
    }
  } else if (command === 'remove') {
    const serialNumber = requireStringFlag(flags, 'serial');
    const removed = store.removeMember(serialNumber);
    console.log(removed ? `Removed ${serialNumber}.` : `Member not found: ${serialNumber}`);
  } else if (command === 'logs') {
    const limit = Number.parseInt(positional[0] || '30', 10);
    const rows = store.getRecentPassLogs(Number.isFinite(limit) ? limit : 30);
    if (rows.length === 0) {
      console.log('No Apple Wallet diagnostic logs received.');
    } else {
      for (const r of rows) {
        console.log(`[${new Date(r.received_at_ms).toISOString()}] ${r.message}`);
      }
    }
  } else {
    console.error(`Unknown command: ${command}`);
    printUsage();
    process.exitCode = 1;
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
} finally {
  store.close();
  config.cleanupTempCerts();
}
