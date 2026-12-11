#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, loadDotEnv } from '../src/config.js';
import { WalletStore } from '../src/db.js';
import { buildSignedPkpass } from '../src/pass-signer.js';

loadDotEnv();

const args = process.argv.slice(2);
let serial = null;
let outPath = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--serial') serial = args[++i];
  else if (args[i] === '--out') outPath = args[++i];
}

if (!serial) {
  console.log('Usage: npm run build-pass -- --serial <serialNumber> [--out ./pass.pkpass]');
  process.exit(1);
}

const config = loadConfig();
const store = new WalletStore(config.dbPath, { encryptionKey: config.encryptionKey });

try {
  const member = store.getMemberBySerial(serial);
  if (!member) {
    console.error(`Member not found: ${serial}`);
    process.exitCode = 1;
  } else {
    const { pkpassBuffer, qr } = await buildSignedPkpass({ member, config });
    const destination = path.resolve(outPath || `./${serial}.pkpass`);
    fs.writeFileSync(destination, pkpassBuffer);
    console.log(`Built signed pass: ${destination} (${pkpassBuffer.length} bytes)`);
    console.log(`Current QR payload: ${qr.payload} (valid until ${qr.endsAt.toISOString()})`);
  }
} finally {
  store.close();
  config.cleanupTempCerts();
}
