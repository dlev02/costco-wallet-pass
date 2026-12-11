#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { WalletStore } from '../src/db.js';
import { ApnsClient } from '../src/apns.js';
import { RefreshScheduler } from '../src/scheduler.js';
import { createWalletServer } from '../src/server.js';
import { generateDevCerts } from './setup-dev-certs.js';

const demoRoot = path.resolve(process.cwd(), 'data', 'demo');
const certDir = path.join(demoRoot, 'certs');
const dbPath = path.join(demoRoot, 'demo.sqlite');

fs.mkdirSync(demoRoot, { recursive: true, mode: 0o700 });
if (!fs.existsSync(path.join(certDir, 'pass-cert.pem'))) {
  console.log('Generating isolated local dev certificates in ./data/demo/certs ...');
  generateDevCerts(certDir);
}

const port = Number(process.env.PORT || 8787);
const config = loadConfig({
  NODE_ENV: 'development',
  HOST: '127.0.0.1',
  PORT: String(port),
  WEB_SERVICE_URL: `http://127.0.0.1:${port}`,
  DB_PATH: dbPath,
  PASS_TYPE_IDENTIFIER: 'pass.com.demo.costco',
  TEAM_IDENTIFIER: 'DEMO000001',
  ORGANIZATION_NAME: 'Costco Membership (Demo)',
  PASS_SIGNER_CERT_PATH: path.join(certDir, 'pass-cert.pem'),
  PASS_SIGNER_KEY_PATH: path.join(certDir, 'pass-key.pem'),
  PASS_WWDR_CERT_PATH: path.join(certDir, 'wwdr.pem'),
  APNS_DRY_RUN: 'true',
  DEV_PREVIEW: 'true',
  REFRESH_COOLDOWN_SECONDS: '2',
});

const store = new WalletStore(config.dbPath);

// Seed a demo member & simulated iPhone registration if empty
let demoTokens = null;
const existing = store.getMemberBySerial('costco-demo-01');
if (!existing) {
  demoTokens = store.addMember({
    serialNumber: 'costco-demo-01',
    displayName: 'Alex Smith (Demo)',
    memberNumber: '111812345678',
    tier: 'EXECUTIVE',
    costcoDeviceId: 'demo-device-id-0123456789abcdef',
  });
  store.registerDevice({
    deviceLibraryIdentifier: 'sim-iphone-001',
    passTypeIdentifier: config.passTypeIdentifier,
    serialNumber: 'costco-demo-01',
    pushToken: 'a'.repeat(64),
  });
} else {
  demoTokens = {
    member: existing,
    ...store.rotateMemberTokens('costco-demo-01'),
  };
}

const apns = new ApnsClient({
  passTypeIdentifier: config.passTypeIdentifier,
  certs: config.certs,
  dryRun: true,
});
const scheduler = new RefreshScheduler({ store, apns, config });
const server = createWalletServer({ config, store, apns, scheduler });

server.listen(config.port, config.host, () => {
  console.log('\n==============================================================');
  console.log('Costco Wallet Pass - LOCAL DEMO SERVER RUNNING');
  console.log('==============================================================');
  console.log(`Live preview dashboard:  http://127.0.0.1:${port}/preview`);
  console.log(`Install landing page:    http://127.0.0.1:${port}/install/costco-demo-01#token=${demoTokens.installToken}`);
  console.log('\nTry triggering a Shortcut refresh right now:');
  console.log(`  curl -X POST http://127.0.0.1:${port}/api/refresh \\`);
  console.log(`    -H "Authorization: Bearer ${demoTokens.refreshToken}" \\`);
  console.log(`    -H "Content-Type: application/json" \\`);
  console.log(`    -d '{"mode":"burst"}'`);
  console.log('\nTry downloading a signed demo .pkpass:');
  console.log(`  curl -X POST http://127.0.0.1:${port}/api/install/costco-demo-01 \\`);
  console.log(`    -H "Authorization: Bearer ${demoTokens.installToken}" \\`);
  console.log(`    -o demo.pkpass && unzip -l demo.pkpass`);
  console.log('\nPress Ctrl+C to stop.\n');
});

process.on('SIGINT', () => {
  scheduler.stopAll();
  apns.close();
  server.close(() => {
    store.close();
    process.exit(0);
  });
});
