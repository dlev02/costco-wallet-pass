import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { sha1Hex } from '../src/crypto-utils.js';
import { buildSignedPkpass } from '../src/pass-signer.js';
import { generateDevCerts } from '../scripts/setup-dev-certs.js';

test('buildSignedPkpass produces a valid ZIP with verified SHA-1 manifest and OpenSSL CMS signature', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'costco-pkpass-test-'));
  try {
    const certDir = path.join(tmpDir, 'certs');
    const { wwdrCert, passCert, passKey } = generateDevCerts(certDir);

    const config = loadConfig({
      NODE_ENV: 'development',
      WEB_SERVICE_URL: 'https://pass.example.com',
      PASS_TYPE_IDENTIFIER: 'pass.com.example.costco',
      TEAM_IDENTIFIER: 'ABCDE12345',
      ORGANIZATION_NAME: 'Costco Membership',
      PASS_SIGNER_CERT_PATH: passCert,
      PASS_SIGNER_KEY_PATH: passKey,
      PASS_WWDR_CERT_PATH: wwdrCert,
      DEFAULT_LOCATIONS_JSON: JSON.stringify([
        { latitude: 47.5477, longitude: -122.0545, relevantText: 'Costco Issaquah' },
      ]),
    });

    const member = {
      serialNumber: 'costco-test-01',
      displayName: 'Alex Smith',
      memberNumber: '111812345678',
      tier: 'EXECUTIVE',
      costcoDeviceId: 'test-device-key-1234',
      passAuthToken: 'a'.repeat(64),
      photoPath: null,
      locations: null,
    };

    const nowMs = 1_765_440_030_000;
    const { pkpassBuffer, passJson, qr } = await buildSignedPkpass({
      member,
      config,
      nowMs,
      assetsDir: path.join(tmpDir, 'no-custom-assets'),
    });

    assert.ok(Buffer.isBuffer(pkpassBuffer));
    assert.ok(pkpassBuffer.length > 1000);
    assert.equal(passJson.barcodes[0].format, 'PKBarcodeFormatQR');
    assert.equal(passJson.barcodes[0].message, qr.payload);
    assert.equal(passJson.locations.length, 1);

    // Extract with python3 zipfile to prove independent PKWARE ZIP validity
    const pkpassPath = path.join(tmpDir, 'test.pkpass');
    const extractDir = path.join(tmpDir, 'extracted');
    fs.writeFileSync(pkpassPath, pkpassBuffer);
    execFileSync('python3', [
      '-c',
      'import sys, zipfile; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; z.extractall(sys.argv[2])',
      pkpassPath,
      extractDir,
    ]);

    // Check required files exist
    const manifestRaw = fs.readFileSync(path.join(extractDir, 'manifest.json'));
    const manifest = JSON.parse(manifestRaw.toString('utf8'));
    assert.ok(manifest['pass.json']);
    assert.ok(manifest['icon.png']);
    assert.ok(manifest['icon@2x.png']);
    assert.ok(manifest['logo.png']);

    // Verify every file's SHA-1 matches manifest.json
    for (const [filename, expectedSha1] of Object.entries(manifest)) {
      const content = fs.readFileSync(path.join(extractDir, filename));
      assert.equal(sha1Hex(content), expectedSha1, `SHA-1 mismatch for ${filename}`);
    }

    // Verify icon.png has valid PNG signature
    const iconBytes = fs.readFileSync(path.join(extractDir, 'icon.png'));
    assert.deepEqual(iconBytes.subarray(0, 8), Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));

    // Verify detached PKCS#7 DER signature using OpenSSL against our test CA
    const sigPath = path.join(extractDir, 'signature');
    const manifestPath = path.join(extractDir, 'manifest.json');
    execFileSync('openssl', [
      'smime',
      '-verify',
      '-binary',
      '-inform', 'DER',
      '-in', sigPath,
      '-content', manifestPath,
      '-CAfile', wwdrCert,
      '-out', '/dev/null',
    ], { stdio: 'pipe' });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
