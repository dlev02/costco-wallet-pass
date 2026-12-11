#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * Generates self-signed test certificates (fake WWDR CA + Pass Signer cert/key)
 * strictly for local development & automated testing.
 *
 * NOTE: iOS Apple Wallet will ONLY accept passes signed by a real Apple Developer
 * Pass Type ID certificate chained to Apple's official WWDR G4 certificate.
 */
export function generateDevCerts(outDir) {
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });

  const caKey = path.join(outDir, 'wwdr-ca-key.pem');
  const wwdrCert = path.join(outDir, 'wwdr.pem');
  const passKey = path.join(outDir, 'pass-key.pem');
  const passCsr = path.join(outDir, 'pass.csr');
  const passCert = path.join(outDir, 'pass-cert.pem');
  const serialFile = path.join(outDir, 'wwdr.srl');
  const cnfPath = path.join(outDir, 'openssl-dev.cnf');

  // Self-contained OpenSSL config so this works identically on macOS LibreSSL and Linux OpenSSL
  fs.writeFileSync(
    cnfPath,
    `[req]
distinguished_name = req_distinguished_name

[req_distinguished_name]

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[v3_pass]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
`,
    { mode: 0o600 }
  );

  try {
    // 1. Self-signed test intermediate/CA cert (stands in for Apple WWDR locally)
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-config', cnfPath,
      '-extensions', 'v3_ca',
      '-keyout', caKey,
      '-out', wwdrCert,
      '-days', '365',
      '-subj', '/CN=Local Test WWDR CA/O=Local Dev Only',
    ], { stdio: 'pipe' });

    // 2. Test pass signer key + CSR
    execFileSync('openssl', [
      'req', '-newkey', 'rsa:2048', '-nodes',
      '-config', cnfPath,
      '-keyout', passKey,
      '-out', passCsr,
      '-subj', '/CN=Pass Type ID: pass.com.example.costco/OU=0000000000/O=Local Dev Only',
    ], { stdio: 'pipe' });

    // 3. Sign test pass cert with test CA
    execFileSync('openssl', [
      'x509', '-req',
      '-in', passCsr,
      '-CA', wwdrCert,
      '-CAkey', caKey,
      '-CAcreateserial',
      '-CAserial', serialFile,
      '-extfile', cnfPath,
      '-extensions', 'v3_pass',
      '-out', passCert,
      '-days', '365',
    ], { stdio: 'pipe' });

    fs.chmodSync(passKey, 0o600);
    fs.chmodSync(caKey, 0o600);
  } finally {
    fs.rmSync(passCsr, { force: true });
    fs.rmSync(serialFile, { force: true });
    fs.rmSync(cnfPath, { force: true });
  }

  return { wwdrCert, passCert, passKey };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const targetDir = path.resolve(process.argv[2] || './certs-dev');
  const paths = generateDevCerts(targetDir);
  console.log('Generated local DEV-ONLY test certificates:');
  console.log(`  WWDR (test CA): ${paths.wwdrCert}`);
  console.log(`  Signer Cert:    ${paths.passCert}`);
  console.log(`  Signer Key:     ${paths.passKey}`);
  console.log('\nReminder: Real iPhones require an Apple Developer Pass Type ID certificate + Apple WWDR G4.');
}
