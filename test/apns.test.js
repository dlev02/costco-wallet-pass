import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http2 from 'node:http2';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ApnsClient } from '../src/apns.js';
import { generateDevCerts } from '../scripts/setup-dev-certs.js';

function generateServerCert(outDir, caCert, caKey) {
  const keyPath = path.join(outDir, 'apns-server-key.pem');
  const csrPath = path.join(outDir, 'apns-server.csr');
  const certPath = path.join(outDir, 'apns-server-cert.pem');
  const serialPath = path.join(outDir, 'apns-server.srl');
  const cnfPath = path.join(outDir, 'apns-server.cnf');

  fs.writeFileSync(
    cnfPath,
    `[req]
distinguished_name = dn
[dn]
[ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1, DNS:localhost
`,
    { mode: 0o600 }
  );

  execFileSync('openssl', [
    'req', '-newkey', 'rsa:2048', '-nodes',
    '-config', cnfPath,
    '-keyout', keyPath,
    '-out', csrPath,
    '-subj', '/CN=127.0.0.1',
  ], { stdio: 'pipe' });

  execFileSync('openssl', [
    'x509', '-req',
    '-in', csrPath,
    '-CA', caCert,
    '-CAkey', caKey,
    '-CAcreateserial',
    '-CAserial', serialPath,
    '-extfile', cnfPath,
    '-extensions', 'ext',
    '-out', certPath,
    '-days', '30',
  ], { stdio: 'pipe' });

  return { keyPath, certPath };
}

test('ApnsClient sends HTTP/2 PassKit background push, classifies 410/400/config errors, and retries dropped sessions', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'costco-apns-test-'));
  let server;
  let client;

  try {
    const { wwdrCert, passCert, passKey } = generateDevCerts(tmpDir);
    const caKey = path.join(tmpDir, 'wwdr-ca-key.pem');
    const srvCert = generateServerCert(tmpDir, wwdrCert, caKey);

    const seenHeaders = [];
    let dropNextRequest = false;

    let clientCertSubject = '';
    server = http2.createSecureServer({
      key: fs.readFileSync(srvCert.keyPath),
      cert: fs.readFileSync(srvCert.certPath),
      ca: fs.readFileSync(wwdrCert),
      requestCert: true,
      rejectUnauthorized: true,
    });

    server.on('stream', (stream, headers) => {
      const peer = stream.session?.socket?.getPeerCertificate?.();
      if (peer?.subject?.CN) clientCertSubject = peer.subject.CN;

      if (dropNextRequest) {
        dropNextRequest = false;
        stream.session.destroy();
        return;
      }

      const reqPath = headers[':path'];
      seenHeaders.push(headers);
      let body = '';
      stream.on('data', (c) => { body += c.toString('utf8'); });
      stream.on('end', () => {
        if (reqPath.endsWith('a'.repeat(64))) {
          assert.equal(body, '{}');
          stream.respond({ ':status': 200 });
          stream.end();
        } else if (reqPath.endsWith('b'.repeat(64))) {
          stream.respond({ ':status': 410 });
          stream.end(JSON.stringify({ reason: 'Unregistered', timestamp: 1765440000000 }));
        } else if (reqPath.endsWith('c'.repeat(64))) {
          stream.respond({ ':status': 400 });
          stream.end(JSON.stringify({ reason: 'DeviceTokenNotForTopic' }));
        } else {
          stream.respond({ ':status': 400 });
          stream.end(JSON.stringify({ reason: 'BadDeviceToken' }));
        }
      });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    client = new ApnsClient({
      passTypeIdentifier: 'pass.com.example.costco',
      certs: { signerCertPath: passCert, signerKeyPath: passKey },
      host: '127.0.0.1',
      port,
      caCertPath: wwdrCert,
      dryRun: false,
      logger: { error() {}, warn() {} },
    });

    // 1. Happy path 200 with required PassKit headers and client cert presented
    const okRes = await client.sendPassUpdatePush('a'.repeat(64));
    assert.equal(okRes.ok, true);
    assert.equal(okRes.status, 200);
    assert.ok(clientCertSubject.includes('pass.com.example.costco'));
    assert.equal(seenHeaders[0]['apns-topic'], 'pass.com.example.costco');
    assert.equal(seenHeaders[0]['apns-push-type'], 'background');
    assert.equal(seenHeaders[0]['apns-priority'], '5');

    // 2. 410 Unregistered returns deadToken=true and timestampMs
    const goneRes = await client.sendPassUpdatePush('b'.repeat(64));
    assert.equal(goneRes.ok, false);
    assert.equal(goneRes.status, 410);
    assert.equal(goneRes.deadToken, true);
    assert.equal(goneRes.timestampMs, 1765440000000);

    // 3. 400 DeviceTokenNotForTopic is flagged as configError and NOT deadToken
    const topicRes = await client.sendPassUpdatePush('c'.repeat(64));
    assert.equal(topicRes.ok, false);
    assert.equal(topicRes.deadToken, false);
    assert.equal(topicRes.configError, true);

    // 4. Dropped HTTP/2 session triggers automatic single retry and succeeds!
    dropNextRequest = true;
    const retryRes = await client.sendPassUpdatePush('a'.repeat(64));
    assert.equal(retryRes.ok, true);
    assert.equal(retryRes.status, 200);
  } finally {
    client?.close();
    if (server) await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
