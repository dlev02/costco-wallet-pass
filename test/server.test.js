import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { loadConfig, preflightCertificates } from '../src/config.js';
import { WalletStore } from '../src/db.js';
import { ApnsClient } from '../src/apns.js';
import { RefreshScheduler } from '../src/scheduler.js';
import { createWalletServer } from '../src/server.js';
import { generateDevCerts } from '../scripts/setup-dev-certs.js';

// fetch() does not allow overriding Host, so use node:http for requests that need a custom Host header
function rawGetStatus(urlStr, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request(urlStr, { method: 'GET', headers }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end();
  });
}

async function startTestApp(initialNowMs = 1_765_440_010_000, envOverrides = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'costco-server-test-'));
  const certDir = path.join(tmpDir, 'certs');
  const { wwdrCert, passCert, passKey } = generateDevCerts(certDir);

  let nowMs = initialNowMs;
  const nowFn = () => nowMs;
  const setNowMs = (v) => { nowMs = v; };

  const encKeyHex = crypto.randomBytes(32).toString('hex');
  const config = loadConfig({
    NODE_ENV: 'development',
    HOST: '127.0.0.1',
    PORT: '0',
    WEB_SERVICE_URL: 'http://127.0.0.1:8787',
    DB_PATH: path.join(tmpDir, 'test.sqlite'),
    DATA_ENCRYPTION_KEY: encKeyHex,
    PASS_TYPE_IDENTIFIER: 'pass.com.test.costco',
    TEAM_IDENTIFIER: 'TEST000001',
    PASS_SIGNER_CERT_PATH: passCert,
    PASS_SIGNER_KEY_PATH: passKey,
    PASS_WWDR_CERT_PATH: wwdrCert,
    APNS_DRY_RUN: 'true',
    REFRESH_COOLDOWN_SECONDS: '0',
    DEV_PREVIEW: 'true',
    ...envOverrides,
  });

  const store = new WalletStore(config.dbPath, { encryptionKey: config.encryptionKey });
  const apns = new ApnsClient({
    passTypeIdentifier: config.passTypeIdentifier,
    certs: config.certs,
    dryRun: true,
  });
  const scheduler = new RefreshScheduler({ store, apns, config, nowFn });
  const server = createWalletServer({
    config,
    store,
    apns,
    scheduler,
    nowFn,
    assetsDir: path.join(tmpDir, 'empty-assets'),
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const cleanup = async () => {
    scheduler.stopAll();
    apns.close();
    await new Promise((resolve) => server.close(resolve));
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  return { baseUrl, config, store, apns, scheduler, nowFn, setNowMs, cleanup };
}

test('full PassKit Web Service lifecycle + Shortcut refresh + encrypted DB + install flow', async () => {
  const app = await startTestApp(1_765_440_010_000);
  try {
    const { member, refreshToken, installToken } = app.store.addMember({
      serialNumber: 'costco-member-01',
      displayName: 'Alex Smith',
      memberNumber: '111812345678',
      costcoDeviceId: 'secret-device-id-999',
      nowMs: app.nowFn(),
    });

    // Verify costco_device_id is actually encrypted at rest in SQLite
    const rawRow = app.store.db
      .prepare('SELECT costco_device_id, pass_auth_token FROM members WHERE serial_number = ?')
      .get('costco-member-01');
    assert.ok(rawRow.costco_device_id.startsWith('enc:v1:'));
    assert.ok(!rawRow.costco_device_id.includes('secret-device-id-999'));
    assert.ok(rawRow.pass_auth_token.startsWith('enc:v1:'));

    // 1. Health check
    const healthRes = await fetch(`${app.baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    assert.deepEqual(await healthRes.json(), { ok: true, status: 'healthy' });

    // 2. Initial install landing page + POST install (rejects bad token, serves .pkpass on valid token)
    const landingRes = await fetch(`${app.baseUrl}/install/costco-member-01`);
    assert.equal(landingRes.status, 200);
    assert.ok((await landingRes.text()).includes('Add to Apple Wallet'));

    const badInstall = await fetch(`${app.baseUrl}/api/install/costco-member-01`, {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong-token-000000000000' },
    });
    assert.equal(badInstall.status, 401);

    const goodInstall = await fetch(`${app.baseUrl}/api/install/costco-member-01`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(installToken)}`,
    });
    assert.equal(goodInstall.status, 200);
    assert.equal(goodInstall.headers.get('content-type'), 'application/vnd.apple.pkpass');
    const initialPkpass = Buffer.from(await goodInstall.arrayBuffer());
    assert.equal(initialPkpass.subarray(0, 2).toString('ascii'), 'PK');

    // Single-use install token must be rejected on second attempt
    const replayInstall = await fetch(`${app.baseUrl}/api/install/costco-member-01`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(installToken)}`,
    });
    assert.equal(replayInstall.status, 401);

    // Dev preview rejects proxied requests (X-Forwarded-For) but serves direct localhost
    const proxiedPreview = await fetch(`${app.baseUrl}/preview`, {
      headers: { 'X-Forwarded-For': '203.0.113.10' },
    });
    assert.equal(proxiedPreview.status, 403);
    const localPreview = await fetch(`${app.baseUrl}/preview`);
    assert.equal(localPreview.status, 200);
    // Dev preview also rejects a non-loopback Host header (tunnel without proxy headers, DNS rebinding)
    assert.equal(await rawGetStatus(`${app.baseUrl}/preview`, { Host: 'evil.example' }), 403);
    assert.equal(await rawGetStatus(`${app.baseUrl}/preview`, { Via: '1.1 some-proxy' }), 403);

    // 3. Register device (POST /v1/devices/:devId/registrations/:passType/:serial)
    const devId = 'iphone-lib-id-12345';
    const pushToken = 'f'.repeat(64);
    const regUrl = `${app.baseUrl}/v1/devices/${devId}/registrations/${app.config.passTypeIdentifier}/${member.serialNumber}`;

    // Wrong auth -> 401
    const regUnauth = await fetch(regUrl, {
      method: 'POST',
      headers: {
        Authorization: 'ApplePass invalid-token-1234567890',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ pushToken }),
    });
    assert.equal(regUnauth.status, 401);

    // Invalid pushToken format -> 400
    const regBadPush = await fetch(regUrl, {
      method: 'POST',
      headers: {
        Authorization: `ApplePass ${member.passAuthToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ pushToken: '../evil/path' }),
    });
    assert.equal(regBadPush.status, 400);

    // First registration -> 201
    const reg1 = await fetch(regUrl, {
      method: 'POST',
      headers: {
        Authorization: `ApplePass ${member.passAuthToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ pushToken }),
    });
    assert.equal(reg1.status, 201);

    // Duplicate registration -> 200
    const reg2 = await fetch(regUrl, {
      method: 'POST',
      headers: {
        Authorization: `ApplePass ${member.passAuthToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ pushToken }),
    });
    assert.equal(reg2.status, 200);

    // 4. List updatable passes (GET /v1/devices/:devId/registrations/:passType)
    const listUrl = `${app.baseUrl}/v1/devices/${devId}/registrations/${app.config.passTypeIdentifier}`;
    const list1 = await fetch(listUrl);
    assert.equal(list1.status, 200);
    const list1Json = await list1.json();
    assert.deepEqual(list1Json.serialNumbers, ['costco-member-01']);
    assert.ok(list1Json.lastUpdated);

    // Asking with passesUpdatedSince = lastUpdated -> 204 No Content
    const list2 = await fetch(`${listUrl}?passesUpdatedSince=${list1Json.lastUpdated}`);
    assert.equal(list2.status, 204);

    // 5. Fetch updated pass & test If-Modified-Since -> 304
    const passUrl = `${app.baseUrl}/v1/passes/${app.config.passTypeIdentifier}/${member.serialNumber}`;
    const passRes1 = await fetch(passUrl, {
      headers: { Authorization: `ApplePass ${member.passAuthToken}` },
    });
    assert.equal(passRes1.status, 200);
    const lastModified = passRes1.headers.get('last-modified');
    assert.ok(lastModified);

    const passRes304 = await fetch(passUrl, {
      headers: {
        Authorization: `ApplePass ${member.passAuthToken}`,
        'If-Modified-Since': lastModified,
      },
    });
    assert.equal(passRes304.status, 304);

    // 6. Trigger Shortcut refresh (POST /api/refresh) -> bumps updatedAt + sends dry-run APNs push
    const badRefresh = await fetch(`${app.baseUrl}/api/refresh`, {
      method: 'POST',
      headers: { Authorization: 'Bearer not-a-real-token-0000' },
    });
    assert.equal(badRefresh.status, 401);

    app.setNowMs(app.nowFn() + 10_000);
    const refreshRes = await fetch(`${app.baseUrl}/api/refresh`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${refreshToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ mode: 'burst' }),
    });
    assert.equal(refreshRes.status, 200);
    const refreshJson = await refreshRes.json();
    assert.equal(refreshJson.ok, true);
    assert.equal(refreshJson.devicesNotified, 1);
    assert.ok(refreshJson.burstActiveUntil);
    assert.equal(app.apns.dryRunLog.length, 1);

    // Now Apple Wallet checks for updated serial numbers using previous tag -> returns serial again!
    const list3 = await fetch(`${listUrl}?passesUpdatedSince=${list1Json.lastUpdated}`);
    assert.equal(list3.status, 200);
    const list3Json = await list3.json();
    assert.deepEqual(list3Json.serialNumbers, ['costco-member-01']);

    // And fetching the pass with previous If-Modified-Since now returns 200 with fresh pass!
    const passResAfterRefresh = await fetch(passUrl, {
      headers: {
        Authorization: `ApplePass ${member.passAuthToken}`,
        'If-Modified-Since': lastModified,
      },
    });
    assert.equal(passResAfterRefresh.status, 200);

    // 7. Check status & stop burst
    const statusRes = await fetch(`${app.baseUrl}/api/status`, {
      headers: { Authorization: `Bearer ${refreshToken}` },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.registeredDevices, 1);
    assert.equal(statusJson.burst.active, true);

    const stopRes = await fetch(`${app.baseUrl}/api/refresh/stop`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${refreshToken}` },
    });
    assert.equal(stopRes.status, 200);
    assert.equal((await stopRes.json()).stopped, true);

    // 8. Apple Wallet log endpoint (POST /v1/log)
    const logRes = await fetch(`${app.baseUrl}/v1/log`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ logs: ['[test] Pass update succeeded'] }),
    });
    assert.equal(logRes.status, 200);
    assert.equal(app.store.getRecentPassLogs(5).length, 1);

    // 9. Rotate passAuthToken -> old token works once for graceful handover, then is rejected
    const oldPassAuth = member.passAuthToken;
    app.store.rotateMemberTokens(member.serialNumber, {
      rotateRefresh: false,
      rotateInstall: false,
      rotatePassAuth: true,
      nowMs: app.nowFn() + 5000,
    });
    const graceFetch = await fetch(passUrl, {
      headers: { Authorization: `ApplePass ${oldPassAuth}` },
    });
    assert.equal(graceFetch.status, 200);
    const revokedFetch = await fetch(passUrl, {
      headers: { Authorization: `ApplePass ${oldPassAuth}` },
    });
    assert.equal(revokedFetch.status, 401);
    const rotatedMember = app.store.getMemberBySerial(member.serialNumber);
    const newAuthFetch = await fetch(passUrl, {
      headers: { Authorization: `ApplePass ${rotatedMember.passAuthToken}` },
    });
    assert.equal(newAuthFetch.status, 200);

    // 10. Unregister device (DELETE /v1/devices/...) using the new rotated token
    const delRes = await fetch(regUrl, {
      method: 'DELETE',
      headers: { Authorization: `ApplePass ${rotatedMember.passAuthToken}` },
    });
    assert.equal(delRes.status, 200);
    assert.equal(app.store.getPushTokensForSerial(app.config.passTypeIdentifier, member.serialNumber).length, 0);
  } finally {
    await app.cleanup();
  }
});

test('failed-auth rate limit cannot be dodged with forged client-IP headers behind a trusted proxy', async () => {
  const sendBadRefresh = (app, i) =>
    fetch(`${app.baseUrl}/api/refresh`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer not-a-real-token-0000',
        // Attacker-controlled values that change on every request
        'Fly-Client-IP': `198.51.100.${i}`,
        'CF-Connecting-IP': `198.51.100.${i}`,
        // Left-most entry is attacker-supplied; right-most is what the trusted proxy appended
        'X-Forwarded-For': `192.0.2.${i}, 203.0.113.10`,
      },
    }).then(async (res) => {
      await res.arrayBuffer();
      return res.status;
    });

  // Default: only the right-most X-Forwarded-For entry counts, so all 21 attempts share one bucket
  const app = await startTestApp(1_765_440_010_000, { TRUST_PROXY: 'true', DEV_PREVIEW: 'false' });
  try {
    const statuses = [];
    for (let i = 0; i < 21; i++) statuses.push(await sendBadRefresh(app, i));
    assert.deepEqual(statuses.slice(0, 20), Array(20).fill(401));
    assert.equal(statuses[20], 429);
  } finally {
    await app.cleanup();
  }

  // Explicit opt-in: the named platform header becomes the rate-limit key
  const flyApp = await startTestApp(1_765_440_010_000, {
    TRUST_PROXY: 'true',
    CLIENT_IP_HEADER: 'Fly-Client-IP',
    DEV_PREVIEW: 'false',
  });
  try {
    assert.equal(flyApp.config.clientIpHeader, 'fly-client-ip');
    const statuses = [];
    for (let i = 0; i < 21; i++) statuses.push(await sendBadRefresh(flyApp, i));
    assert.deepEqual(statuses, Array(21).fill(401));
  } finally {
    await flyApp.cleanup();
  }
});

test('config validation & certificate preflight enforce security invariants', () => {
  // CLIENT_IP_HEADER is only honored together with TRUST_PROXY and must be a plain header name
  assert.throws(() => loadConfig({ CLIENT_IP_HEADER: 'fly-client-ip' }));
  assert.throws(() => loadConfig({ TRUST_PROXY: 'true', CLIENT_IP_HEADER: 'bad header:name' }));

  // DEV_PREVIEW must fail on non-loopback host
  assert.throws(() =>
    loadConfig({
      NODE_ENV: 'development',
      HOST: '0.0.0.0',
      DEV_PREVIEW: 'true',
    })
  );

  // COSTCO_QR_VERSION must be 2 digits
  assert.throws(() =>
    loadConfig({
      COSTCO_QR_VERSION: '1',
    })
  );

  // DEFAULT_LOCATIONS_JSON rejects null elements cleanly
  assert.throws(() =>
    loadConfig({
      DEFAULT_LOCATIONS_JSON: '[null]',
    })
  );

  // Preflight fails on missing cert paths
  const badConfig = loadConfig({
    PASS_SIGNER_CERT_PATH: '/nonexistent/pass.pem',
    PASS_SIGNER_KEY_PATH: '/nonexistent/key.pem',
    PASS_WWDR_CERT_PATH: '/nonexistent/wwdr.pem',
  });
  assert.throws(() => preflightCertificates(badConfig));
});
