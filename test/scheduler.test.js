import test from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { WalletStore } from '../src/db.js';
import { RefreshScheduler } from '../src/scheduler.js';

function makeFixture(overrides = {}) {
  const config = loadConfig({
    NODE_ENV: 'development',
    WEB_SERVICE_URL: 'http://127.0.0.1:8787',
    PASS_TYPE_IDENTIFIER: 'pass.com.test.costco',
    TEAM_IDENTIFIER: 'TEST000001',
    BURST_DURATION_MINUTES: '60',
    BURST_BOUNDARY_DELAY_SECONDS: '2',
    REFRESH_COOLDOWN_SECONDS: '15',
    ...overrides,
  });
  const store = new WalletStore(':memory:');
  const { member } = store.addMember({
    serialNumber: 'costco-sched-01',
    displayName: 'Test User',
    memberNumber: '111812345678',
    costcoDeviceId: 'sched-device-1',
  });
  return { config, store, member };
}

test('RefreshScheduler sends APNs pushes and prunes 410 dead tokens automatically', async () => {
  const { config, store, member } = makeFixture();
  try {
    const aliveToken = 'a'.repeat(64);
    const deadToken = 'b'.repeat(64);
    store.registerDevice({
      deviceLibraryIdentifier: 'dev-alive',
      passTypeIdentifier: config.passTypeIdentifier,
      serialNumber: member.serialNumber,
      pushToken: aliveToken,
    });
    store.registerDevice({
      deviceLibraryIdentifier: 'dev-dead',
      passTypeIdentifier: config.passTypeIdentifier,
      serialNumber: member.serialNumber,
      pushToken: deadToken,
    });

    const sent = [];
    const mockApns = {
      async sendPassUpdatePush(token) {
        sent.push(token);
        if (token === deadToken) {
          return { ok: false, status: 410, reason: 'Unregistered', deadToken: true };
        }
        return { ok: true, status: 200 };
      },
    };

    const scheduler = new RefreshScheduler({ store, apns: mockApns, config });
    const res = await scheduler.triggerRefresh(member.serialNumber, { mode: 'single' });

    assert.equal(sent.length, 2);
    assert.equal(res.devicesNotified, 1);
    assert.equal(res.failed, 1);
    assert.equal(res.pruned, 1);
    assert.equal(res.burstActiveUntil, null);

    // Dead device should now be gone from DB
    const remaining = store.getPushTokensForSerial(config.passTypeIdentifier, member.serialNumber);
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].pushToken, aliveToken);
    scheduler.stopAll();
  } finally {
    store.close();
  }
});

test('RefreshScheduler enforces cooldown and manages burst start/stop cleanly', async () => {
  const { config, store, member } = makeFixture({ REFRESH_COOLDOWN_SECONDS: '30' });
  try {
    store.registerDevice({
      deviceLibraryIdentifier: 'dev-1',
      passTypeIdentifier: config.passTypeIdentifier,
      serialNumber: member.serialNumber,
      pushToken: 'c'.repeat(64),
    });

    let pushCount = 0;
    const mockApns = {
      async sendPassUpdatePush() {
        pushCount++;
        return { ok: true, status: 200 };
      },
    };

    let fakeNow = 1_765_440_010_000;
    const scheduler = new RefreshScheduler({
      store,
      apns: mockApns,
      config,
      nowFn: () => fakeNow,
    });

    // First tap triggers push + starts the burst (60 min in this fixture)
    const r1 = await scheduler.triggerRefresh(member.serialNumber, { mode: 'burst' });
    assert.equal(pushCount, 1);
    assert.equal(r1.throttled, false);
    assert.ok(r1.burstActiveUntil);
    assert.equal(scheduler.getBurstStatus(member.serialNumber).active, true);

    // Immediate second tap within 30s cooldown does NOT send a duplicate APNs push
    fakeNow += 5_000;
    const r2 = await scheduler.triggerRefresh(member.serialNumber, { mode: 'burst' });
    assert.equal(pushCount, 1);
    assert.equal(r2.throttled, true);
    assert.ok(r2.cooldownRemainingSeconds > 0);

    // Stop burst
    assert.equal(scheduler.stopBurst(member.serialNumber), true);
    assert.equal(scheduler.getBurstStatus(member.serialNumber).active, false);
    scheduler.stopAll();
  } finally {
    store.close();
  }
});
