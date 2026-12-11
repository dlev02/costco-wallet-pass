import { getTimeWindow } from './costco-qr.js';
import { sanitizeLogString } from './crypto-utils.js';

/**
 * Manages on-demand single refreshes and boundary-aligned burst refreshes (BURST_DURATION_MINUTES, default 30)
 * for Costco Apple Wallet passes.
 */
export class RefreshScheduler {
  /**
   * @param {{
   *   store: import('./db.js').WalletStore,
   *   apns: { sendPassUpdatePush: Function },
   *   config: ReturnType<import('./config.js').loadConfig>,
   *   nowFn?: () => number,
   *   logger?: Console
   * }} deps
   */
  constructor({ store, apns, config, nowFn = () => Date.now(), logger = console }) {
    this.store = store;
    this.apns = apns;
    this.config = config;
    this.nowFn = nowFn;
    this.logger = logger;

    /** @type {Map<string, { timer: NodeJS.Timeout | null, endsAtMs: number, pushesSent: number }>} */
    this.activeBursts = new Map();
    /** @type {Map<string, number>} */
    this.lastManualPushMs = new Map();
  }

  /**
   * Immediately updates the member's pass timestamp and sends a silent APNs push
   * to all devices registered for that pass. Prunes dead push tokens automatically.
   */
  async pushNow(serialNumber) {
    const nowMs = this.nowFn();
    const updatedAtMs = this.store.touchMemberUpdatedAt(serialNumber, nowMs);
    if (updatedAtMs === null) {
      throw new Error(`Member not found: ${serialNumber}`);
    }

    const targets = this.store.getPushTokensForSerial(this.config.passTypeIdentifier, serialNumber);
    const window = getTimeWindow(nowMs, this.config.costcoQr.windowMs);
    const expirationUnixSec = Math.max(
      Math.floor(window.endsAtMs / 1000),
      Math.floor(nowMs / 1000) + 60
    );

    let sent = 0;
    let failed = 0;
    let pruned = 0;

    const results = await Promise.allSettled(
      targets.map(async ({ pushToken }) => {
        const res = await this.apns.sendPassUpdatePush(pushToken, { expirationUnixSec });
        return { pushToken, res };
      })
    );

    for (const outcome of results) {
      if (outcome.status === 'rejected') {
        failed++;
        this.logger.error(
          `[scheduler] Unexpected APNs push error for ${serialNumber}: ${sanitizeLogString(outcome.reason?.message || outcome.reason)}`
        );
        continue;
      }
      const { pushToken, res } = outcome.value;
      if (res.ok) {
        sent++;
      } else {
        failed++;
        if (res.configError) {
          this.logger.error(
            `[scheduler] APNs CONFIGURATION ERROR for ${serialNumber}: status=${res.status} reason=${sanitizeLogString(res.reason)} - check PASS_TYPE_IDENTIFIER and Pass Signing Certificate (tokens preserved)`
          );
        } else {
          this.logger.warn(
            `[scheduler] APNs push failed for ${serialNumber}: status=${res.status} reason=${sanitizeLogString(res.reason)}`
          );
        }
        if (res.deadToken) {
          pruned += this.store.removePushToken(pushToken, res.timestampMs ?? null);
        }
      }
    }

    let warning = null;
    if (targets.length === 0) {
      warning = 'No iPhone or Apple Watch is registered for this pass yet - add the pass to Apple Wallet first.';
    } else if (sent === 0 && failed > 0) {
      warning = 'APNs push failed for all registered devices - pull down on the back of the pass in Apple Wallet to refresh manually.';
    }

    return {
      serialNumber,
      updatedAtMs,
      validUntil: window.endsAt.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      nextWindowAt: window.endsAt.toISOString().replace(/\.\d{3}Z$/, 'Z'),
      devicesTargeted: targets.length,
      devicesNotified: sent,
      failed,
      pruned,
      ...(warning ? { warning } : {}),
    };
  }

  /**
   * Handles a Shortcut or automation refresh trigger.
   *
   * @param {string} serialNumber
   * @param {{ mode?: 'burst' | 'single', durationMinutes?: number }} [opts]
   */
  async triggerRefresh(serialNumber, opts = {}) {
    const mode = opts.mode === 'single' ? 'single' : 'burst';
    const nowMs = this.nowFn();

    // Respect per-member cooldown to prevent accidental rapid taps from spamming APNs
    const lastManual = this.lastManualPushMs.get(serialNumber) ?? 0;
    const cooldownRemainingMs = this.config.burst.cooldownMs - (nowMs - lastManual);

    let pushResult;
    let throttled = false;

    if (cooldownRemainingMs > 0 && this.config.burst.cooldownMs > 0) {
      throttled = true;
      const window = getTimeWindow(nowMs, this.config.costcoQr.windowMs);
      const targets = this.store.getPushTokensForSerial(this.config.passTypeIdentifier, serialNumber);
      pushResult = {
        serialNumber,
        updatedAtMs: this.store.getMemberBySerial(serialNumber)?.updatedAtMs ?? nowMs,
        validUntil: window.endsAt.toISOString().replace(/\.\d{3}Z$/, 'Z'),
        nextWindowAt: window.endsAt.toISOString().replace(/\.\d{3}Z$/, 'Z'),
        devicesTargeted: targets.length,
        devicesNotified: 0,
        failed: 0,
        pruned: 0,
      };
    } else {
      pushResult = await this.pushNow(serialNumber);
      // Only consume cooldown if a push actually succeeded (failed pushes can be retried immediately)
      if (pushResult.devicesNotified > 0 || pushResult.devicesTargeted === 0) {
        this.lastManualPushMs.set(serialNumber, nowMs);
      }
    }

    let burstActiveUntil = null;
    if (mode === 'burst') {
      const requestedDurationMs = Number.isFinite(opts.durationMinutes)
        ? Math.min(Math.max(opts.durationMinutes, 5), 180) * 60_000
        : this.config.burst.durationMs;
      const endsAtMs = nowMs + requestedDurationMs;
      this.#startOrResetBurst(serialNumber, endsAtMs);
      burstActiveUntil = new Date(endsAtMs).toISOString();
    } else {
      this.stopBurst(serialNumber);
    }

    return {
      ...pushResult,
      mode,
      throttled,
      cooldownRemainingSeconds: throttled ? Math.ceil(cooldownRemainingMs / 1000) : 0,
      burstActiveUntil,
    };
  }

  #startOrResetBurst(serialNumber, endsAtMs) {
    const existing = this.activeBursts.get(serialNumber);
    if (existing?.timer) {
      clearTimeout(existing.timer);
    }
    const state = {
      timer: null,
      endsAtMs,
      pushesSent: (existing?.pushesSent ?? 0) + 1,
    };
    this.activeBursts.set(serialNumber, state);
    this.#scheduleNextTick(serialNumber, state);
  }

  #scheduleNextTick(serialNumber, state) {
    const nowMs = this.nowFn();
    if (nowMs >= state.endsAtMs) {
      this.activeBursts.delete(serialNumber);
      return;
    }

    const window = getTimeWindow(nowMs, this.config.costcoQr.windowMs);
    const nextRunAtMs = window.endsAtMs + this.config.burst.boundaryDelayMs;

    if (nextRunAtMs > state.endsAtMs) {
      // No more full windows before burst ends; schedule cleanup
      const remaining = Math.max(10, state.endsAtMs - nowMs);
      state.timer = setTimeout(() => {
        if (this.activeBursts.get(serialNumber) === state) {
          this.activeBursts.delete(serialNumber);
        }
      }, remaining);
      state.timer.unref?.();
      return;
    }

    const delayMs = Math.max(50, nextRunAtMs - nowMs);
    state.timer = setTimeout(async () => {
      if (this.activeBursts.get(serialNumber) !== state) return;
      try {
        // Stop automatically if member was deleted or has zero registered devices
        const member = this.store.getMemberBySerial(serialNumber);
        if (!member) {
          this.activeBursts.delete(serialNumber);
          return;
        }
        const targets = this.store.getPushTokensForSerial(this.config.passTypeIdentifier, serialNumber);
        if (targets.length === 0) {
          this.activeBursts.delete(serialNumber);
          return;
        }
        await this.pushNow(serialNumber);
        state.pushesSent += 1;
      } catch (err) {
        this.logger.error(
          `[scheduler] Burst push error for ${serialNumber}: ${sanitizeLogString(err.message)}`
        );
      }
      if (this.activeBursts.get(serialNumber) === state) {
        this.#scheduleNextTick(serialNumber, state);
      }
    }, delayMs);
    state.timer.unref?.();
  }

  stopBurst(serialNumber) {
    const existing = this.activeBursts.get(serialNumber);
    if (!existing) return false;
    if (existing.timer) clearTimeout(existing.timer);
    this.activeBursts.delete(serialNumber);
    return true;
  }

  getBurstStatus(serialNumber) {
    const state = this.activeBursts.get(serialNumber);
    if (!state) return { active: false, endsAt: null, pushesSent: 0 };
    return {
      active: true,
      endsAt: new Date(state.endsAtMs).toISOString(),
      pushesSent: state.pushesSent,
    };
  }

  stopAll() {
    for (const state of this.activeBursts.values()) {
      if (state.timer) clearTimeout(state.timer);
    }
    this.activeBursts.clear();
  }
}
