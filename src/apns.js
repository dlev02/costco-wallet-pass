import fs from 'node:fs';
import http2 from 'node:http2';
import { sanitizeLogString } from './crypto-utils.js';

const PUSH_TOKEN_RE = /^[0-9a-fA-F]{32,256}$/;

/**
 * Validates an Apple APNs hex push token.
 * @param {string} token
 */
export function isValidPushToken(token) {
  return typeof token === 'string' && PUSH_TOKEN_RE.test(token);
}

/**
 * HTTP/2 APNs client for silent Apple Wallet PassKit update pushes.
 * Uses the same Pass Type ID client certificate & private key used to sign passes.
 */
export class ApnsClient {
  /**
   * @param {{
   *   passTypeIdentifier: string,
   *   certs: { signerCertPath: string, signerKeyPath: string, signerKeyPassphrase?: string },
   *   host?: string,
   *   port?: number,
   *   caCertPath?: string,
   *   idleTimeoutMs?: number,
   *   dryRun?: boolean,
   *   logger?: Console
   * }} options
   */
  constructor(options) {
    this.passTypeIdentifier = options.passTypeIdentifier;
    this.certs = options.certs;
    this.host = options.host || 'api.push.apple.com';
    this.port = options.port || 443;
    this.caCertPath = options.caCertPath || null;
    this.idleTimeoutMs = options.idleTimeoutMs ?? 60_000;
    this.dryRun = Boolean(options.dryRun);
    this.logger = options.logger || console;
    this.session = null;
    this.dryRunLog = [];
  }

  #destroySession(session = this.session) {
    if (session && !session.destroyed) {
      try {
        session.destroy();
      } catch {
        // Ignore teardown errors
      }
    }
    if (this.session === session) {
      this.session = null;
    }
  }

  #getSession() {
    if (this.session && !this.session.closed && !this.session.destroyed) {
      return this.session;
    }

    const cert = fs.readFileSync(this.certs.signerCertPath);
    const key = fs.readFileSync(this.certs.signerKeyPath);
    const tlsOpts = { cert, key };
    if (this.certs.signerKeyPassphrase) {
      tlsOpts.passphrase = this.certs.signerKeyPassphrase;
    }
    if (this.caCertPath) {
      tlsOpts.ca = fs.readFileSync(this.caCertPath);
    }

    const session = http2.connect(`https://${this.host}:${this.port}`, tlsOpts);
    session.setTimeout(this.idleTimeoutMs, () => {
      if (!session.destroyed) session.close();
      if (this.session === session) this.session = null;
    });
    session.on('error', (err) => {
      this.logger.error(`[apns] HTTP/2 session error: ${sanitizeLogString(err.message)}`);
      this.#destroySession(session);
    });
    session.on('close', () => {
      if (this.session === session) this.session = null;
    });
    session.on('goaway', () => {
      if (this.session === session) this.session = null;
    });

    this.session = session;
    return session;
  }

  #sendOnce(pushToken, expirationUnixSec, timeoutMs) {
    let session;
    try {
      session = this.#getSession();
    } catch (err) {
      return Promise.resolve({
        ok: false,
        status: 502,
        reason: sanitizeLogString(err.message, 120),
        transportError: true,
      });
    }

    return new Promise((resolve) => {
      let settled = false;
      const done = (res) => {
        if (!settled) {
          settled = true;
          resolve(res);
        }
      };

      let req;
      try {
        req = session.request({
          ':method': 'POST',
          ':path': `/3/device/${pushToken}`,
          'apns-topic': this.passTypeIdentifier,
          'apns-push-type': 'background',
          'apns-priority': '5',
          'apns-expiration': String(expirationUnixSec),
          'content-type': 'application/json',
        });
      } catch (err) {
        this.#destroySession(session);
        done({
          ok: false,
          status: 502,
          reason: sanitizeLogString(err.message, 120),
          transportError: true,
        });
        return;
      }

      req.setTimeout(timeoutMs, () => {
        req.close(http2.constants.NGHTTP2_CANCEL);
        this.#destroySession(session);
        done({ ok: false, status: 504, reason: 'ApnsRequestTimeout', transportError: true });
      });

      let status = 0;
      const chunks = [];

      req.on('response', (headers) => {
        status = Number(headers[':status'] || 0);
      });

      req.on('data', (chunk) => {
        if (chunks.length < 16) chunks.push(chunk);
      });

      req.on('end', () => {
        if (status === 0) {
          this.#destroySession(session);
          done({
            ok: false,
            status: 502,
            reason: 'ApnsNoResponseStatus',
            transportError: true,
          });
          return;
        }
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        let reason;
        let timestampMs;
        if (bodyStr) {
          try {
            const parsed = JSON.parse(bodyStr);
            reason = parsed.reason;
            if (Number.isFinite(Number(parsed.timestamp))) {
              timestampMs = Number(parsed.timestamp);
            }
          } catch {
            reason = sanitizeLogString(bodyStr, 120);
          }
        }
        // Only prune genuinely dead tokens; never prune on cert/topic mismatch (DeviceTokenNotForTopic / 403)
        const deadToken =
          status === 410 ||
          (status === 400 && reason === 'BadDeviceToken');
        const configError =
          status === 403 ||
          (status === 400 && reason === 'DeviceTokenNotForTopic');
        done({
          ok: status === 200,
          status,
          reason,
          timestampMs,
          deadToken,
          configError,
        });
      });

      req.on('error', (err) => {
        this.#destroySession(session);
        done({
          ok: false,
          status: 502,
          reason: sanitizeLogString(err.message, 120),
          transportError: true,
        });
      });

      req.on('close', () => {
        if (!settled) {
          this.#destroySession(session);
          done({
            ok: false,
            status: 502,
            reason: 'ApnsStreamClosedEarly',
            transportError: true,
          });
        }
      });

      // Apple Wallet update pushes carry an empty JSON object payload
      req.end('{}');
    });
  }

  /**
   * Sends a single silent PassKit update push ({}) to an APNs push token.
   * Retries once on a fresh HTTP/2 session if the cached socket was stale/dropped by NAT.
   */
  async sendPassUpdatePush(pushToken, opts = {}) {
    if (!isValidPushToken(pushToken)) {
      return { ok: false, status: 400, reason: 'InvalidPushTokenFormat', deadToken: true };
    }

    const expirationUnixSec = opts.expirationUnixSec ?? Math.floor(Date.now() / 1000) + 300;
    const timeoutMs = opts.timeoutMs ?? 10_000;

    if (this.dryRun) {
      const entry = {
        at: new Date().toISOString(),
        topic: this.passTypeIdentifier,
        pushTokenPrefix: `${pushToken.slice(0, 8)}…`,
        expirationUnixSec,
      };
      this.dryRunLog.push(entry);
      if (this.dryRunLog.length > 200) this.dryRunLog.shift();
      return { ok: true, status: 200, dryRun: true };
    }

    const first = await this.#sendOnce(pushToken, expirationUnixSec, timeoutMs);
    if (!first.ok && first.transportError) {
      this.logger.warn(`[apns] Retrying push on fresh HTTP/2 session after ${first.reason}`);
      return await this.#sendOnce(pushToken, expirationUnixSec, timeoutMs);
    }
    return first;
  }

  close() {
    if (this.session && !this.session.destroyed) {
      this.session.close();
      this.session = null;
    }
  }
}
