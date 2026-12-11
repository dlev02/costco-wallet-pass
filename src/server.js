import http from 'node:http';
import { getTimeWindow, generateCostcoQrPayload } from './costco-qr.js';
import { isValidPushToken } from './apns.js';
import { sanitizeLogString } from './crypto-utils.js';
import { buildSignedPkpass, formatMemberNumberForDisplay } from './pass-signer.js';
import { RateLimiter } from './rate-limit.js';

const MAX_JSON_BODY_BYTES = 4 * 1024;
const MAX_LOG_BODY_BYTES = 16 * 1024;
const ID_PARAM_RE = /^[A-Za-z0-9._-]{1,128}$/;

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendJson(res, status, payload, extraHeaders = {}) {
  setSecurityHeaders(res);
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    ...extraHeaders,
  });
  res.end(body);
}

function sendEmpty(res, status, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, extraHeaders);
  res.end();
}

function sendHtml(
  res,
  status,
  html,
  csp = "default-src 'none'; base-uri 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'"
) {
  setSecurityHeaders(res);
  const body = Buffer.from(html, 'utf8');
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': csp,
    'Content-Length': body.length,
  });
  res.end(body);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const MAX_CLIENT_IP_KEY_LENGTH = 64;

/**
 * Resolves the client IP used as the rate-limit key.
 *
 * Without TRUST_PROXY this is always the TCP peer address. With TRUST_PROXY it is the right-most
 * X-Forwarded-For entry (the one appended by the nearest trusted proxy; anything to its left is
 * client-controlled). Platform headers such as fly-client-ip or cf-connecting-ip are honored only
 * when explicitly named via CLIENT_IP_HEADER, because behind any other proxy a client can forge
 * them and get a fresh rate-limit bucket on every request.
 */
function getClientIp(req, trustProxy, clientIpHeader = '') {
  if (trustProxy) {
    if (clientIpHeader) {
      const platformIp = req.headers[clientIpHeader];
      if (typeof platformIp === 'string' && platformIp.trim()) {
        return platformIp.trim().slice(0, MAX_CLIENT_IP_KEY_LENGTH);
      }
    }
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length > 0) return parts[parts.length - 1].slice(0, MAX_CLIENT_IP_KEY_LENGTH);
    }
  }
  return req.socket?.remoteAddress || 'unknown';
}

function isLoopbackAddress(addr) {
  if (!addr) return false;
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

/**
 * True only when the Host header names this machine's loopback interface. Rejects requests that
 * arrive through a tunnel/reverse proxy or via DNS rebinding from a hostile web page.
 */
function isLoopbackHostHeader(hostHeader) {
  if (typeof hostHeader !== 'string') return false;
  const hostname = hostHeader.trim().toLowerCase().replace(/:\d+$/, '');
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '[::1]';
}

const PROXY_INDICATOR_HEADERS = [
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
  'forwarded',
  'via',
  'cf-connecting-ip',
  'fly-client-ip',
];

function readBodyLimited(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });

    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

async function readJsonBody(req, maxBytes = MAX_JSON_BODY_BYTES) {
  const buf = await readBodyLimited(req, maxBytes);
  if (buf.length === 0) return {};
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      const err = new Error('JSON body must be an object');
      err.statusCode = 400;
      throw err;
    }
    return parsed;
  } catch (err) {
    if (err.statusCode) throw err;
    const parseErr = new Error('Invalid JSON body');
    parseErr.statusCode = 400;
    throw parseErr;
  }
}

function extractAuthScheme(req, scheme) {
  const header = req.headers.authorization;
  if (typeof header !== 'string') return null;
  const prefix = `${scheme} `;
  if (!header.startsWith(prefix)) return null;
  const token = header.slice(prefix.length).trim();
  return token.length > 0 ? token : null;
}

function decodeSafeParam(raw) {
  try {
    const decoded = decodeURIComponent(raw);
    if (!ID_PARAM_RE.test(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Computes effective Last-Modified whole-second timestamp for a member pass.
 * Advances whenever either a manual refresh bumped updatedAtMs OR a new 5-minute Costco window began.
 */
function getEffectiveLastModifiedSec(member, nowMs, windowMs) {
  const window = getTimeWindow(nowMs, windowMs);
  const effectiveMs = Math.max(member.updatedAtMs, window.startsAtMs);
  return Math.floor(effectiveMs / 1000);
}

function buildInstallLandingHtml(serialNumber, basePath = '') {
  const safeSerial = escapeHtml(serialNumber);
  const formAction = `${basePath}/api/install/${encodeURIComponent(serialNumber)}`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Add Costco Pass to Apple Wallet</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif;
      background: #0b1426; color: #f4f7fb; padding: 24px;
    }
    .card {
      width: 100%; max-width: 380px; background: #112240; border-radius: 20px;
      padding: 28px 24px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
      border: 1px solid rgba(255,255,255,0.08); text-align: center;
    }
    .badge {
      display: inline-block; background: #e31837; color: #fff; font-weight: 700;
      font-size: 12px; letter-spacing: 0.12em; padding: 4px 10px; border-radius: 999px;
      margin-bottom: 14px;
    }
    h1 { font-size: 22px; margin: 0 0 10px; }
    p { font-size: 14px; line-height: 1.5; color: #b7c8e0; margin: 0 0 22px; }
    button {
      width: 100%; border: 0; border-radius: 14px; padding: 14px 18px;
      font-size: 16px; font-weight: 600; background: #000; color: #fff;
      cursor: pointer; border: 1px solid rgba(255,255,255,0.22);
    }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .err { color: #ff8a99; font-size: 13px; margin-top: 14px; display: none; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">COSTCO WALLET PASS</div>
    <h1>Add to Apple Wallet</h1>
    <p>Open this link in <strong>Safari</strong> on your iPhone, then tap below to install your live-updating Costco pass (automatically syncs to Apple Watch). This install link is single-use.</p>
    <form id="installForm" method="POST" action="${escapeHtml(formAction)}">
      <input type="hidden" name="token" id="tokenInput" value="">
      <button type="submit" id="submitBtn" disabled>Add to Apple Wallet</button>
    </form>
    <div id="errBox" class="err">Missing install token in link. Ask for a fresh install link.</div>
    <p style="margin-top:16px;font-size:12px;color:#8aa0c2;">Pass ID: ${safeSerial}</p>
  </div>
  <script>
    (function () {
      var hash = window.location.hash || '';
      var params = new URLSearchParams(hash.replace(/^#/, ''));
      var token = params.get('token') || '';
      var input = document.getElementById('tokenInput');
      var btn = document.getElementById('submitBtn');
      var err = document.getElementById('errBox');
      if (token.length >= 16) {
        input.value = token;
        btn.disabled = false;
        try {
          window.history.replaceState(null, '', window.location.pathname + window.location.search);
        } catch (e) {}
      } else {
        err.style.display = 'block';
      }
    })();
  </script>
</body>
</html>`;
}

function buildDevPreviewHtml(members, config, scheduler, apns, nowMs) {
  const cards = members.map((m) => {
    const qr = generateCostcoQrPayload({
      memberNumber: m.memberNumber,
      deviceId: m.costcoDeviceId,
      nowMs,
      salt: config.costcoQr.salt,
      version: config.costcoQr.version,
      windowMs: config.costcoQr.windowMs,
    });
    const burst = scheduler.getBurstStatus(m.serialNumber);
    const secsLeft = Math.ceil(qr.remainingMs / 1000);
    return `
      <div class="pass">
        <div class="pass-top">
          <span class="logo">COSTCO</span>
          <span class="tier">${escapeHtml(m.tier)}</span>
        </div>
        <div class="label">MEMBER</div>
        <div class="name">${escapeHtml(m.displayName)}</div>
        <div class="row">
          <div>
            <div class="label">MEMBER NUMBER</div>
            <div class="val">${escapeHtml(formatMemberNumberForDisplay(m.memberNumber))}</div>
          </div>
          <div>
            <div class="label">QR VALID FOR</div>
            <div class="val">${secsLeft}s (until ${escapeHtml(qr.endsAt.toLocaleTimeString())})</div>
          </div>
        </div>
        <div class="qr-box">
          <div class="qr-label">LIVE 30-DIGIT QR PAYLOAD (BUCKET ${qr.bucket})</div>
          <code class="qr-code">${escapeHtml(qr.payload)}</code>
          <div class="qr-parts">
            <span>Prefix: 96000</span>
            <span>Member: ${escapeHtml(qr.paddedMemberNumber)}</span>
            <span>Ver: 00${escapeHtml(qr.version)}</span>
            <span>Token: <strong>${escapeHtml(qr.dynamicToken)}</strong></span>
          </div>
        </div>
        <div class="meta">
          Serial: <code>${escapeHtml(m.serialNumber)}</code> ·
          Devices: <strong>${m.deviceCount}</strong> ·
          Burst: <strong>${burst.active ? `Active until ${escapeHtml(burst.endsAt)}` : 'Idle'}</strong>
        </div>
      </div>
    `;
  }).join('');

  const recentPushes = (apns.dryRunLog || []).slice(-10).reverse().map((p) => (
    `<li><code>${escapeHtml(p.at)}</code> - topic <code>${escapeHtml(p.topic)}</code> token <code>${escapeHtml(p.pushTokenPrefix)}</code></li>`
  )).join('') || '<li>No dry-run pushes sent yet.</li>';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="10">
  <title>Costco Wallet Pass - Local Dev Preview</title>
  <style>
    body { margin:0; padding:28px; background:#09111f; color:#eef3fa; font-family:-apple-system,BlinkMacSystemFont,sans-serif; }
    h1 { margin:0 0 6px; font-size:24px; }
    .sub { color:#90a6c7; margin:0 0 24px; font-size:14px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(360px, 1fr)); gap:20px; }
    .pass { background:#112240; border-radius:18px; padding:22px; border:1px solid rgba(255,255,255,0.1); }
    .pass-top { display:flex; justify-content:space-between; align-items:center; margin-bottom:16px; }
    .logo { font-weight:800; letter-spacing:0.12em; color:#e31837; font-size:18px; }
    .tier { font-size:11px; letter-spacing:0.1em; color:#b0c4de; background:rgba(255,255,255,0.08); padding:4px 9px; border-radius:999px; }
    .label { font-size:10px; letter-spacing:0.1em; color:#8fa8cb; margin-bottom:2px; }
    .name { font-size:22px; font-weight:600; margin-bottom:14px; }
    .row { display:flex; justify-content:space-between; gap:12px; margin-bottom:16px; }
    .val { font-size:14px; font-weight:500; }
    .qr-box { background:#fff; color:#111; border-radius:12px; padding:14px; margin-bottom:12px; }
    .qr-label { font-size:10px; font-weight:700; color:#555; letter-spacing:0.08em; margin-bottom:6px; }
    .qr-code { display:block; font-size:15px; font-weight:700; word-break:break-all; color:#0b1c36; }
    .qr-parts { display:flex; flex-wrap:wrap; gap:10px; margin-top:8px; font-size:11px; color:#444; }
    .meta { font-size:12px; color:#9bb2d4; }
    .panel { margin-top:24px; background:#0f1c33; border-radius:14px; padding:18px; border:1px solid rgba(255,255,255,0.08); }
    code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  </style>
</head>
<body>
  <h1>Costco Wallet Pass - Dev Preview</h1>
  <p class="sub">Auto-refreshes every 10s · Pass Type: <code>${escapeHtml(config.passTypeIdentifier)}</code> · APNs Dry Run: <strong>${config.apns.dryRun ? 'ON' : 'OFF'}</strong></p>
  <div class="grid">${cards || '<p>No members configured yet. Run <code>npm run members -- add ...</code></p>'}</div>
  <div class="panel">
    <h2 style="margin:0 0 10px;font-size:16px;">Recent APNs Dry-Run Pushes</h2>
    <ul style="margin:0;padding-left:18px;font-size:13px;line-height:1.7;">${recentPushes}</ul>
  </div>
</body>
</html>`;
}

/**
 * Creates the HTTP server implementing Apple PassKit Web Service v1 and Shortcut refresh APIs.
 */
export function createWalletServer({
  config,
  store,
  apns,
  scheduler,
  nowFn = () => Date.now(),
  logger = console,
  assetsDir,
}) {
  const refreshLimiter = new RateLimiter({ windowMs: 60_000, maxRequests: 20 });
  const installLimiter = new RateLimiter({ windowMs: 60_000, maxRequests: 15 });
  const logLimiter = new RateLimiter({ windowMs: 60_000, maxRequests: 60 });
  const basePath = config.webServiceBasePath || '';

  const stripBasePath = (pathname) => {
    if (!basePath) return pathname;
    if (pathname === basePath) return '/';
    if (pathname.startsWith(`${basePath}/`)) return pathname.slice(basePath.length);
    return pathname;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const method = req.method || 'GET';
      let url;
      try {
        url = new URL(req.url || '/', 'http://localhost');
      } catch {
        return sendJson(res, 400, { error: 'Malformed request URL' });
      }
      const pathname = stripBasePath(url.pathname);
      const clientIp = getClientIp(req, config.trustProxy, config.clientIpHeader);

      // --- Health check (non-sensitive) ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, { ok: true, status: 'healthy' });
      }

      // --- Local dev preview dashboard (strictly direct localhost, never proxied, never in prod) ---
      if (method === 'GET' && pathname === '/preview' && config.devPreview && !config.isProd) {
        const directIp = req.socket?.remoteAddress || '';
        const hasProxyHeaders = PROXY_INDICATOR_HEADERS.some((name) => Boolean(req.headers[name]));
        if (!isLoopbackAddress(directIp) || hasProxyHeaders || !isLoopbackHostHeader(req.headers.host)) {
          return sendJson(res, 403, { error: 'Dev preview is restricted to direct localhost access' });
        }
        const members = store.listMembers();
        return sendHtml(
          res,
          200,
          buildDevPreviewHtml(members, config, scheduler, apns, nowFn()),
          "default-src 'none'; base-uri 'none'; style-src 'unsafe-inline'"
        );
      }

      // --- Apple PassKit Web Service v1 ---
      // 1 & 4: POST/DELETE /v1/devices/:deviceLibraryIdentifier/registrations/:passTypeIdentifier/:serialNumber
      const regMatch = pathname.match(
        /^\/v1\/devices\/([^/]+)\/registrations\/([^/]+)\/([^/]+)$/
      );
      if (regMatch && (method === 'POST' || method === 'DELETE')) {
        const deviceLibraryIdentifier = decodeSafeParam(regMatch[1]);
        const passTypeIdentifier = decodeSafeParam(regMatch[2]);
        const serialNumber = decodeSafeParam(regMatch[3]);
        if (!deviceLibraryIdentifier || !passTypeIdentifier || !serialNumber) {
          return sendEmpty(res, 400);
        }

        const authToken = extractAuthScheme(req, 'ApplePass');
        const member = authToken ? store.verifyPassAuthToken(serialNumber, authToken) : null;
        if (!member || passTypeIdentifier !== config.passTypeIdentifier) {
          return sendEmpty(res, 401);
        }

        if (method === 'POST') {
          const body = await readJsonBody(req, MAX_JSON_BODY_BYTES);
          const pushToken = typeof body.pushToken === 'string' ? body.pushToken.trim() : '';
          if (!isValidPushToken(pushToken)) {
            return sendJson(res, 400, { error: 'Invalid pushToken' });
          }

          const { created } = store.registerDevice({
            deviceLibraryIdentifier,
            passTypeIdentifier,
            serialNumber,
            pushToken,
            nowMs: nowFn(),
          });
          return sendEmpty(res, created ? 201 : 200);
        }

        // DELETE: unregister device
        store.unregisterDevice({
          deviceLibraryIdentifier,
          passTypeIdentifier,
          serialNumber,
        });
        return sendEmpty(res, 200);
      }

      // 2: GET /v1/devices/:deviceLibraryIdentifier/registrations/:passTypeIdentifier?passesUpdatedSince=...
      const listUpdatableMatch = pathname.match(
        /^\/v1\/devices\/([^/]+)\/registrations\/([^/]+)$/
      );
      if (listUpdatableMatch && method === 'GET') {
        const deviceLibraryIdentifier = decodeSafeParam(listUpdatableMatch[1]);
        const passTypeIdentifier = decodeSafeParam(listUpdatableMatch[2]);
        if (!deviceLibraryIdentifier || !passTypeIdentifier) {
          return sendEmpty(res, 400);
        }
        if (passTypeIdentifier !== config.passTypeIdentifier) {
          return sendEmpty(res, 204);
        }

        const sinceParam = url.searchParams.get('passesUpdatedSince');
        let passesUpdatedSinceMs = null;
        if (sinceParam !== null && sinceParam.trim() !== '') {
          const parsed = Number.parseInt(sinceParam, 10);
          if (Number.isFinite(parsed) && parsed >= 0) {
            passesUpdatedSinceMs = parsed;
          }
        }

        const currentWindow = getTimeWindow(nowFn(), config.costcoQr.windowMs);
        const { serialNumbers, lastUpdated } = store.getUpdatableSerials({
          deviceLibraryIdentifier,
          passTypeIdentifier,
          passesUpdatedSinceMs,
          currentWindowStartMs: currentWindow.startsAtMs,
        });

        if (serialNumbers.length === 0) {
          return sendEmpty(res, 204);
        }

        return sendJson(res, 200, {
          serialNumbers,
          lastUpdated,
        });
      }

      // 3: GET /v1/passes/:passTypeIdentifier/:serialNumber
      const getPassMatch = pathname.match(/^\/v1\/passes\/([^/]+)\/([^/]+)$/);
      if (getPassMatch && method === 'GET') {
        const passTypeIdentifier = decodeSafeParam(getPassMatch[1]);
        const serialNumber = decodeSafeParam(getPassMatch[2]);
        if (!passTypeIdentifier || !serialNumber) {
          return sendEmpty(res, 400);
        }

        const authToken = extractAuthScheme(req, 'ApplePass');
        const member = authToken
          ? store.verifyPassAuthToken(serialNumber, authToken, { consumeGrace: true })
          : null;
        if (!member || passTypeIdentifier !== config.passTypeIdentifier) {
          return sendEmpty(res, 401);
        }

        const nowMs = nowFn();
        const effectiveLastModifiedSec = getEffectiveLastModifiedSec(
          member,
          nowMs,
          config.costcoQr.windowMs
        );

        const ifModifiedSince = req.headers['if-modified-since'];
        if (typeof ifModifiedSince === 'string' && ifModifiedSince.trim()) {
          const imsMs = Date.parse(ifModifiedSince);
          if (Number.isFinite(imsMs)) {
            const imsSec = Math.floor(imsMs / 1000);
            if (effectiveLastModifiedSec <= imsSec) {
              return sendEmpty(res, 304, {
                'Last-Modified': new Date(effectiveLastModifiedSec * 1000).toUTCString(),
              });
            }
          }
        }

        const { pkpassBuffer } = await buildSignedPkpass({
          member,
          config,
          nowMs,
          assetsDir,
        });

        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'application/vnd.apple.pkpass',
          'Content-Length': pkpassBuffer.length,
          'Last-Modified': new Date(effectiveLastModifiedSec * 1000).toUTCString(),
        });
        res.end(pkpassBuffer);
        return;
      }

      // 5: POST /v1/log
      if (method === 'POST' && pathname === '/v1/log') {
        const rl = logLimiter.check(`log:${clientIp}`, nowFn());
        if (!rl.allowed) {
          return sendEmpty(res, 429, { 'Retry-After': String(rl.retryAfterSeconds) });
        }
        const body = await readJsonBody(req, MAX_LOG_BODY_BYTES);
        if (Array.isArray(body.logs)) {
          const cleaned = body.logs
            .slice(0, 20)
            .map((entry) => sanitizeLogString(entry, 500))
            .filter(Boolean);
          if (cleaned.length > 0) {
            store.recordPassLogs(cleaned, nowFn());
            for (const msg of cleaned) {
              logger.warn(`[passkit-log] ${msg}`);
            }
          }
        }
        return sendEmpty(res, 200);
      }

      // --- One-Tap Shortcut Refresh Endpoints ---
      if (method === 'POST' && pathname === '/api/refresh') {
        const bearer = extractAuthScheme(req, 'Bearer');
        const member = bearer ? store.getMemberByRefreshToken(bearer) : null;
        if (!member) {
          const rl = refreshLimiter.check(`refresh-fail:${clientIp}`, nowFn());
          if (!rl.allowed) {
            return sendJson(
              res,
              429,
              { ok: false, error: 'Too many failed refresh attempts' },
              { 'Retry-After': String(rl.retryAfterSeconds) }
            );
          }
          return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        }

        const body = await readJsonBody(req, MAX_JSON_BODY_BYTES);
        const modeParam = body.mode || url.searchParams.get('mode') || 'burst';
        const mode = modeParam === 'single' ? 'single' : 'burst';
        const durationParam = body.durationMinutes ?? url.searchParams.get('durationMinutes');
        const durationMinutes =
          durationParam !== undefined && durationParam !== null && durationParam !== ''
            ? Number.parseInt(String(durationParam), 10)
            : undefined;

        const result = await scheduler.triggerRefresh(member.serialNumber, {
          mode,
          durationMinutes: Number.isFinite(durationMinutes) ? durationMinutes : undefined,
        });

        return sendJson(res, 200, {
          ok: true,
          memberName: member.displayName,
          ...result,
        });
      }

      if (method === 'POST' && pathname === '/api/refresh/stop') {
        const bearer = extractAuthScheme(req, 'Bearer');
        const member = bearer ? store.getMemberByRefreshToken(bearer) : null;
        if (!member) {
          return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        }
        const stopped = scheduler.stopBurst(member.serialNumber);
        return sendJson(res, 200, { ok: true, memberName: member.displayName, stopped });
      }

      if (method === 'GET' && pathname === '/api/status') {
        const bearer = extractAuthScheme(req, 'Bearer');
        const member = bearer ? store.getMemberByRefreshToken(bearer) : null;
        if (!member) {
          return sendJson(res, 401, { ok: false, error: 'Unauthorized' });
        }
        const nowMs = nowFn();
        const window = getTimeWindow(nowMs, config.costcoQr.windowMs);
        const targets = store.getPushTokensForSerial(config.passTypeIdentifier, member.serialNumber);
        return sendJson(res, 200, {
          ok: true,
          serialNumber: member.serialNumber,
          memberName: member.displayName,
          registeredDevices: targets.length,
          currentWindowEndsAt: window.endsAt.toISOString().replace(/\.\d{3}Z$/, 'Z'),
          burst: scheduler.getBurstStatus(member.serialNumber),
        });
      }

      // --- Initial Pass Install Landing Page (token stays in URL #fragment, never hits logs) ---
      const installPageMatch = pathname.match(/^\/install\/([^/]+)$/);
      if (method === 'GET' && installPageMatch) {
        const serialNumber = decodeSafeParam(installPageMatch[1]);
        if (!serialNumber) return sendEmpty(res, 400);
        return sendHtml(res, 200, buildInstallLandingHtml(serialNumber, basePath));
      }

      // --- Initial Pass Install Download (single-use token; POST with Bearer header OR form body) ---
      const installApiMatch = pathname.match(/^\/api\/install\/([^/]+)$/);
      if (method === 'POST' && installApiMatch) {
        const serialNumber = decodeSafeParam(installApiMatch[1]);
        if (!serialNumber) return sendEmpty(res, 400);

        let installToken = extractAuthScheme(req, 'Bearer');
        if (!installToken) {
          const rawBody = await readBodyLimited(req, MAX_JSON_BODY_BYTES);
          const contentType = String(req.headers['content-type'] || '').toLowerCase();
          const bodyStr = rawBody.toString('utf8');
          if (contentType.includes('application/x-www-form-urlencoded')) {
            const params = new URLSearchParams(bodyStr);
            installToken = params.get('token') || '';
          } else if (contentType.includes('application/json') && bodyStr.trim()) {
            let parsed;
            try {
              parsed = JSON.parse(bodyStr);
            } catch {
              return sendJson(res, 400, { ok: false, error: 'Invalid JSON body' });
            }
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
              return sendJson(res, 400, { ok: false, error: 'JSON body must be an object' });
            }
            installToken = typeof parsed.token === 'string' ? parsed.token : '';
          }
        }

        const member = store.consumeInstallToken(serialNumber, installToken);
        if (!member) {
          const rl = installLimiter.check(`install-fail:${clientIp}`, nowFn());
          if (!rl.allowed) {
            return sendJson(
              res,
              429,
              { ok: false, error: 'Too many failed install attempts' },
              { 'Retry-After': String(rl.retryAfterSeconds) }
            );
          }
          return sendJson(res, 401, { ok: false, error: 'Invalid or already-used install link' });
        }

        const nowMs = nowFn();
        const { pkpassBuffer } = await buildSignedPkpass({
          member,
          config,
          nowMs,
          assetsDir,
        });

        setSecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'application/vnd.apple.pkpass',
          'Content-Disposition': `attachment; filename="${member.serialNumber}.pkpass"`,
          'Content-Length': pkpassBuffer.length,
        });
        res.end(pkpassBuffer);
        return;
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
      if (status === 500) {
        logger.error(`[server] Unhandled error: ${sanitizeLogString(err.message)}`);
      }
      if (!res.headersSent) {
        sendJson(res, status, { error: status === 500 ? 'Internal server error' : err.message });
      }
    }
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;

  return server;
}
