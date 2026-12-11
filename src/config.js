import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseEncryptionKey } from './crypto-utils.js';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

/**
 * Lightweight .env parser (no external dependency). Does not overwrite already-set env vars.
 * @param {string} [envFilePath]
 */
export function loadDotEnv(envFilePath = path.resolve(process.cwd(), '.env')) {
  if (!fs.existsSync(envFilePath)) return;
  const content = fs.readFileSync(envFilePath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if (process.env[key] !== undefined) continue;
    let value = line.slice(eqIdx + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    } else {
      const commentIdx = value.search(/\s+#/);
      if (commentIdx >= 0) value = value.slice(0, commentIdx).trim();
    }
    process.env[key] = value;
  }
}

function parseBool(value, defaultVal = false) {
  if (value === undefined || value === '') return defaultVal;
  return ['1', 'true', 'yes', 'on'].includes(String(value).trim().toLowerCase());
}

function parseIntClamped(value, defaultVal, min, max, name) {
  if (value === undefined || value === '') return defaultVal;
  const trimmed = String(value).trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

function validateLocations(rawJson) {
  if (!rawJson || !rawJson.trim()) return [];
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`DEFAULT_LOCATIONS_JSON is not valid JSON: ${err.message}`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error('DEFAULT_LOCATIONS_JSON must be a JSON array');
  }
  // Apple Wallet allows at most 10 relevant locations per pass
  return parsed.slice(0, 10).map((loc, idx) => {
    if (!loc || typeof loc !== 'object' || Array.isArray(loc)) {
      throw new Error(`DEFAULT_LOCATIONS_JSON[${idx}] must be an object`);
    }
    const lat = Number(loc.latitude);
    const lon = Number(loc.longitude);
    if (!Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lon) || lon < -180 || lon > 180) {
      throw new Error(`Invalid coordinates at DEFAULT_LOCATIONS_JSON[${idx}]`);
    }
    const result = { latitude: lat, longitude: lon };
    if (typeof loc.relevantText === 'string' && loc.relevantText.trim()) {
      result.relevantText = loc.relevantText.trim().slice(0, 140);
    }
    if (
      loc.altitude !== null &&
      loc.altitude !== undefined &&
      loc.altitude !== '' &&
      Number.isFinite(Number(loc.altitude))
    ) {
      result.altitude = Number(loc.altitude);
    }
    return result;
  });
}

function resolvePemSource(filePath, base64Value, tempDir, filename) {
  if (base64Value && base64Value.trim()) {
    const decoded = Buffer.from(base64Value.trim(), 'base64');
    const outPath = path.join(tempDir, filename);
    fs.writeFileSync(outPath, decoded, { mode: 0o600 });
    return outPath;
  }
  if (filePath && filePath.trim()) {
    return path.resolve(filePath.trim());
  }
  return '';
}

/**
 * Validates certificate readability, expiration, and identifier matching at startup.
 * Throws on missing/unreadable/expired certs; returns warnings for upcoming expiry or subject mismatch.
 */
export function preflightCertificates(config) {
  const warnings = [];
  const required = [
    ['PASS_SIGNER_CERT_PATH', config.certs.signerCertPath],
    ['PASS_SIGNER_KEY_PATH', config.certs.signerKeyPath],
    ['PASS_WWDR_CERT_PATH', config.certs.wwdrCertPath],
  ];

  for (const [label, filePath] of required) {
    if (!filePath || !fs.existsSync(filePath)) {
      throw new Error(`Certificate preflight failed: ${label} not found at ${filePath || '(unset)'}`);
    }
    fs.accessSync(filePath, fs.constants.R_OK);
  }

  const signerPem = fs.readFileSync(config.certs.signerCertPath);
  const cert = new crypto.X509Certificate(signerPem);
  const now = Date.now();
  const validFromMs = Date.parse(cert.validFrom);
  const validToMs = Date.parse(cert.validTo);

  if (Number.isFinite(validFromMs) && now < validFromMs) {
    throw new Error(`Pass signer certificate is not valid yet (validFrom: ${cert.validFrom})`);
  }
  if (Number.isFinite(validToMs) && now > validToMs) {
    throw new Error(`Pass signer certificate has EXPIRED (validTo: ${cert.validTo})`);
  }
  if (Number.isFinite(validToMs)) {
    const daysLeft = Math.floor((validToMs - now) / 86_400_000);
    if (daysLeft <= 30) {
      warnings.push(`Pass signer certificate expires in ${daysLeft} day(s) (${cert.validTo}) - renew soon in Apple Developer Portal`);
    }
  }

  const subject = cert.subject || '';
  if (!subject.includes(config.passTypeIdentifier)) {
    warnings.push(`Signer cert subject does not mention PASS_TYPE_IDENTIFIER (${config.passTypeIdentifier})`);
  }
  if (!subject.includes(config.teamIdentifier)) {
    warnings.push(`Signer cert subject does not mention TEAM_IDENTIFIER (${config.teamIdentifier})`);
  }

  const wwdrPem = fs.readFileSync(config.certs.wwdrCertPath);
  new crypto.X509Certificate(wwdrPem);

  return { validTo: cert.validTo, subject, warnings };
}

/**
 * Loads and validates runtime configuration from environment variables.
 * All validation runs BEFORE creating any temporary cert files on disk.
 * @param {NodeJS.ProcessEnv} [env=process.env]
 */
export function loadConfig(env = process.env) {
  const nodeEnv = (env.NODE_ENV || 'development').trim();
  const isProd = nodeEnv === 'production';

  const host = (env.HOST || (isProd ? '0.0.0.0' : '127.0.0.1')).trim();
  const port = parseIntClamped(env.PORT, 8787, 0, 65535, 'PORT');

  const webServiceUrl = (env.WEB_SERVICE_URL || `http://127.0.0.1:${port}`).trim().replace(/\/+$/, '');
  let parsedUrl;
  try {
    parsedUrl = new URL(webServiceUrl);
  } catch {
    throw new Error(`WEB_SERVICE_URL is not a valid URL: ${webServiceUrl}`);
  }
  if (isProd && parsedUrl.protocol !== 'https:') {
    throw new Error('WEB_SERVICE_URL must use https:// when NODE_ENV=production (Apple Wallet requires HTTPS)');
  }

  const passTypeIdentifier = (env.PASS_TYPE_IDENTIFIER || 'pass.com.example.costco').trim();
  const teamIdentifier = (env.TEAM_IDENTIFIER || '0000000000').trim();
  const organizationName = (env.ORGANIZATION_NAME || 'Costco Membership').trim();

  if (!/^pass\.[A-Za-z0-9.-]+$/.test(passTypeIdentifier)) {
    throw new Error('PASS_TYPE_IDENTIFIER must start with "pass." and contain only alphanumeric, dot, or hyphen characters');
  }
  if (!/^[A-Za-z0-9]{10}$/.test(teamIdentifier)) {
    throw new Error('TEAM_IDENTIFIER must be a 10-character alphanumeric Apple Team ID');
  }

  const dbPath = path.resolve((env.DB_PATH || './data/wallet.sqlite').trim());
  const encryptionKey = parseEncryptionKey(env.DATA_ENCRYPTION_KEY);

  const apnsDryRun = parseBool(env.APNS_DRY_RUN, false);
  const apnsHost = (env.APNS_HOST || 'api.push.apple.com').trim();
  const apnsPort = parseIntClamped(env.APNS_PORT, 443, 1, 65535, 'APNS_PORT');

  const burstDurationMinutes = parseIntClamped(env.BURST_DURATION_MINUTES, 30, 5, 180, 'BURST_DURATION_MINUTES');
  const burstBoundaryDelaySeconds = parseIntClamped(
    env.BURST_BOUNDARY_DELAY_SECONDS,
    2,
    0,
    30,
    'BURST_BOUNDARY_DELAY_SECONDS'
  );
  const refreshCooldownSeconds = parseIntClamped(
    env.REFRESH_COOLDOWN_SECONDS,
    15,
    0,
    300,
    'REFRESH_COOLDOWN_SECONDS'
  );

  const costcoQrSalt = (env.COSTCO_QR_SALT || 'SCOTTJOHN').trim();
  const costcoQrVersion = (env.COSTCO_QR_VERSION || '01').trim();
  if (!/^\d{2}$/.test(costcoQrVersion)) {
    throw new Error('COSTCO_QR_VERSION must be a 2-digit string (e.g. "01")');
  }
  const costcoQrWindowSeconds = parseIntClamped(
    env.COSTCO_QR_WINDOW_SECONDS,
    300,
    30,
    3600,
    'COSTCO_QR_WINDOW_SECONDS'
  );

  const defaultLocations = validateLocations(env.DEFAULT_LOCATIONS_JSON || '[]');
  const devPreview = parseBool(env.DEV_PREVIEW, false);
  const trustProxy = parseBool(env.TRUST_PROXY, false);
  const clientIpHeader = (env.CLIENT_IP_HEADER || '').trim().toLowerCase();
  if (clientIpHeader && !/^[a-z0-9-]{1,64}$/.test(clientIpHeader)) {
    throw new Error('CLIENT_IP_HEADER must be a plain HTTP header name (e.g. fly-client-ip or cf-connecting-ip)');
  }
  if (clientIpHeader && !trustProxy) {
    throw new Error('CLIENT_IP_HEADER requires TRUST_PROXY=true (client-supplied headers are never trusted otherwise)');
  }

  if (devPreview && isProd) {
    throw new Error('DEV_PREVIEW cannot be enabled when NODE_ENV=production');
  }
  if (devPreview && !LOOPBACK_HOSTS.has(host)) {
    throw new Error(`DEV_PREVIEW requires a loopback HOST (127.0.0.1, ::1, or localhost), got "${host}"`);
  }

  let certTempDir = null;
  const hasBase64Certs = Boolean(
    env.PASS_SIGNER_CERT_BASE64 || env.PASS_SIGNER_KEY_BASE64 || env.PASS_WWDR_CERT_BASE64
  );
  if (hasBase64Certs) {
    certTempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'costco-pass-certs-'));
    fs.chmodSync(certTempDir, 0o700);
  }

  const signerCertPath = resolvePemSource(
    env.PASS_SIGNER_CERT_PATH || './certs/pass-cert.pem',
    env.PASS_SIGNER_CERT_BASE64,
    certTempDir,
    'pass-cert.pem'
  );
  const signerKeyPath = resolvePemSource(
    env.PASS_SIGNER_KEY_PATH || './certs/pass-key.pem',
    env.PASS_SIGNER_KEY_BASE64,
    certTempDir,
    'pass-key.pem'
  );
  const wwdrCertPath = resolvePemSource(
    env.PASS_WWDR_CERT_PATH || './certs/wwdr.pem',
    env.PASS_WWDR_CERT_BASE64,
    certTempDir,
    'wwdr.pem'
  );

  const signerKeyPassphrase = env.PASS_SIGNER_KEY_PASSPHRASE || '';

  return {
    nodeEnv,
    isProd,
    host,
    port,
    webServiceUrl,
    webServiceBasePath: parsedUrl.pathname === '/' ? '' : parsedUrl.pathname.replace(/\/+$/, ''),
    passTypeIdentifier,
    teamIdentifier,
    organizationName,
    dbPath,
    encryptionKey,
    certs: {
      signerCertPath,
      signerKeyPath,
      wwdrCertPath,
      signerKeyPassphrase,
      tempDir: certTempDir,
    },
    apns: {
      dryRun: apnsDryRun,
      host: apnsHost,
      port: apnsPort,
    },
    burst: {
      durationMs: burstDurationMinutes * 60_000,
      boundaryDelayMs: burstBoundaryDelaySeconds * 1000,
      cooldownMs: refreshCooldownSeconds * 1000,
    },
    costcoQr: {
      salt: costcoQrSalt,
      version: costcoQrVersion,
      windowMs: costcoQrWindowSeconds * 1000,
    },
    defaultLocations,
    devPreview,
    trustProxy,
    clientIpHeader,
    cleanupTempCerts() {
      if (certTempDir && fs.existsSync(certTempDir)) {
        fs.rmSync(certTempDir, { recursive: true, force: true });
      }
    },
  };
}
