import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { generateCostcoQrPayload } from './costco-qr.js';
import { sha1Hex } from './crypto-utils.js';
import { generateDefaultPassAssets } from './png.js';
import { createZipBuffer } from './zip.js';

const execFileAsync = promisify(execFile);

const DEFAULT_ASSETS = generateDefaultPassAssets();

/**
 * Formats a Costco membership number into readable 4-digit groups for display on the pass.
 * @param {string} memberNumber
 */
export function formatMemberNumberForDisplay(memberNumber) {
  const digits = String(memberNumber).replace(/\D/g, '');
  return digits.replace(/(\d{4})(?=\d)/g, '$1 ');
}

/**
 * Formats a JS Date as a strict W3C ISO-8601 UTC string without fractional milliseconds
 * (per Apple Wallet PassKit date field specification).
 * @param {Date} date
 */
function toPassKitIsoString(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Builds the Apple Wallet pass.json object for a member at a specific point in time.
 */
export function buildPassJson({
  member,
  config,
  nowMs = Date.now(),
  includeLogoText = true,
}) {
  const qr = generateCostcoQrPayload({
    memberNumber: member.memberNumber,
    deviceId: member.costcoDeviceId,
    nowMs,
    salt: config.costcoQr.salt,
    version: config.costcoQr.version,
    windowMs: config.costcoQr.windowMs,
  });

  const locations = (member.locations && member.locations.length > 0)
    ? member.locations.slice(0, 10)
    : config.defaultLocations.slice(0, 10);

  const displayMemberNumber = formatMemberNumberForDisplay(member.memberNumber);
  const validUntilIso = toPassKitIsoString(qr.endsAt);
  const updatedAtIso = toPassKitIsoString(new Date(nowMs));
  const burstMinutes = Math.round((config.burst?.durationMs ?? 30 * 60_000) / 60_000);

  // Generic pass style supports thumbnail.png (member headshot) AND square QR on both iPhone & Apple Watch
  const passJson = {
    formatVersion: 1,
    passTypeIdentifier: config.passTypeIdentifier,
    serialNumber: member.serialNumber,
    teamIdentifier: config.teamIdentifier,
    organizationName: config.organizationName,
    description: `${config.organizationName} - ${member.displayName}`,
    webServiceURL: config.webServiceUrl,
    authenticationToken: member.passAuthToken,
    sharingProhibited: true,

    // Deep Costco navy with crisp white foreground and light steel labels
    backgroundColor: 'rgb(17, 34, 64)',
    foregroundColor: 'rgb(255, 255, 255)',
    labelColor: 'rgb(176, 196, 222)',
    ...(includeLogoText ? { logoText: 'COSTCO' } : {}),

    barcodes: [
      {
        format: 'PKBarcodeFormatQR',
        message: qr.payload,
        messageEncoding: 'iso-8859-1',
        altText: displayMemberNumber,
      },
    ],

    generic: {
      headerFields: [
        {
          key: 'tier',
          label: 'MEMBERSHIP',
          value: member.tier || 'EXECUTIVE',
        },
      ],
      primaryFields: [
        {
          key: 'memberName',
          label: 'MEMBER',
          value: member.displayName,
        },
      ],
      secondaryFields: [
        {
          key: 'memberNumber',
          label: 'MEMBER NUMBER',
          value: displayMemberNumber,
        },
        {
          key: 'validUntil',
          label: 'QR VALID UNTIL',
          value: validUntilIso,
          dateStyle: 'PKDateStyleNone',
          timeStyle: 'PKDateStyleShort',
        },
      ],
      auxiliaryFields: [
        {
          key: 'updatedAt',
          label: 'REFRESHED',
          value: updatedAtIso,
          dateStyle: 'PKDateStyleNone',
          timeStyle: 'PKDateStyleShort',
          isRelative: true,
        },
      ],
      backFields: [
        {
          key: 'howToRefresh',
          label: 'HOW TO REFRESH QR CODE',
          value:
            `Costco QR codes rotate every 5 minutes. Tap your "Costco Card" Shortcut before scanning at the gas pump, entrance, or checkout (it automatically keeps refreshing for ${burstMinutes} minutes). You can also pull down on this screen to refresh manually.`,
        },
        {
          key: 'memberNumberFull',
          label: 'MEMBERSHIP NUMBER',
          value: member.memberNumber,
        },
        {
          key: 'qrWindowInfo',
          label: 'CURRENT CODE WINDOW',
          value: `${toPassKitIsoString(qr.startsAt)} to ${validUntilIso}`,
        },
      ],
    },
  };

  if (locations.length > 0) {
    passJson.locations = locations;
  }

  return { passJson, qr };
}

/**
 * Loads optional custom image assets (member headshot or custom logo overrides).
 * @param {{ photoPath?: string | null }} member
 * @param {string} [assetsDir]
 * @returns {Record<string, Buffer>}
 */
function loadPassAssets(member, assetsDir = path.resolve(process.cwd(), 'assets')) {
  const files = { ...DEFAULT_ASSETS };

  // Optional global asset overrides in ./assets/
  let hasCustomLogo = false;
  const overrideNames = [
    'icon.png',
    'icon@2x.png',
    'icon@3x.png',
    'logo.png',
    'logo@2x.png',
    'logo@3x.png',
  ];
  for (const name of overrideNames) {
    const candidate = path.join(assetsDir, name);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      files[name] = fs.readFileSync(candidate);
      if (name.startsWith('logo')) {
        hasCustomLogo = true;
      }
    }
  }

  // Optional member headshot photo -> thumbnail.png, thumbnail@2x.png, thumbnail@3x.png
  if (member.photoPath) {
    const resolvedPhoto = path.resolve(member.photoPath);
    if (fs.existsSync(resolvedPhoto) && fs.statSync(resolvedPhoto).isFile()) {
      const imgBuf = fs.readFileSync(resolvedPhoto);
      files['thumbnail.png'] = imgBuf;

      const parsed = path.parse(resolvedPhoto);
      const path2x = path.join(parsed.dir, `${parsed.name}@2x${parsed.ext}`);
      const path3x = path.join(parsed.dir, `${parsed.name}@3x${parsed.ext}`);
      const buf2x = fs.existsSync(path2x) && fs.statSync(path2x).isFile() ? fs.readFileSync(path2x) : imgBuf;
      files['thumbnail@2x.png'] = buf2x;
      if (fs.existsSync(path3x) && fs.statSync(path3x).isFile()) {
        files['thumbnail@3x.png'] = fs.readFileSync(path3x);
      }
    }
  }

  return { files, hasCustomLogo };
}

/**
 * Signs manifest.json using OpenSSL PKCS#7 / CMS detached DER signature (Apple PassKit spec).
 * Uses execFile with an argument array (no shell interpolation) and a private 0700 temp directory.
 */
export async function signManifestDetached(manifestBuffer, certs) {
  for (const [label, filePath] of [
    ['PASS_SIGNER_CERT_PATH', certs.signerCertPath],
    ['PASS_SIGNER_KEY_PATH', certs.signerKeyPath],
    ['PASS_WWDR_CERT_PATH', certs.wwdrCertPath],
  ]) {
    if (!filePath || !fs.existsSync(filePath)) {
      throw new Error(`Missing certificate file for ${label}: ${filePath || '(unset)'}`);
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pkpass-sign-'));
  try {
    fs.chmodSync(tmpDir, 0o700);
    const manifestPath = path.join(tmpDir, 'manifest.json');
    const signaturePath = path.join(tmpDir, 'signature');
    fs.writeFileSync(manifestPath, manifestBuffer, { mode: 0o600 });

    const args = [
      'smime',
      '-binary',
      '-sign',
      '-md',
      'sha256',
      '-certfile',
      certs.wwdrCertPath,
      '-signer',
      certs.signerCertPath,
      '-inkey',
      certs.signerKeyPath,
      '-in',
      manifestPath,
      '-out',
      signaturePath,
      '-outform',
      'DER',
    ];

    const env = { ...process.env };
    if (certs.signerKeyPassphrase) {
      args.push('-passin', 'env:PKPASS_KEY_PASS');
      env.PKPASS_KEY_PASS = certs.signerKeyPassphrase;
    }

    await execFileAsync('openssl', args, { env, timeout: 15_000 });
    return fs.readFileSync(signaturePath);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Generates a complete, signed Apple Wallet .pkpass ZIP buffer for the given member.
 */
export async function buildSignedPkpass({ member, config, nowMs = Date.now(), assetsDir }) {
  const { files, hasCustomLogo } = loadPassAssets(member, assetsDir);
  const { passJson, qr } = buildPassJson({ member, config, nowMs, includeLogoText: !hasCustomLogo });
  files['pass.json'] = Buffer.from(JSON.stringify(passJson, null, 2), 'utf8');

  // Build manifest.json (SHA-1 of every file except manifest.json and signature)
  const manifest = {};
  for (const name of Object.keys(files).sort()) {
    manifest[name] = sha1Hex(files[name]);
  }
  const manifestBuffer = Buffer.from(JSON.stringify(manifest, null, 2), 'utf8');

  // Sign manifest.json -> detached DER PKCS#7 signature
  const signatureBuffer = await signManifestDetached(manifestBuffer, config.certs);

  const zipEntries = [
    ...Object.keys(files)
      .sort()
      .map((name) => ({ name, data: files[name] })),
    { name: 'manifest.json', data: manifestBuffer },
    { name: 'signature', data: signatureBuffer },
  ];

  const pkpassBuffer = createZipBuffer(zipEntries, new Date(nowMs));
  return { pkpassBuffer, passJson, qr, manifest };
}
