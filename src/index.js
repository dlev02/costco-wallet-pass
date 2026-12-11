import { loadConfig, loadDotEnv, preflightCertificates } from './config.js';
import { WalletStore } from './db.js';
import { ApnsClient } from './apns.js';
import { RefreshScheduler } from './scheduler.js';
import { createWalletServer } from './server.js';

loadDotEnv();
const config = loadConfig();

// Preflight certificates at startup so missing/expired certs fail fast with a clear message
try {
  const certInfo = preflightCertificates(config);
  for (const warning of certInfo.warnings) {
    console.warn(`[preflight] WARNING: ${warning}`);
  }
} catch (err) {
  console.error(`[preflight] ${err.message}`);
  config.cleanupTempCerts();
  process.exit(1);
}

if (config.isProd && !config.encryptionKey) {
  console.warn(
    '[startup] WARNING: DATA_ENCRYPTION_KEY is not set. Costco device IDs and PassKit auth tokens are stored in plaintext in SQLite.'
  );
}

const store = new WalletStore(config.dbPath, { encryptionKey: config.encryptionKey });

// Verify existing encrypted rows can be decrypted with the current DATA_ENCRYPTION_KEY
let memberCount = 0;
try {
  memberCount = store.listMembers().length;
} catch (err) {
  console.error(`[startup] Failed to read members from SQLite (check DATA_ENCRYPTION_KEY): ${err.message}`);
  store.close();
  config.cleanupTempCerts();
  process.exit(1);
}

const apns = new ApnsClient({
  passTypeIdentifier: config.passTypeIdentifier,
  certs: config.certs,
  host: config.apns.host,
  port: config.apns.port,
  dryRun: config.apns.dryRun,
});
const scheduler = new RefreshScheduler({ store, apns, config });
const server = createWalletServer({ config, store, apns, scheduler });

server.listen(config.port, config.host, () => {
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : config.port;
  console.log(`Costco Wallet Pass server listening on http://${config.host}:${port}`);
  console.log(`  Pass Type ID:    ${config.passTypeIdentifier}`);
  console.log(`  Web Service URL: ${config.webServiceUrl}`);
  console.log(`  APNs mode:       ${config.apns.dryRun ? 'DRY RUN (no pushes sent)' : `${config.apns.host}:${config.apns.port}`}`);
  console.log(`  Members loaded:  ${memberCount}`);
  if (config.devPreview) {
    console.log(`  Dev preview UI:  http://${config.host === '0.0.0.0' ? '127.0.0.1' : config.host}:${port}/preview`);
  }
});

let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\nReceived ${signal}, shutting down cleanly...`);
  scheduler.stopAll();
  apns.close();
  server.close(() => {
    store.close();
    config.cleanupTempCerts();
    process.exit(0);
  });
  setTimeout(() => {
    store.close();
    config.cleanupTempCerts();
    process.exit(1);
  }, 5000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
