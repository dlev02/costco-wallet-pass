import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  decryptAtRest,
  encryptAtRest,
  generateSecretToken,
  sha256Hex,
  timingSafeEqualStr,
} from './crypto-utils.js';
import { normalizeMemberNumber } from './costco-qr.js';

const SERIAL_RE = /^[A-Za-z0-9._-]{3,64}$/;
const MAX_DEVICES_PER_SERIAL = 10;

export class WalletStore {
  /**
   * @param {string} dbPath
   * @param {{ encryptionKey?: Buffer | null }} [opts]
   */
  constructor(dbPath, opts = {}) {
    this.dbPath = dbPath;
    this.encryptionKey = opts.encryptionKey ?? null;

    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    this.db = new DatabaseSync(dbPath);

    if (dbPath !== ':memory:' && fs.existsSync(dbPath)) {
      try {
        fs.chmodSync(dbPath, 0o600);
      } catch {
        // Ignore on filesystems that do not support POSIX chmod
      }
    }

    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.#initSchema();
  }

  #initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS members (
        serial_number TEXT PRIMARY KEY NOT NULL,
        display_name TEXT NOT NULL,
        member_number TEXT NOT NULL,
        tier TEXT NOT NULL DEFAULT 'EXECUTIVE',
        costco_device_id TEXT NOT NULL,
        pass_auth_token TEXT NOT NULL,
        prev_pass_auth_token TEXT,
        refresh_token_hash TEXT NOT NULL UNIQUE,
        install_token_hash TEXT UNIQUE,
        photo_path TEXT,
        locations_json TEXT,
        updated_at_ms INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS devices (
        device_library_identifier TEXT PRIMARY KEY,
        push_token TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS registrations (
        device_library_identifier TEXT NOT NULL,
        pass_type_identifier TEXT NOT NULL,
        serial_number TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        PRIMARY KEY (device_library_identifier, pass_type_identifier, serial_number),
        FOREIGN KEY (device_library_identifier) REFERENCES devices(device_library_identifier) ON DELETE CASCADE,
        FOREIGN KEY (serial_number) REFERENCES members(serial_number) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_reg_serial
        ON registrations(pass_type_identifier, serial_number);

      CREATE TABLE IF NOT EXISTS pass_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at_ms INTEGER NOT NULL,
        message TEXT NOT NULL
      );
    `);

    // Lightweight migration for existing databases created before prev_pass_auth_token existed
    const cols = this.db.prepare('PRAGMA table_info(members)').all();
    if (!cols.some((c) => c.name === 'prev_pass_auth_token')) {
      this.db.exec('ALTER TABLE members ADD COLUMN prev_pass_auth_token TEXT;');
    }
  }

  #hydrateMember(row) {
    if (!row) return null;
    let locations = null;
    if (row.locations_json) {
      try {
        locations = JSON.parse(row.locations_json);
      } catch {
        locations = null;
      }
    }
    return {
      serialNumber: row.serial_number,
      displayName: row.display_name,
      memberNumber: row.member_number,
      tier: row.tier,
      costcoDeviceId: decryptAtRest(row.costco_device_id, this.encryptionKey),
      passAuthToken: decryptAtRest(row.pass_auth_token, this.encryptionKey),
      prevPassAuthToken: row.prev_pass_auth_token
        ? decryptAtRest(row.prev_pass_auth_token, this.encryptionKey)
        : null,
      refreshTokenHash: row.refresh_token_hash,
      installTokenHash: row.install_token_hash || null,
      photoPath: row.photo_path || null,
      locations,
      updatedAtMs: Number(row.updated_at_ms),
      createdAtMs: Number(row.created_at_ms),
    };
  }

  /**
   * Adds a new family member and returns the member along with one-time plaintext tokens
   * (refreshToken and installToken are stored hashed in SQLite).
   */
  addMember({
    serialNumber,
    displayName,
    memberNumber,
    tier = 'EXECUTIVE',
    costcoDeviceId,
    photoPath = null,
    locations = null,
    passAuthToken = generateSecretToken(32),
    refreshToken = generateSecretToken(32),
    installToken = generateSecretToken(32),
    nowMs = Date.now(),
  }) {
    if (typeof serialNumber !== 'string' || !SERIAL_RE.test(serialNumber)) {
      throw new Error('serialNumber must be a string of 3-64 chars (alphanumeric, dot, underscore, hyphen)');
    }
    if (typeof displayName !== 'string' || !displayName.trim()) {
      throw new Error('displayName is required');
    }
    if (typeof costcoDeviceId !== 'string' || !costcoDeviceId.trim()) {
      throw new Error('costcoDeviceId is required');
    }
    if (typeof passAuthToken !== 'string' || passAuthToken.length < 16) {
      throw new Error('passAuthToken must be at least 16 characters (Apple PassKit requirement)');
    }

    const paddedMemberNumber = normalizeMemberNumber(memberNumber).replace(/^0+/, '') || '0';
    const locationsJson = locations ? JSON.stringify(locations.slice(0, 10)) : null;

    const stmt = this.db.prepare(`
      INSERT INTO members (
        serial_number, display_name, member_number, tier,
        costco_device_id, pass_auth_token, refresh_token_hash, install_token_hash,
        photo_path, locations_json, updated_at_ms, created_at_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      serialNumber,
      displayName.trim(),
      paddedMemberNumber,
      String(tier || 'EXECUTIVE').trim().toUpperCase(),
      encryptAtRest(costcoDeviceId.trim(), this.encryptionKey),
      encryptAtRest(passAuthToken, this.encryptionKey),
      sha256Hex(refreshToken),
      sha256Hex(installToken),
      photoPath ? String(photoPath).trim() : null,
      locationsJson,
      nowMs,
      nowMs
    );

    return {
      member: this.getMemberBySerial(serialNumber),
      refreshToken,
      installToken,
    };
  }

  getMemberBySerial(serialNumber) {
    const row = this.db
      .prepare('SELECT * FROM members WHERE serial_number = ?')
      .get(serialNumber);
    return this.#hydrateMember(row);
  }

  getMemberByRefreshToken(refreshToken) {
    if (typeof refreshToken !== 'string' || refreshToken.length < 16) return null;
    const hash = sha256Hex(refreshToken);
    const row = this.db
      .prepare('SELECT * FROM members WHERE refresh_token_hash = ?')
      .get(hash);
    if (!row || !timingSafeEqualStr(row.refresh_token_hash, hash)) return null;
    return this.#hydrateMember(row);
  }

  getMemberByInstallToken(serialNumber, installToken) {
    if (typeof installToken !== 'string' || installToken.length < 16) return null;
    const member = this.getMemberBySerial(serialNumber);
    if (!member || !member.installTokenHash) return null;
    const hash = sha256Hex(installToken);
    if (!timingSafeEqualStr(member.installTokenHash, hash)) return null;
    return member;
  }

  /**
   * Consumes a single-use install token atomically by rotating its stored hash
   * so the link cannot be reused from iMessage or Safari history.
   */
  consumeInstallToken(serialNumber, installToken) {
    const member = this.getMemberByInstallToken(serialNumber, installToken);
    if (!member) return null;
    const nextDummyHash = sha256Hex(generateSecretToken(32));
    const info = this.db
      .prepare('UPDATE members SET install_token_hash = ? WHERE serial_number = ? AND install_token_hash = ?')
      .run(nextDummyHash, serialNumber, member.installTokenHash);
    if (info.changes === 0) return null;
    return member;
  }

  /**
   * Verifies a PassKit authentication token. Accepts either the current passAuthToken
   * or a grace-period prevPassAuthToken (when rotating pass auth so installed passes can pick up the new one).
   * If `consumeGrace` is true and the previous token matched, clears prev_pass_auth_token after handover.
   */
  verifyPassAuthToken(serialNumber, providedToken, { consumeGrace = false } = {}) {
    if (typeof providedToken !== 'string' || providedToken.length < 16) return null;
    const member = this.getMemberBySerial(serialNumber);
    if (!member) return null;
    if (timingSafeEqualStr(member.passAuthToken, providedToken)) {
      return member;
    }
    if (member.prevPassAuthToken && timingSafeEqualStr(member.prevPassAuthToken, providedToken)) {
      if (consumeGrace) {
        this.db
          .prepare('UPDATE members SET prev_pass_auth_token = NULL WHERE serial_number = ?')
          .run(serialNumber);
      }
      return member;
    }
    return null;
  }

  listMembers() {
    const rows = this.db
      .prepare(`
        SELECT m.*,
          (SELECT COUNT(*) FROM registrations r WHERE r.serial_number = m.serial_number) AS device_count
        FROM members m
        ORDER BY m.created_at_ms ASC
      `)
      .all();
    return rows.map((row) => ({
      ...this.#hydrateMember(row),
      deviceCount: Number(row.device_count || 0),
    }));
  }

  /**
   * Bumps updated_at_ms monotonically by at least 1000ms (HTTP Last-Modified has 1-second resolution).
   */
  touchMemberUpdatedAt(serialNumber, nowMs = Date.now()) {
    const member = this.getMemberBySerial(serialNumber);
    if (!member) return null;
    const nextMs = Math.max(nowMs, member.updatedAtMs + 1000);
    this.db
      .prepare('UPDATE members SET updated_at_ms = ? WHERE serial_number = ?')
      .run(nextMs, serialNumber);
    return nextMs;
  }

  rotateMemberTokens(serialNumber, { rotateRefresh = true, rotateInstall = true, rotatePassAuth = false, nowMs = Date.now() } = {}) {
    const member = this.getMemberBySerial(serialNumber);
    if (!member) throw new Error(`Member not found: ${serialNumber}`);
    const result = {};
    if (rotateRefresh) {
      const refreshToken = generateSecretToken(32);
      this.db
        .prepare('UPDATE members SET refresh_token_hash = ? WHERE serial_number = ?')
        .run(sha256Hex(refreshToken), serialNumber);
      result.refreshToken = refreshToken;
    }
    if (rotateInstall) {
      const installToken = generateSecretToken(32);
      this.db
        .prepare('UPDATE members SET install_token_hash = ? WHERE serial_number = ?')
        .run(sha256Hex(installToken), serialNumber);
      result.installToken = installToken;
    }
    if (rotatePassAuth) {
      const nextPassAuth = generateSecretToken(32);
      const nextMs = Math.max(nowMs, member.updatedAtMs + 1000);
      this.db
        .prepare(`
          UPDATE members
          SET prev_pass_auth_token = ?, pass_auth_token = ?, updated_at_ms = ?
          WHERE serial_number = ?
        `)
        .run(
          encryptAtRest(member.passAuthToken, this.encryptionKey),
          encryptAtRest(nextPassAuth, this.encryptionKey),
          nextMs,
          serialNumber
        );
      result.passAuthRotated = true;
    }
    return result;
  }

  updateMemberDeviceId(serialNumber, newDeviceId, nowMs = Date.now()) {
    if (!newDeviceId || !newDeviceId.trim()) throw new Error('newDeviceId is required');
    const member = this.getMemberBySerial(serialNumber);
    if (!member) throw new Error(`Member not found: ${serialNumber}`);
    const nextMs = Math.max(nowMs, member.updatedAtMs + 1000);
    this.db
      .prepare('UPDATE members SET costco_device_id = ?, updated_at_ms = ? WHERE serial_number = ?')
      .run(encryptAtRest(newDeviceId.trim(), this.encryptionKey), nextMs, serialNumber);
  }

  updateMemberPhoto(serialNumber, photoPath, nowMs = Date.now()) {
    const member = this.getMemberBySerial(serialNumber);
    if (!member) throw new Error(`Member not found: ${serialNumber}`);
    const nextMs = Math.max(nowMs, member.updatedAtMs + 1000);
    const normalized = photoPath ? String(photoPath).trim() : null;
    this.db
      .prepare('UPDATE members SET photo_path = ?, updated_at_ms = ? WHERE serial_number = ?')
      .run(normalized, nextMs, serialNumber);
    return nextMs;
  }

  removeMember(serialNumber) {
    const info = this.db
      .prepare('DELETE FROM members WHERE serial_number = ?')
      .run(serialNumber);
    this.#pruneOrphanDevices();
    return info.changes > 0;
  }

  /**
   * Registers a device for pass updates.
   * Returns { created: true } if newly registered, or { created: false } if already registered.
   */
  registerDevice({ deviceLibraryIdentifier, passTypeIdentifier, serialNumber, pushToken, nowMs = Date.now() }) {
    this.db
      .prepare(`
        INSERT INTO devices (device_library_identifier, push_token, updated_at_ms)
        VALUES (?, ?, ?)
        ON CONFLICT(device_library_identifier)
        DO UPDATE SET push_token = excluded.push_token, updated_at_ms = excluded.updated_at_ms
      `)
      .run(deviceLibraryIdentifier, pushToken, nowMs);

    const existing = this.db
      .prepare(`
        SELECT 1 FROM registrations
        WHERE device_library_identifier = ?
          AND pass_type_identifier = ?
          AND serial_number = ?
      `)
      .get(deviceLibraryIdentifier, passTypeIdentifier, serialNumber);

    if (existing) {
      return { created: false };
    }

    const countRow = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM registrations WHERE pass_type_identifier = ? AND serial_number = ?')
      .get(passTypeIdentifier, serialNumber);
    if (Number(countRow?.cnt || 0) >= MAX_DEVICES_PER_SERIAL) {
      const err = new Error(`Maximum registered devices (${MAX_DEVICES_PER_SERIAL}) reached for pass`);
      err.statusCode = 429;
      throw err;
    }

    this.db
      .prepare(`
        INSERT INTO registrations (device_library_identifier, pass_type_identifier, serial_number, created_at_ms)
        VALUES (?, ?, ?, ?)
      `)
      .run(deviceLibraryIdentifier, passTypeIdentifier, serialNumber, nowMs);

    return { created: true };
  }

  unregisterDevice({ deviceLibraryIdentifier, passTypeIdentifier, serialNumber }) {
    const info = this.db
      .prepare(`
        DELETE FROM registrations
        WHERE device_library_identifier = ?
          AND pass_type_identifier = ?
          AND serial_number = ?
      `)
      .run(deviceLibraryIdentifier, passTypeIdentifier, serialNumber);
    this.#pruneOrphanDevices();
    return info.changes > 0;
  }

  /**
   * Removes a dead push token reported by APNs (e.g. 410 Unregistered or 400 BadDeviceToken).
   * If APNs provided a 410 `timestampMs`, skips deletion when the device refreshed its token more recently.
   */
  removePushToken(pushToken, apnsTimestampMs = null) {
    if (Number.isFinite(apnsTimestampMs)) {
      const info = this.db
        .prepare('DELETE FROM devices WHERE push_token = ? AND updated_at_ms <= ?')
        .run(pushToken, apnsTimestampMs);
      return info.changes;
    }
    const info = this.db
      .prepare('DELETE FROM devices WHERE push_token = ?')
      .run(pushToken);
    return info.changes;
  }

  #pruneOrphanDevices() {
    this.db.exec(`
      DELETE FROM devices
      WHERE device_library_identifier NOT IN (
        SELECT DISTINCT device_library_identifier FROM registrations
      )
    `);
  }

  /**
   * Returns registered passes for a device that have been updated since `passesUpdatedSinceMs`.
   * Accounts for both explicit refresh bumps and Costco's current 5-minute QR window start.
   */
  getUpdatableSerials({ deviceLibraryIdentifier, passTypeIdentifier, passesUpdatedSinceMs = null, currentWindowStartMs = 0 }) {
    const rows = this.db
      .prepare(`
        SELECT m.serial_number, m.updated_at_ms
        FROM registrations r
        JOIN members m ON m.serial_number = r.serial_number
        WHERE r.device_library_identifier = ?
          AND r.pass_type_identifier = ?
      `)
      .all(deviceLibraryIdentifier, passTypeIdentifier);

    const serialNumbers = [];
    let maxUpdatedMs = 0;

    for (const row of rows) {
      const effectiveMs = Math.max(Number(row.updated_at_ms), currentWindowStartMs);
      if (passesUpdatedSinceMs === null || effectiveMs > passesUpdatedSinceMs) {
        serialNumbers.push(row.serial_number);
        if (effectiveMs > maxUpdatedMs) maxUpdatedMs = effectiveMs;
      }
    }

    return {
      serialNumbers,
      lastUpdated: maxUpdatedMs > 0 ? String(maxUpdatedMs) : null,
    };
  }

  /**
   * Lists all unique APNs push tokens registered for a given pass serialNumber.
   */
  getPushTokensForSerial(passTypeIdentifier, serialNumber) {
    const rows = this.db
      .prepare(`
        SELECT DISTINCT d.push_token, d.device_library_identifier
        FROM registrations r
        JOIN devices d ON d.device_library_identifier = r.device_library_identifier
        WHERE r.pass_type_identifier = ?
          AND r.serial_number = ?
      `)
      .all(passTypeIdentifier, serialNumber);
    return rows.map((r) => ({
      pushToken: r.push_token,
      deviceLibraryIdentifier: r.device_library_identifier,
    }));
  }

  /**
   * Stores Apple Wallet diagnostic logs (keeps at most the latest 500 entries).
   */
  recordPassLogs(messages, nowMs = Date.now()) {
    const insert = this.db.prepare('INSERT INTO pass_logs (received_at_ms, message) VALUES (?, ?)');
    for (const msg of messages) {
      insert.run(nowMs, msg);
    }
    this.db.exec(`
      DELETE FROM pass_logs
      WHERE id NOT IN (SELECT id FROM pass_logs ORDER BY id DESC LIMIT 500)
    `);
  }

  getRecentPassLogs(limit = 50) {
    return this.db
      .prepare('SELECT id, received_at_ms, message FROM pass_logs ORDER BY id DESC LIMIT ?')
      .all(limit);
  }

  close() {
    this.db.close();
  }
}
