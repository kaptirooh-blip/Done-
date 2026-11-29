import { DatabaseSync } from 'node:sqlite';
import fs from 'fs';
import path from 'path';

export interface RoohDatabase {
  raw: DatabaseSync;
  dbPath: string;
  close: () => void;
}

function ensureColumn(db: DatabaseSync, table: string, column: string, definition: string): void {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition};`);
  }
}

function migrateBrowserSessionsRoutingConstraint(db: DatabaseSync): void {
  const row = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'browser_sessions'")
    .get() as { sql?: string } | undefined;

  if (row?.sql && row.sql.includes("routing_mode IN ('normal')")) {
    db.exec(`
      PRAGMA foreign_keys = OFF;
      CREATE TABLE browser_sessions_v2 (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        container_reference TEXT NOT NULL UNIQUE,
        routing_mode TEXT NOT NULL CHECK (routing_mode IN ('direct', 'privacy', 'normal')),
        session_status TEXT NOT NULL CHECK (session_status IN ('provisioning', 'active', 'expired', 'terminated')),
        runtime_driver TEXT NOT NULL,
        memory_limit_mb INTEGER NOT NULL,
        cpu_quota TEXT NOT NULL,
        is_ghost INTEGER NOT NULL DEFAULT 0,
        is_clean_room INTEGER NOT NULL DEFAULT 0,
        mask_id TEXT,
        silence_policy_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        terminated_at TEXT
      );
      INSERT INTO browser_sessions_v2 (
        id, user_id, device_id, container_reference, routing_mode, session_status,
        runtime_driver, memory_limit_mb, cpu_quota, is_ghost, is_clean_room, mask_id,
        silence_policy_json, created_at, expires_at, terminated_at
      )
      SELECT
        id, user_id, device_id, container_reference, routing_mode, session_status,
        runtime_driver, memory_limit_mb, cpu_quota, 0, 0, NULL, '{}',
        created_at, expires_at, terminated_at
      FROM browser_sessions;
      DROP TABLE browser_sessions;
      ALTER TABLE browser_sessions_v2 RENAME TO browser_sessions;
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON browser_sessions(user_id);
      PRAGMA foreign_keys = ON;
    `);
  }
}

export function createDatabase(dbPath: string = ':memory:'): RoohDatabase {
  if (dbPath !== ':memory:') {
    const resolved = path.resolve(dbPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      rooh_id TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      password_recovery_hash TEXT,
      account_status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS authenticators (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      credential_id TEXT NOT NULL UNIQUE,
      public_key TEXT NOT NULL,
      sign_count INTEGER NOT NULL DEFAULT 0,
      label TEXT NOT NULL,
      transports TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      last_used_at TEXT,
      revoked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      device_label TEXT NOT NULL,
      platform TEXT NOT NULL,
      fingerprint_hash TEXT NOT NULL,
      approved_at TEXT,
      revoked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS browser_sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
      container_reference TEXT NOT NULL UNIQUE,
      routing_mode TEXT NOT NULL CHECK (routing_mode IN ('direct', 'privacy', 'normal')),
      session_status TEXT NOT NULL CHECK (session_status IN ('provisioning', 'active', 'expired', 'terminated')),
      runtime_driver TEXT NOT NULL,
      memory_limit_mb INTEGER NOT NULL,
      cpu_quota TEXT NOT NULL,
      is_ghost INTEGER NOT NULL DEFAULT 0,
      is_clean_room INTEGER NOT NULL DEFAULT 0,
      is_decoy INTEGER NOT NULL DEFAULT 0,
      mask_id TEXT,
      world_id TEXT,
      silence_policy_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      terminated_at TEXT
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      event_type TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      outcome TEXT NOT NULL,
      detail TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault_configs (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      kdf_salt TEXT NOT NULL,
      kdf_params TEXT NOT NULL,
      encrypted_master_key TEXT NOT NULL,
      master_key_nonce TEXT NOT NULL,
      encrypted_recovery_check TEXT NOT NULL,
      recovery_check_nonce TEXT NOT NULL,
      key_version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault_objects (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      opaque_object_id TEXT NOT NULL UNIQUE,
      is_folder INTEGER NOT NULL DEFAULT 0,
      is_favorite INTEGER NOT NULL DEFAULT 0,
      is_deleted INTEGER NOT NULL DEFAULT 0,
      encrypted_size INTEGER NOT NULL,
      padded_size INTEGER NOT NULL,
      chunk_count INTEGER NOT NULL DEFAULT 1,
      chunk_size INTEGER NOT NULL DEFAULT 1048576,
      storage_mode TEXT NOT NULL DEFAULT 'db',
      key_version INTEGER NOT NULL DEFAULT 1,
      container_version TEXT NOT NULL DEFAULT 'ROOH-V1',
      encrypted_metadata_blob TEXT NOT NULL,
      encrypted_metadata_nonce TEXT NOT NULL,
      wrapped_dek TEXT NOT NULL,
      wrapped_dek_nonce TEXT NOT NULL,
      ciphertext_b64 TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault_upload_sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      opaque_object_id TEXT NOT NULL UNIQUE,
      encrypted_size INTEGER NOT NULL,
      padded_size INTEGER NOT NULL DEFAULT 0,
      chunk_size INTEGER NOT NULL,
      total_chunks INTEGER NOT NULL,
      key_version INTEGER NOT NULL DEFAULT 1,
      container_version TEXT NOT NULL DEFAULT 'ROOH-STREAM-V2',
      encrypted_metadata_blob TEXT NOT NULL DEFAULT '',
      encrypted_metadata_nonce TEXT NOT NULL DEFAULT '',
      wrapped_dek TEXT NOT NULL,
      wrapped_dek_nonce TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'completed', 'cancelled')),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault_upload_chunks (
      upload_id TEXT NOT NULL REFERENCES vault_upload_sessions(id) ON DELETE CASCADE,
      chunk_index INTEGER NOT NULL,
      byte_length INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (upload_id, chunk_index)
    );

    -- ROOH BROWSER V2.0 tables
    CREATE TABLE IF NOT EXISTS session_masks (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      label TEXT NOT NULL,
      domain_scope TEXT NOT NULL DEFAULT '',
      user_agent_profile TEXT NOT NULL DEFAULT 'firefox-linux',
      isolated_cookies_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      last_used_at TEXT
    );

    CREATE TABLE IF NOT EXISTS quarantined_downloads (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      session_id TEXT NOT NULL,
      filename TEXT NOT NULL,
      declared_mime TEXT NOT NULL,
      detected_mime TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      risk_level TEXT NOT NULL CHECK (risk_level IN ('safe', 'suspicious', 'malicious')),
      risk_reasons_json TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL CHECK (status IN ('quarantined', 'approved', 'rejected', 'purged')),
      created_at TEXT NOT NULL,
      resolved_at TEXT
    );

    CREATE TABLE IF NOT EXISTS time_machine_snapshots (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      session_id TEXT NOT NULL,
      url TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL,
      content_json TEXT NOT NULL,
      snapshot_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS memory_notes (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      source_url TEXT NOT NULL DEFAULT '',
      tags_json TEXT NOT NULL DEFAULT '[]',
      content_text TEXT NOT NULL,
      is_encrypted INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS session_vault_backups (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      label TEXT NOT NULL,
      encrypted_blob TEXT NOT NULL,
      nonce TEXT NOT NULL,
      kdf_salt TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS bridge_handoffs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      source_session_id TEXT NOT NULL,
      source_device_id TEXT NOT NULL,
      target_device_id TEXT,
      ticket_hash TEXT NOT NULL,
      routing_mode TEXT NOT NULL,
      active_url TEXT NOT NULL,
      state_json TEXT NOT NULL DEFAULT '{}',
      expires_at TEXT NOT NULL,
      claimed_at TEXT,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_authenticators_user ON authenticators(user_id);
    CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON browser_sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_events_user_ts ON security_events(user_id, timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_vault_objects_user ON vault_objects(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_vault_uploads_user ON vault_upload_sessions(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_masks_user ON session_masks(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_quarantine_user ON quarantined_downloads(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_snapshots_user ON time_machine_snapshots(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_memory_user ON memory_notes(user_id, updated_at DESC);
    CREATE INDEX IF NOT EXISTS idx_session_vault_user ON session_vault_backups(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_bridge_user ON bridge_handoffs(user_id, created_at DESC);

    -- ROOH BROWSER V2.0 Ultimate Expansion tables
    CREATE TABLE IF NOT EXISTS workspace_worlds (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      color_tag TEXT NOT NULL DEFAULT 'emerald',
      default_routing_mode TEXT NOT NULL DEFAULT 'privacy',
      permission_policy_json TEXT NOT NULL DEFAULT '{}',
      isolated_cookies_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      last_used_at TEXT
    );

    CREATE TABLE IF NOT EXISTS archive_records (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      session_id TEXT NOT NULL,
      world_id TEXT,
      url TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      annotation TEXT NOT NULL DEFAULT '',
      tags_json TEXT NOT NULL DEFAULT '[]',
      content_json TEXT NOT NULL,
      snapshot_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS signal_monitors (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      url TEXT NOT NULL,
      label TEXT NOT NULL,
      last_status_code INTEGER,
      last_latency_ms INTEGER,
      last_content_hash TEXT NOT NULL DEFAULT '',
      last_tls_fingerprint TEXT NOT NULL DEFAULT '',
      change_detected INTEGER NOT NULL DEFAULT 0,
      change_summary TEXT NOT NULL DEFAULT '',
      last_checked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS research_capsules (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      encrypted_payload TEXT NOT NULL,
      nonce TEXT NOT NULL,
      kdf_salt TEXT NOT NULL,
      item_count INTEGER NOT NULL DEFAULT 0,
      sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS offline_documents (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      source_url TEXT NOT NULL,
      content_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      cipher_algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
      sha256 TEXT NOT NULL,
      encrypted_envelope_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rooh_drops (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      sender_device_id TEXT NOT NULL,
      target_device_id TEXT,
      filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      encrypted_blob TEXT NOT NULL,
      nonce TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      max_claims INTEGER NOT NULL DEFAULT 1,
      claim_count INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_worlds_user ON workspace_worlds(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_archives_user ON archive_records(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_signals_user ON signal_monitors(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_capsules_user ON research_capsules(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_offline_user ON offline_documents(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_drops_user ON rooh_drops(user_id, created_at DESC);
  `);

  migrateBrowserSessionsRoutingConstraint(db);

  // Non-destructive column migrations for existing persistent databases
  ensureColumn(db, 'users', 'password_recovery_hash', 'TEXT');
  ensureColumn(db, 'vault_objects', 'chunk_size', 'INTEGER NOT NULL DEFAULT 1048576');
  ensureColumn(db, 'vault_objects', 'storage_mode', "TEXT NOT NULL DEFAULT 'db'");
  ensureColumn(db, 'browser_sessions', 'is_ghost', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'browser_sessions', 'is_clean_room', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'browser_sessions', 'is_decoy', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'browser_sessions', 'mask_id', 'TEXT');
  ensureColumn(db, 'browser_sessions', 'world_id', 'TEXT');
  ensureColumn(db, 'browser_sessions', 'silence_policy_json', "TEXT NOT NULL DEFAULT '{}'");

  return {
    raw: db,
    dbPath,
    close: () => db.close(),
  };
}
