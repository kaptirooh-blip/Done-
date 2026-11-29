import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import type { AuditService } from '../audit/auditService.ts';

export interface VaultConfigRecord {
  userId: string;
  kdfSalt: string;
  kdfParams: string;
  encryptedMasterKey: string;
  masterKeyNonce: string;
  encryptedRecoveryCheck: string;
  recoveryCheckNonce: string;
  keyVersion: number;
  updatedAt: string;
}

export interface StoredVaultObjectSummary {
  id: string;
  userId: string;
  opaqueObjectId: string;
  isFolder: boolean;
  isFavorite: boolean;
  isDeleted: boolean;
  encryptedSize: number;
  paddedSize: number;
  chunkCount: number;
  chunkSize: number;
  storageMode: 'db' | 'disk';
  keyVersion: number;
  containerVersion: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  wrappedDek: string;
  wrappedDekNonce: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredVaultObjectFull extends StoredVaultObjectSummary {
  ciphertextB64: string;
}

export interface CreateVaultObjectInput {
  userId: string;
  opaqueObjectId?: string;
  isFolder?: boolean;
  encryptedSize: number;
  paddedSize: number;
  chunkCount?: number;
  chunkSize?: number;
  keyVersion?: number;
  containerVersion?: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  wrappedDek: string;
  wrappedDekNonce: string;
  ciphertextB64: string;
}

export interface UploadSessionRecord {
  id: string;
  userId: string;
  opaqueObjectId: string;
  encryptedSize: number;
  paddedSize: number;
  chunkSize: number;
  totalChunks: number;
  keyVersion: number;
  containerVersion: string;
  status: 'in_progress' | 'completed' | 'cancelled';
  uploadedChunks: number[];
  createdAt: string;
  updatedAt: string;
}

function sanitizePathSegment(raw: string): string {
  const clean = raw.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!clean || clean.length < 3 || clean.includes('..')) {
    throw new Error('Invalid opaque storage identifier.');
  }
  return clean;
}

export class VaultService {
  private readonly blobRootDir: string;

  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService,
    storageRootOverride?: string
  ) {
    const configured = storageRootOverride || process.env.VAULT_STORAGE_DIR?.trim();
    this.blobRootDir = configured
      ? path.resolve(configured)
      : path.resolve(os.tmpdir(), 'rooh-vault-blobs');
    fs.mkdirSync(this.blobRootDir, { recursive: true });
  }

  private resolveSafeObjectDir(userId: string, opaqueObjectId: string): string {
    const safeUser = sanitizePathSegment(userId);
    const safeObj = sanitizePathSegment(opaqueObjectId);
    const userDir = path.resolve(this.blobRootDir, safeUser);
    if (!userDir.startsWith(this.blobRootDir + path.sep)) {
      throw new Error('Path traversal blocked for user vault directory.');
    }
    const objDir = path.resolve(userDir, safeObj);
    if (!objDir.startsWith(userDir + path.sep)) {
      throw new Error('Path traversal blocked for opaque object directory.');
    }
    return objDir;
  }

  private resolveSafeChunkFile(userId: string, opaqueObjectId: string, chunkIndex: number): string {
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 1_000_000) {
      throw new Error('Invalid chunk index.');
    }
    const objDir = this.resolveSafeObjectDir(userId, opaqueObjectId);
    const fileName = `chunk_${String(chunkIndex).padStart(7, '0')}.bin`;
    const target = path.resolve(objDir, fileName);
    if (!target.startsWith(objDir + path.sep)) {
      throw new Error('Path traversal blocked for chunk file.');
    }
    return target;
  }

  getConfig(userId: string): VaultConfigRecord | null {
    const row = this.db
      .prepare(
        `SELECT user_id, kdf_salt, kdf_params, encrypted_master_key, master_key_nonce,
                encrypted_recovery_check, recovery_check_nonce, key_version, updated_at
         FROM vault_configs WHERE user_id = ?`
      )
      .get(userId) as
      | {
          user_id: string;
          kdf_salt: string;
          kdf_params: string;
          encrypted_master_key: string;
          master_key_nonce: string;
          encrypted_recovery_check: string;
          recovery_check_nonce: string;
          key_version: number;
          updated_at: string;
        }
      | undefined;

    if (!row) return null;
    return {
      userId: row.user_id,
      kdfSalt: row.kdf_salt,
      kdfParams: row.kdf_params,
      encryptedMasterKey: row.encrypted_master_key,
      masterKeyNonce: row.master_key_nonce,
      encryptedRecoveryCheck: row.encrypted_recovery_check,
      recoveryCheckNonce: row.recovery_check_nonce,
      keyVersion: row.key_version,
      updatedAt: row.updated_at,
    };
  }

  saveConfig(input: Omit<VaultConfigRecord, 'updatedAt'>): VaultConfigRecord {
    const updatedAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO vault_configs (
           user_id, kdf_salt, kdf_params, encrypted_master_key, master_key_nonce,
           encrypted_recovery_check, recovery_check_nonce, key_version, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           kdf_salt = excluded.kdf_salt,
           kdf_params = excluded.kdf_params,
           encrypted_master_key = excluded.encrypted_master_key,
           master_key_nonce = excluded.master_key_nonce,
           encrypted_recovery_check = excluded.encrypted_recovery_check,
           recovery_check_nonce = excluded.recovery_check_nonce,
           key_version = excluded.key_version,
           updated_at = excluded.updated_at`
      )
      .run(
        input.userId,
        input.kdfSalt,
        input.kdfParams,
        input.encryptedMasterKey,
        input.masterKeyNonce,
        input.encryptedRecoveryCheck,
        input.recoveryCheckNonce,
        input.keyVersion,
        updatedAt
      );

    this.audit.recordEvent({
      userId: input.userId,
      eventType: 'vault.key_config_updated',
      outcome: 'success',
      detail: `Encrypted master key envelope configured (keyVersion=${input.keyVersion}).`,
    });

    return { ...input, updatedAt };
  }

  listObjects(userId: string): StoredVaultObjectSummary[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, opaque_object_id, is_folder, is_favorite, is_deleted,
                encrypted_size, padded_size, chunk_count, chunk_size, storage_mode, key_version, container_version,
                encrypted_metadata_blob, encrypted_metadata_nonce, wrapped_dek, wrapped_dek_nonce,
                created_at, updated_at
         FROM vault_objects
         WHERE user_id = ?
         ORDER BY created_at DESC`
      )
      .all(userId) as Array<Record<string, unknown>>;

    return rows.map((r) => this.mapSummary(r));
  }

  getObject(userId: string, objectId: string): StoredVaultObjectFull | null {
    const row = this.db
      .prepare(
        `SELECT id, user_id, opaque_object_id, is_folder, is_favorite, is_deleted,
                encrypted_size, padded_size, chunk_count, chunk_size, storage_mode, key_version, container_version,
                encrypted_metadata_blob, encrypted_metadata_nonce, wrapped_dek, wrapped_dek_nonce,
                ciphertext_b64, created_at, updated_at
         FROM vault_objects
         WHERE user_id = ? AND (id = ? OR opaque_object_id = ?)`
      )
      .get(userId, objectId, objectId) as Record<string, unknown> | undefined;

    if (!row) return null;
    return {
      ...this.mapSummary(row),
      ciphertextB64: String(row.ciphertext_b64 || ''),
    };
  }

  createObject(input: CreateVaultObjectInput): StoredVaultObjectSummary {
    if (!input.encryptedMetadataBlob || !input.encryptedMetadataNonce) {
      throw new Error('Encrypted metadata ciphertext and nonce are required.');
    }
    if (!input.wrappedDek || !input.wrappedDekNonce) {
      throw new Error('Wrapped per-file DEK and nonce are required.');
    }
    if (typeof input.ciphertextB64 !== 'string') {
      throw new Error('Encrypted object payload is required.');
    }

    const id = `vlt_${crypto.randomBytes(8).toString('hex')}`;
    const opaqueObjectId =
      input.opaqueObjectId && /^obj_[a-zA-Z0-9_-]{8,64}$/.test(input.opaqueObjectId)
        ? input.opaqueObjectId
        : `obj_${crypto.randomBytes(12).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO vault_objects (
           id, user_id, opaque_object_id, is_folder, is_favorite, is_deleted,
           encrypted_size, padded_size, chunk_count, chunk_size, storage_mode, key_version, container_version,
           encrypted_metadata_blob, encrypted_metadata_nonce, wrapped_dek, wrapped_dek_nonce,
           ciphertext_b64, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?, ?, 'db', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.userId,
        opaqueObjectId,
        input.isFolder ? 1 : 0,
        Number(input.encryptedSize || 0),
        Number(input.paddedSize || input.encryptedSize || 0),
        Number(input.chunkCount || 1),
        Number(input.chunkSize || 1048576),
        Number(input.keyVersion || 1),
        input.containerVersion || 'ROOH-V1',
        input.encryptedMetadataBlob,
        input.encryptedMetadataNonce,
        input.wrappedDek,
        input.wrappedDekNonce,
        input.ciphertextB64,
        now,
        now
      );

    this.audit.recordEvent({
      userId: input.userId,
      eventType: 'vault.object_stored',
      outcome: 'success',
      detail: `Stored opaque ciphertext ${opaqueObjectId} (${Number(input.paddedSize || 0)} encrypted bytes).`,
    });

    const created = this.getObject(input.userId, id)!;
    const { ciphertextB64: _drop, ...summary } = created;
    return summary;
  }

  initUploadSession(params: {
    userId: string;
    opaqueObjectId?: string;
    encryptedSize: number;
    chunkSize: number;
    totalChunks: number;
    keyVersion?: number;
    containerVersion?: string;
    wrappedDek: string;
    wrappedDekNonce: string;
  }): UploadSessionRecord {
    if (!params.wrappedDek || !params.wrappedDekNonce) {
      throw new Error('Wrapped DEK and nonce are required to initialize upload session.');
    }
    if (!Number.isInteger(params.totalChunks) || params.totalChunks < 1 || params.totalChunks > 200_000) {
      throw new Error('Invalid totalChunks count.');
    }
    if (!Number.isInteger(params.chunkSize) || params.chunkSize < 64 * 1024 || params.chunkSize > 32 * 1024 * 1024) {
      throw new Error('chunkSize must be between 64 KB and 32 MB.');
    }

    const id = `upl_${crypto.randomBytes(10).toString('hex')}`;
    const opaqueObjectId =
      params.opaqueObjectId && /^obj_[a-zA-Z0-9_-]{8,64}$/.test(params.opaqueObjectId)
        ? params.opaqueObjectId
        : `obj_${crypto.randomBytes(12).toString('hex')}`;
    const now = new Date().toISOString();

    const objDir = this.resolveSafeObjectDir(params.userId, opaqueObjectId);
    fs.mkdirSync(objDir, { recursive: true });

    this.db
      .prepare(
        `INSERT INTO vault_upload_sessions (
           id, user_id, opaque_object_id, encrypted_size, padded_size, chunk_size, total_chunks,
           key_version, container_version, wrapped_dek, wrapped_dek_nonce, status, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'in_progress', ?, ?)`
      )
      .run(
        id,
        params.userId,
        opaqueObjectId,
        Math.max(0, Number(params.encryptedSize || 0)),
        params.chunkSize,
        params.totalChunks,
        Number(params.keyVersion || 1),
        params.containerVersion || 'ROOH-STREAM-V2',
        params.wrappedDek,
        params.wrappedDekNonce,
        now,
        now
      );

    return {
      id,
      userId: params.userId,
      opaqueObjectId,
      encryptedSize: Math.max(0, Number(params.encryptedSize || 0)),
      paddedSize: 0,
      chunkSize: params.chunkSize,
      totalChunks: params.totalChunks,
      keyVersion: Number(params.keyVersion || 1),
      containerVersion: params.containerVersion || 'ROOH-STREAM-V2',
      status: 'in_progress',
      uploadedChunks: [],
      createdAt: now,
      updatedAt: now,
    };
  }

  getUploadSession(userId: string, uploadId: string): UploadSessionRecord | null {
    const row = this.db
      .prepare(
        `SELECT id, user_id, opaque_object_id, encrypted_size, padded_size, chunk_size, total_chunks,
                key_version, container_version, status, created_at, updated_at
         FROM vault_upload_sessions WHERE id = ? AND user_id = ?`
      )
      .get(uploadId, userId) as Record<string, unknown> | undefined;

    if (!row) return null;

    const chunkRows = this.db
      .prepare('SELECT chunk_index FROM vault_upload_chunks WHERE upload_id = ? ORDER BY chunk_index ASC')
      .all(uploadId) as Array<{ chunk_index: number }>;

    return {
      id: String(row.id),
      userId: String(row.user_id),
      opaqueObjectId: String(row.opaque_object_id),
      encryptedSize: Number(row.encrypted_size),
      paddedSize: Number(row.padded_size),
      chunkSize: Number(row.chunk_size),
      totalChunks: Number(row.total_chunks),
      keyVersion: Number(row.key_version),
      containerVersion: String(row.container_version),
      status: row.status as UploadSessionRecord['status'],
      uploadedChunks: chunkRows.map((c) => c.chunk_index),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  saveUploadChunk(params: {
    userId: string;
    uploadId: string;
    chunkIndex: number;
    frameBytes: Buffer;
    expectedSha256?: string;
  }): { chunkIndex: number; byteLength: number; sha256: string } {
    const session = this.getUploadSession(params.userId, params.uploadId);
    if (!session) {
      throw new Error('Upload session not found.');
    }
    if (session.status !== 'in_progress') {
      throw new Error(`Upload session is ${session.status} and cannot accept chunks.`);
    }
    if (params.chunkIndex < 0 || params.chunkIndex >= session.totalChunks) {
      throw new Error(`Chunk index ${params.chunkIndex} out of bounds (0..${session.totalChunks - 1}).`);
    }
    if (!Buffer.isBuffer(params.frameBytes) || params.frameBytes.length < 36) {
      throw new Error('Encrypted chunk frame is empty or truncated.');
    }

    const digest = crypto.createHash('sha256').update(params.frameBytes).digest('hex');
    if (params.expectedSha256 && digest !== params.expectedSha256.toLowerCase()) {
      throw new Error(`Chunk #${params.chunkIndex} integrity verification failed in transit.`);
    }

    const chunkPath = this.resolveSafeChunkFile(params.userId, session.opaqueObjectId, params.chunkIndex);
    fs.mkdirSync(path.dirname(chunkPath), { recursive: true });
    fs.writeFileSync(chunkPath, params.frameBytes);

    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO vault_upload_chunks (upload_id, chunk_index, byte_length, sha256, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(upload_id, chunk_index) DO UPDATE SET
           byte_length = excluded.byte_length,
           sha256 = excluded.sha256,
           created_at = excluded.created_at`
      )
      .run(params.uploadId, params.chunkIndex, params.frameBytes.length, digest, now);

    this.db
      .prepare('UPDATE vault_upload_sessions SET updated_at = ? WHERE id = ?')
      .run(now, params.uploadId);

    return {
      chunkIndex: params.chunkIndex,
      byteLength: params.frameBytes.length,
      sha256: digest,
    };
  }

  completeUploadSession(params: {
    userId: string;
    uploadId: string;
    encryptedMetadataBlob: string;
    encryptedMetadataNonce: string;
  }): StoredVaultObjectSummary {
    const session = this.getUploadSession(params.userId, params.uploadId);
    if (!session) {
      throw new Error('Upload session not found.');
    }
    if (session.status !== 'in_progress') {
      throw new Error(`Upload session is already ${session.status}.`);
    }
    if (!params.encryptedMetadataBlob || !params.encryptedMetadataNonce) {
      throw new Error('Encrypted metadata blob and nonce are required to finalize upload.');
    }

    const chunkRows = this.db
      .prepare(
        'SELECT chunk_index, byte_length FROM vault_upload_chunks WHERE upload_id = ? ORDER BY chunk_index ASC'
      )
      .all(params.uploadId) as Array<{ chunk_index: number; byte_length: number }>;

    if (chunkRows.length !== session.totalChunks) {
      throw new Error(
        `Incomplete upload: received ${chunkRows.length} of ${session.totalChunks} chunks.`
      );
    }

    let totalEncryptedBytes = 0;
    for (let i = 0; i < session.totalChunks; i += 1) {
      const row = chunkRows[i];
      if (!row || row.chunk_index !== i) {
        throw new Error(`Missing encrypted chunk #${i}.`);
      }
      const chunkPath = this.resolveSafeChunkFile(params.userId, session.opaqueObjectId, i);
      if (!fs.existsSync(chunkPath)) {
        throw new Error(`Missing encrypted chunk #${i} on storage volume.`);
      }
      totalEncryptedBytes += row.byte_length;
    }

    const rowRow = this.db
      .prepare('SELECT wrapped_dek, wrapped_dek_nonce FROM vault_upload_sessions WHERE id = ?')
      .get(params.uploadId) as { wrapped_dek: string; wrapped_dek_nonce: string };

    const id = `vlt_${crypto.randomBytes(8).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO vault_objects (
           id, user_id, opaque_object_id, is_folder, is_favorite, is_deleted,
           encrypted_size, padded_size, chunk_count, chunk_size, storage_mode, key_version, container_version,
           encrypted_metadata_blob, encrypted_metadata_nonce, wrapped_dek, wrapped_dek_nonce,
           ciphertext_b64, created_at, updated_at
         ) VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?, ?, 'disk', ?, ?, ?, ?, ?, ?, '', ?, ?)`
      )
      .run(
        id,
        params.userId,
        session.opaqueObjectId,
        session.encryptedSize,
        totalEncryptedBytes,
        session.totalChunks,
        session.chunkSize,
        session.keyVersion,
        session.containerVersion,
        params.encryptedMetadataBlob,
        params.encryptedMetadataNonce,
        rowRow.wrapped_dek,
        rowRow.wrapped_dek_nonce,
        now,
        now
      );

    this.db
      .prepare("UPDATE vault_upload_sessions SET status = 'completed', padded_size = ?, updated_at = ? WHERE id = ?")
      .run(totalEncryptedBytes, now, params.uploadId);

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'vault.object_stored',
      outcome: 'success',
      detail: `Completed chunked stream ${session.opaqueObjectId} (${session.totalChunks} chunks, ${totalEncryptedBytes} encrypted bytes).`,
    });

    const created = this.getObject(params.userId, id)!;
    const { ciphertextB64: _drop, ...summary } = created;
    return summary;
  }

  cancelUploadSession(userId: string, uploadId: string): boolean {
    const session = this.getUploadSession(userId, uploadId);
    if (!session) return false;
    if (session.status === 'in_progress') {
      this.db
        .prepare("UPDATE vault_upload_sessions SET status = 'cancelled', updated_at = ? WHERE id = ?")
        .run(new Date().toISOString(), uploadId);
      const objDir = this.resolveSafeObjectDir(userId, session.opaqueObjectId);
      if (fs.existsSync(objDir)) {
        fs.rmSync(objDir, { recursive: true, force: true });
      }
    }
    return true;
  }

  readObjectChunk(userId: string, objectId: string, chunkIndex: number): Buffer | null {
    const obj = this.getObject(userId, objectId);
    if (!obj || obj.storageMode !== 'disk') return null;
    if (chunkIndex < 0 || chunkIndex >= obj.chunkCount) return null;
    const chunkPath = this.resolveSafeChunkFile(userId, obj.opaqueObjectId, chunkIndex);
    if (!fs.existsSync(chunkPath)) return null;
    return fs.readFileSync(chunkPath);
  }

  getObjectChunkPaths(userId: string, objectId: string): string[] | null {
    const obj = this.getObject(userId, objectId);
    if (!obj || obj.storageMode !== 'disk') return null;
    const paths: string[] = [];
    for (let i = 0; i < obj.chunkCount; i += 1) {
      const p = this.resolveSafeChunkFile(userId, obj.opaqueObjectId, i);
      if (!fs.existsSync(p)) {
        throw new Error(`Storage chunk #${i} missing for object ${obj.opaqueObjectId}.`);
      }
      paths.push(p);
    }
    return paths;
  }

  updateFlags(
    userId: string,
    objectId: string,
    flags: { isFavorite?: boolean; isDeleted?: boolean }
  ): StoredVaultObjectSummary | null {
    const existing = this.getObject(userId, objectId);
    if (!existing) return null;

    const nextFav = flags.isFavorite !== undefined ? (flags.isFavorite ? 1 : 0) : existing.isFavorite ? 1 : 0;
    const nextDel = flags.isDeleted !== undefined ? (flags.isDeleted ? 1 : 0) : existing.isDeleted ? 1 : 0;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE vault_objects
         SET is_favorite = ?, is_deleted = ?, updated_at = ?
         WHERE id = ? AND user_id = ?`
      )
      .run(nextFav, nextDel, now, existing.id, userId);

    const updated = this.getObject(userId, existing.id)!;
    const { ciphertextB64: _drop, ...summary } = updated;
    return summary;
  }

  deleteObjectPermanently(userId: string, objectId: string): boolean {
    const existing = this.getObject(userId, objectId);
    if (!existing) return false;

    this.db.prepare('DELETE FROM vault_objects WHERE id = ? AND user_id = ?').run(existing.id, userId);

    if (existing.storageMode === 'disk') {
      try {
        const objDir = this.resolveSafeObjectDir(userId, existing.opaqueObjectId);
        if (fs.existsSync(objDir)) {
          fs.rmSync(objDir, { recursive: true, force: true });
        }
      } catch {
        // Ignore cleanup errors
      }
    }

    this.audit.recordEvent({
      userId,
      eventType: 'vault.object_purged',
      outcome: 'success',
      detail: `Permanently purged opaque object ${existing.opaqueObjectId}.`,
    });
    return true;
  }

  private mapSummary(r: Record<string, unknown>): StoredVaultObjectSummary {
    return {
      id: String(r.id),
      userId: String(r.user_id),
      opaqueObjectId: String(r.opaque_object_id),
      isFolder: Boolean(r.is_folder),
      isFavorite: Boolean(r.is_favorite),
      isDeleted: Boolean(r.is_deleted),
      encryptedSize: Number(r.encrypted_size),
      paddedSize: Number(r.padded_size),
      chunkCount: Number(r.chunk_count),
      chunkSize: Number(r.chunk_size || 1048576),
      storageMode: r.storage_mode === 'disk' ? 'disk' : 'db',
      keyVersion: Number(r.key_version),
      containerVersion: String(r.container_version),
      encryptedMetadataBlob: String(r.encrypted_metadata_blob),
      encryptedMetadataNonce: String(r.encrypted_metadata_nonce),
      wrappedDek: String(r.wrapped_dek),
      wrappedDekNonce: String(r.wrapped_dek_nonce),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }
}
