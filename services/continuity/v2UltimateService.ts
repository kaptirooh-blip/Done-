import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  ArchiveRecord,
  BrowserSessionRecord,
  OfflinePackageRecord,
  PermissionCorePolicy,
  RemotePageContent,
  ResearchCapsule,
  RoohDropRecord,
  RoutingMode,
  TransparencyReport,
  WorkspaceWorld,
} from '../../shared/types/index.ts';
import type { AuditService } from '../audit/auditService.ts';
import { DEFAULT_SILENCE_POLICY } from '../session-manager/sessionManager.ts';

export class V2UltimateService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService
  ) {}

  // ==================== ROOH WORLDS ====================
  createWorld(params: {
    userId: string;
    name: string;
    description?: string;
    colorTag?: string;
    defaultRoutingMode?: RoutingMode;
    permissionPolicy?: Partial<PermissionCorePolicy>;
  }): WorkspaceWorld {
    const name = params.name.trim().slice(0, 48);
    if (!name) throw new Error('World name is required.');
    const id = `wld_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const description = (params.description || '').trim().slice(0, 160);
    const colorTag = (params.colorTag || 'emerald').trim().slice(0, 20);
    const defaultRoutingMode: RoutingMode =
      params.defaultRoutingMode && ['privacy', 'direct', 'normal'].includes(params.defaultRoutingMode)
        ? params.defaultRoutingMode
        : 'privacy';

    const permissionPolicy: PermissionCorePolicy = {
      ...DEFAULT_SILENCE_POLICY,
      ...(params.permissionPolicy || {}),
    };

    this.db
      .prepare(
        `INSERT INTO workspace_worlds (
           id, user_id, name, description, color_tag, default_routing_mode,
           permission_policy_json, isolated_cookies_json, created_at, last_used_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', ?, NULL)`
      )
      .run(
        id,
        params.userId,
        name,
        description,
        colorTag,
        defaultRoutingMode,
        JSON.stringify(permissionPolicy),
        now
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'world.created',
      outcome: 'success',
      detail: `Created isolated ROOH WORLD workspace "${name}" (${defaultRoutingMode}).`,
    });

    return {
      id,
      userId: params.userId,
      name,
      description,
      colorTag,
      defaultRoutingMode,
      permissionPolicy,
      cookieCount: 0,
      createdAt: now,
      lastUsedAt: null,
    };
  }

  listWorlds(userId: string): WorkspaceWorld[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, name, description, color_tag, default_routing_mode,
                permission_policy_json, isolated_cookies_json, created_at, last_used_at
         FROM workspace_worlds WHERE user_id = ? ORDER BY created_at DESC LIMIT 20`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      name: string;
      description: string;
      color_tag: string;
      default_routing_mode: RoutingMode;
      permission_policy_json: string;
      isolated_cookies_json: string;
      created_at: string;
      last_used_at: string | null;
    }>;

    return rows.map((r) => {
      let cookieCount = 0;
      let permissionPolicy = DEFAULT_SILENCE_POLICY;
      try {
        cookieCount = Object.keys(JSON.parse(r.isolated_cookies_json || '{}')).length;
      } catch {
        cookieCount = 0;
      }
      try {
        permissionPolicy = {
          ...DEFAULT_SILENCE_POLICY,
          ...(JSON.parse(r.permission_policy_json || '{}') as Partial<PermissionCorePolicy>),
        };
      } catch {
        permissionPolicy = DEFAULT_SILENCE_POLICY;
      }
      return {
        id: r.id,
        userId: r.user_id,
        name: r.name,
        description: r.description,
        colorTag: r.color_tag,
        defaultRoutingMode: r.default_routing_mode,
        permissionPolicy,
        cookieCount,
        createdAt: r.created_at,
        lastUsedAt: r.last_used_at,
      };
    });
  }

  getOwnedWorld(userId: string, worldId: string): WorkspaceWorld | null {
    return this.listWorlds(userId).find((w) => w.id === worldId) || null;
  }

  deleteWorld(userId: string, worldId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM workspace_worlds WHERE id = ? AND user_id = ?')
      .run(worldId, userId);
    return Number(res.changes || 0) > 0;
  }

  getWorldCookieHeader(userId: string, worldId: string, hostname: string): string {
    const row = this.db
      .prepare('SELECT isolated_cookies_json FROM workspace_worlds WHERE id = ? AND user_id = ?')
      .get(worldId, userId) as { isolated_cookies_json: string } | undefined;
    if (!row) return '';
    try {
      const jar = JSON.parse(row.isolated_cookies_json || '{}') as Record<string, string>;
      return Object.entries(jar)
        .filter(([k]) => k.startsWith(`${hostname}:`))
        .map(([k, v]) => `${k.slice(hostname.length + 1)}=${v}`)
        .join('; ');
    } catch {
      return '';
    }
  }

  storeWorldCookiesFromHeaders(
    userId: string,
    worldId: string,
    hostname: string,
    setCookieHeaders: string[]
  ): void {
    if (!setCookieHeaders.length) return;
    const row = this.db
      .prepare('SELECT isolated_cookies_json FROM workspace_worlds WHERE id = ? AND user_id = ?')
      .get(worldId, userId) as { isolated_cookies_json: string } | undefined;
    if (!row) return;

    let jar: Record<string, string> = {};
    try {
      jar = JSON.parse(row.isolated_cookies_json || '{}') as Record<string, string>;
    } catch {
      jar = {};
    }

    for (const rawCookie of setCookieHeaders) {
      const pair = rawCookie.split(';')[0]?.trim();
      if (!pair || !pair.includes('=')) continue;
      const eqIdx = pair.indexOf('=');
      const key = pair.slice(0, eqIdx).trim();
      const val = pair.slice(eqIdx + 1).trim();
      if (key) jar[`${hostname}:${key}`] = val;
    }

    this.db
      .prepare('UPDATE workspace_worlds SET isolated_cookies_json = ?, last_used_at = ? WHERE id = ? AND user_id = ?')
      .run(JSON.stringify(jar), new Date().toISOString(), worldId, userId);
  }

  // ==================== ROOH ARCHIVE ====================
  saveArchive(params: {
    userId: string;
    sessionId: string;
    worldId?: string | null;
    isGhost?: boolean;
    isCleanRoom?: boolean;
    isDecoy?: boolean;
    page: RemotePageContent;
    annotation?: string;
    tags?: string[];
  }): ArchiveRecord {
    if (params.isGhost || params.isCleanRoom || params.isDecoy) {
      throw new Error('ROOH ARCHIVE saves are disabled inside Ghost, Clean Room, and Decoy disposable sessions.');
    }
    if (params.page.isInternalPage) {
      throw new Error('Internal rooh:// pages cannot be archived.');
    }

    const id = `arc_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const annotation = (params.annotation || '').trim().slice(0, 2000);
    const tags = Array.isArray(params.tags)
      ? params.tags.map((t) => String(t).trim().slice(0, 24)).filter(Boolean).slice(0, 10)
      : [];
    const serialized = JSON.stringify(params.page);
    const snapshotHash = crypto.createHash('sha256').update(serialized).digest('hex');

    this.db
      .prepare(
        `INSERT INTO archive_records (
           id, user_id, session_id, world_id, url, title, summary,
           annotation, tags_json, content_json, snapshot_hash, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.userId,
        params.sessionId,
        params.worldId || null,
        params.page.finalUrl || params.page.url,
        params.page.title.slice(0, 160),
        params.page.summary.slice(0, 320),
        annotation,
        JSON.stringify(tags),
        serialized,
        snapshotHash,
        now
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'archive.saved',
      outcome: 'success',
      detail: `Saved annotated ROOH ARCHIVE snapshot (${snapshotHash.slice(0, 12)}).`,
    });

    return {
      id,
      userId: params.userId,
      sessionId: params.sessionId,
      worldId: params.worldId || null,
      url: params.page.finalUrl || params.page.url,
      title: params.page.title.slice(0, 160),
      summary: params.page.summary.slice(0, 320),
      annotation,
      tags,
      content: params.page,
      snapshotHash,
      createdAt: now,
    };
  }

  listArchives(userId: string): ArchiveRecord[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, session_id, world_id, url, title, summary,
                annotation, tags_json, snapshot_hash, created_at
         FROM archive_records WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      session_id: string;
      world_id: string | null;
      url: string;
      title: string;
      summary: string;
      annotation: string;
      tags_json: string;
      snapshot_hash: string;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      sessionId: r.session_id,
      worldId: r.world_id,
      url: r.url,
      title: r.title,
      summary: r.summary,
      annotation: r.annotation,
      tags: JSON.parse(r.tags_json || '[]') as string[],
      snapshotHash: r.snapshot_hash,
      createdAt: r.created_at,
    }));
  }

  getArchive(userId: string, archiveId: string): ArchiveRecord | null {
    const r = this.db
      .prepare('SELECT * FROM archive_records WHERE id = ? AND user_id = ?')
      .get(archiveId, userId) as
      | {
          id: string;
          user_id: string;
          session_id: string;
          world_id: string | null;
          url: string;
          title: string;
          summary: string;
          annotation: string;
          tags_json: string;
          content_json: string;
          snapshot_hash: string;
          created_at: string;
        }
      | undefined;
    if (!r) return null;
    return {
      id: r.id,
      userId: r.user_id,
      sessionId: r.session_id,
      worldId: r.world_id,
      url: r.url,
      title: r.title,
      summary: r.summary,
      annotation: r.annotation,
      tags: JSON.parse(r.tags_json || '[]') as string[],
      content: JSON.parse(r.content_json) as RemotePageContent,
      snapshotHash: r.snapshot_hash,
      createdAt: r.created_at,
    };
  }

  updateArchiveAnnotation(userId: string, archiveId: string, annotation: string, tags?: string[]): ArchiveRecord | null {
    const existing = this.getArchive(userId, archiveId);
    if (!existing) return null;
    const cleanAnnotation = annotation.trim().slice(0, 2000);
    const cleanTags = Array.isArray(tags)
      ? tags.map((t) => String(t).trim().slice(0, 24)).filter(Boolean).slice(0, 10)
      : existing.tags;
    this.db
      .prepare('UPDATE archive_records SET annotation = ?, tags_json = ? WHERE id = ? AND user_id = ?')
      .run(cleanAnnotation, JSON.stringify(cleanTags), archiveId, userId);
    return { ...existing, annotation: cleanAnnotation, tags: cleanTags };
  }

  deleteArchive(userId: string, archiveId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM archive_records WHERE id = ? AND user_id = ?')
      .run(archiveId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH CAPSULE ====================
  createCapsule(params: {
    userId: string;
    title: string;
    description?: string;
    encryptedPayload: string;
    nonce: string;
    kdfSalt: string;
    itemCount?: number;
  }): ResearchCapsule {
    const title = params.title.trim().slice(0, 80);
    if (!title || !params.encryptedPayload || !params.nonce) {
      throw new Error('Capsule title, encryptedPayload, and nonce are required.');
    }
    const id = `cap_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const sha256 = crypto.createHash('sha256').update(params.encryptedPayload).digest('hex');
    const description = (params.description || '').trim().slice(0, 200);
    const itemCount = Math.max(0, Math.min(5000, Number(params.itemCount || 0)));

    this.db
      .prepare(
        `INSERT INTO research_capsules (
           id, user_id, title, description, encrypted_payload, nonce, kdf_salt, item_count, sha256, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.userId,
        title,
        description,
        params.encryptedPayload,
        params.nonce,
        params.kdfSalt || '',
        itemCount,
        sha256,
        now
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'capsule.created',
      outcome: 'success',
      detail: `Created encrypted ROOH CAPSULE "${title}" (${itemCount} items).`,
    });

    return {
      id,
      userId: params.userId,
      title,
      description,
      encryptedPayload: params.encryptedPayload,
      nonce: params.nonce,
      kdfSalt: params.kdfSalt || '',
      itemCount,
      sha256,
      createdAt: now,
    };
  }

  listCapsules(userId: string): ResearchCapsule[] {
    const rows = this.db
      .prepare('SELECT * FROM research_capsules WHERE user_id = ? ORDER BY created_at DESC LIMIT 30')
      .all(userId) as Array<{
      id: string;
      user_id: string;
      title: string;
      description: string;
      encrypted_payload: string;
      nonce: string;
      kdf_salt: string;
      item_count: number;
      sha256: string;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      title: r.title,
      description: r.description,
      encryptedPayload: r.encrypted_payload,
      nonce: r.nonce,
      kdfSalt: r.kdf_salt,
      itemCount: r.item_count,
      sha256: r.sha256,
      createdAt: r.created_at,
    }));
  }

  deleteCapsule(userId: string, capsuleId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM research_capsules WHERE id = ? AND user_id = ?')
      .run(capsuleId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH OFFLINE ====================
  saveOfflinePackage(params: {
    userId: string;
    title: string;
    sourceUrl: string;
    contentType?: string;
    sizeBytes: number;
    cipherAlgorithm?: OfflinePackageRecord['cipherAlgorithm'];
    encryptedEnvelopeJson: string;
  }): OfflinePackageRecord {
    const title = params.title.trim().slice(0, 140);
    if (!title || !params.encryptedEnvelopeJson) {
      throw new Error('Offline package title and encrypted envelope are required.');
    }
    const id = `off_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const sha256 = crypto.createHash('sha256').update(params.encryptedEnvelopeJson).digest('hex');
    const cipherAlgorithm = params.cipherAlgorithm === 'XChaCha20-Poly1305' ? 'XChaCha20-Poly1305' : 'AES-256-GCM';

    this.db
      .prepare(
        `INSERT INTO offline_documents (
           id, user_id, title, source_url, content_type, size_bytes,
           cipher_algorithm, sha256, encrypted_envelope_json, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.userId,
        title,
        params.sourceUrl.slice(0, 512),
        (params.contentType || 'text/html').slice(0, 80),
        Math.max(0, Number(params.sizeBytes || 0)),
        cipherAlgorithm,
        sha256,
        params.encryptedEnvelopeJson,
        now
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'offline.saved',
      outcome: 'success',
      detail: `Saved encrypted ROOH OFFLINE package "${title}" (${cipherAlgorithm}).`,
    });

    return {
      id,
      userId: params.userId,
      title,
      sourceUrl: params.sourceUrl.slice(0, 512),
      contentType: (params.contentType || 'text/html').slice(0, 80),
      sizeBytes: Math.max(0, Number(params.sizeBytes || 0)),
      cipherAlgorithm,
      sha256,
      encryptedEnvelopeJson: params.encryptedEnvelopeJson,
      createdAt: now,
    };
  }

  listOfflinePackages(userId: string): OfflinePackageRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM offline_documents WHERE user_id = ? ORDER BY created_at DESC LIMIT 40')
      .all(userId) as Array<{
      id: string;
      user_id: string;
      title: string;
      source_url: string;
      content_type: string;
      size_bytes: number;
      cipher_algorithm: OfflinePackageRecord['cipherAlgorithm'];
      sha256: string;
      encrypted_envelope_json: string;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      title: r.title,
      sourceUrl: r.source_url,
      contentType: r.content_type,
      sizeBytes: r.size_bytes,
      cipherAlgorithm: r.cipher_algorithm,
      sha256: r.sha256,
      encryptedEnvelopeJson: r.encrypted_envelope_json,
      createdAt: r.created_at,
    }));
  }

  deleteOfflinePackage(userId: string, offlineId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM offline_documents WHERE id = ? AND user_id = ?')
      .run(offlineId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH DROP ====================
  createDrop(params: {
    userId: string;
    senderDeviceId: string;
    targetDeviceId?: string | null;
    filename: string;
    mimeType?: string;
    sizeBytes: number;
    encryptedBlob: string;
    nonce: string;
    sha256?: string;
    maxClaims?: number;
    ttlMinutes?: number;
  }): RoohDropRecord {
    const filename = params.filename.trim().slice(0, 120);
    if (!filename || !params.encryptedBlob || !params.nonce) {
      throw new Error('Filename, encryptedBlob, and nonce are required for ROOH DROP.');
    }
    const id = `drp_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date();
    const ttl = Math.min(Math.max(5, params.ttlMinutes || 30), 1440);
    const expiresAt = new Date(now.getTime() + ttl * 60 * 1000).toISOString();
    const maxClaims = Math.min(Math.max(1, params.maxClaims || 1), 10);
    const computedSha = crypto.createHash('sha256').update(params.encryptedBlob).digest('hex');
    if (params.sha256 && params.sha256.toLowerCase() !== computedSha.toLowerCase()) {
      throw new Error('Integrity verification failed: SHA-256 mismatch on encrypted drop payload.');
    }

    this.db
      .prepare(
        `INSERT INTO rooh_drops (
           id, user_id, sender_device_id, target_device_id, filename, mime_type,
           size_bytes, encrypted_blob, nonce, sha256, max_claims, claim_count,
           expires_at, revoked_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, ?)`
      )
      .run(
        id,
        params.userId,
        params.senderDeviceId,
        params.targetDeviceId || null,
        filename,
        (params.mimeType || 'application/octet-stream').slice(0, 100),
        Math.max(0, Number(params.sizeBytes || 0)),
        params.encryptedBlob,
        params.nonce,
        computedSha,
        maxClaims,
        expiresAt,
        now.toISOString()
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'drop.created',
      outcome: 'success',
      detail: `Created encrypted ROOH DROP (${ttl}m TTL, max ${maxClaims} claim(s)).`,
    });

    return {
      id,
      userId: params.userId,
      senderDeviceId: params.senderDeviceId,
      targetDeviceId: params.targetDeviceId || null,
      filename,
      mimeType: (params.mimeType || 'application/octet-stream').slice(0, 100),
      sizeBytes: Math.max(0, Number(params.sizeBytes || 0)),
      encryptedBlob: params.encryptedBlob,
      nonce: params.nonce,
      sha256: computedSha,
      maxClaims,
      claimCount: 0,
      expiresAt,
      revokedAt: null,
      createdAt: now.toISOString(),
    };
  }

  listDrops(userId: string): RoohDropRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM rooh_drops WHERE user_id = ? ORDER BY created_at DESC LIMIT 30')
      .all(userId) as Array<{
      id: string;
      user_id: string;
      sender_device_id: string;
      target_device_id: string | null;
      filename: string;
      mime_type: string;
      size_bytes: number;
      encrypted_blob: string;
      nonce: string;
      sha256: string;
      max_claims: number;
      claim_count: number;
      expires_at: string;
      revoked_at: string | null;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      senderDeviceId: r.sender_device_id,
      targetDeviceId: r.target_device_id,
      filename: r.filename,
      mimeType: r.mime_type,
      sizeBytes: r.size_bytes,
      encryptedBlob: r.encrypted_blob,
      nonce: r.nonce,
      sha256: r.sha256,
      maxClaims: r.max_claims,
      claimCount: r.claim_count,
      expiresAt: r.expires_at,
      revokedAt: r.revoked_at,
      createdAt: r.created_at,
    }));
  }

  claimDrop(params: { userId: string; dropId: string; claimingDeviceId: string }): RoohDropRecord {
    const r = this.db
      .prepare('SELECT * FROM rooh_drops WHERE id = ? AND user_id = ?')
      .get(params.dropId, params.userId) as
      | {
          id: string;
          user_id: string;
          sender_device_id: string;
          target_device_id: string | null;
          filename: string;
          mime_type: string;
          size_bytes: number;
          encrypted_blob: string;
          nonce: string;
          sha256: string;
          max_claims: number;
          claim_count: number;
          expires_at: string;
          revoked_at: string | null;
          created_at: string;
        }
      | undefined;

    if (!r) throw new Error('ROOH DROP package not found for this ROOH ID.');
    if (r.revoked_at) throw new Error('ROOH DROP transfer has been revoked.');
    if (r.expires_at <= new Date().toISOString()) throw new Error('ROOH DROP transfer has expired.');
    if (r.claim_count >= r.max_claims) throw new Error('ROOH DROP claim limit reached.');
    if (r.target_device_id && r.target_device_id !== params.claimingDeviceId) {
      throw new Error('ROOH DROP transfer is restricted to a different verified device.');
    }

    const verifySha = crypto.createHash('sha256').update(r.encrypted_blob).digest('hex');
    if (verifySha !== r.sha256) {
      throw new Error('ROOH DROP integrity check failed (SHA-256 mismatch).');
    }

    const nextClaims = r.claim_count + 1;
    this.db
      .prepare('UPDATE rooh_drops SET claim_count = ? WHERE id = ? AND user_id = ?')
      .run(nextClaims, r.id, params.userId);

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'drop.claimed',
      outcome: 'success',
      detail: `Device ${params.claimingDeviceId} claimed encrypted ROOH DROP (${nextClaims}/${r.max_claims}).`,
    });

    return {
      id: r.id,
      userId: r.user_id,
      senderDeviceId: r.sender_device_id,
      targetDeviceId: r.target_device_id,
      filename: r.filename,
      mimeType: r.mime_type,
      sizeBytes: r.size_bytes,
      encryptedBlob: r.encrypted_blob,
      nonce: r.nonce,
      sha256: r.sha256,
      maxClaims: r.max_claims,
      claimCount: nextClaims,
      expiresAt: r.expires_at,
      revokedAt: r.revoked_at,
      createdAt: r.created_at,
    };
  }

  revokeDrop(userId: string, dropId: string): boolean {
    const res = this.db
      .prepare('UPDATE rooh_drops SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL')
      .run(new Date().toISOString(), dropId, userId);
    if (Number(res.changes || 0) > 0) {
      this.audit.recordEvent({
        userId,
        eventType: 'drop.revoked',
        outcome: 'terminated',
        detail: `Revoked ROOH DROP transfer ${dropId}.`,
      });
      return true;
    }
    return false;
  }

  executeUltimatePanicPurge(userId: string, purgeSavedData = false): {
    revokedDrops: number;
    clearedWorldCookies: number;
  } {
    const now = new Date().toISOString();
    const dropRes = this.db
      .prepare('UPDATE rooh_drops SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
      .run(now, userId);
    const worldRes = this.db
      .prepare("UPDATE workspace_worlds SET isolated_cookies_json = '{}' WHERE user_id = ?")
      .run(userId);
    if (purgeSavedData) {
      this.db.prepare('DELETE FROM archive_records WHERE user_id = ?').run(userId);
    }
    return {
      revokedDrops: Number(dropRes.changes || 0),
      clearedWorldCookies: Number(worldRes.changes || 0),
    };
  }

  // ==================== ROOH TRANSPARENCY ====================
  getTransparencyReport(userId: string, activeSession: BrowserSessionRecord | null): TransparencyReport {
    const count = (table: string): number => {
      const row = this.db.prepare(`SELECT COUNT(*) as cnt FROM ${table} WHERE user_id = ?`).get(userId) as {
        cnt: number;
      };
      return Number(row?.cnt || 0);
    };

    const geminiReady = Boolean(process.env.GEMINI_API_KEY?.trim());
    const activeSessionMode = activeSession
      ? [
          activeSession.routingMode.toUpperCase(),
          activeSession.isGhost ? 'GHOST' : null,
          activeSession.isCleanRoom ? 'CLEAN ROOM' : null,
          activeSession.isDecoy ? 'DECOY' : null,
          activeSession.worldId ? `WORLD:${activeSession.worldId}` : null,
        ]
          .filter(Boolean)
          .join(' · ')
      : null;

    return {
      generatedAt: new Date().toISOString(),
      activeSessionMode,
      zeroKnowledgeItems: [
        'ROOH CLOUD Vault files & wrapped DEKs (XChaCha20-Poly1305 / Argon2id client-side)',
        'ROOH SESSION VAULT backups (AES-256-GCM / PBKDF2 passphrase-derived client-side)',
        'ROOH CAPSULE exports & ROOH OFFLINE encrypted reading envelopes',
        'ROOH DROP encrypted payloads (client-side sealed before relay)',
      ],
      cloudProcessedItems: [
        'Live remote webpage fetches, HTML sanitization, Privacy Lens & Threat Radar inspection inside the Gateway/Container',
        'ROOH ATLAS public DNS/TLS inspection & ROOH SIGNAL monitoring checks',
        'ROOH DOWNLOAD VAULT quarantine scanning (SHA-256 + magic bytes)',
        'User-approved ROOH TIME MACHINE & ROOH ARCHIVE page snapshots',
      ],
      externalSharingState: geminiReady
        ? 'Gemini AI (ROOH INTELLIGENCE) is available ONLY per-request when you explicitly check consent. Zero automatic telemetry or background page uploads.'
        : 'GEMINI_API_KEY is not configured; zero webpage content leaves the gateway for AI inference.',
      buckets: [
        {
          category: 'Active & Historical Sessions',
          processedWhere: 'Cloud Gateway',
          retentionPolicy: 'Ephemeral tabs & tempfs destroyed immediately on exit or TTL expiration',
          encryption: 'TLS + Single-use HMAC WS tickets',
          currentRecordCount: count('browser_sessions'),
          details: 'No browsing history or visited URLs are persisted inside security_events.',
        },
        {
          category: 'ROOH WORLDS & ROOH MASK',
          processedWhere: 'Cloud Gateway',
          retentionPolicy: 'Persists until deleted by user; cookies cleared on ROOH PANIC',
          encryption: 'Scoped strictly by userId + world/mask domain policy',
          currentRecordCount: count('workspace_worlds') + count('session_masks'),
          details: 'Disabled automatically inside Ghost, Clean Room, and Decoy sessions.',
        },
        {
          category: 'ROOH ARCHIVE & TIME MACHINE',
          processedWhere: 'Cloud Gateway',
          retentionPolicy: 'Time Machine auto-expires on TTL; Archive persists until user deletes',
          encryption: 'SHA-256 integrity hash verified per snapshot',
          currentRecordCount: count('archive_records') + count('time_machine_snapshots'),
          details: 'Never auto-recorded; requires explicit save click and blocked in Ghost/Clean Room/Decoy.',
        },
        {
          category: 'ROOH CLOUD Vault & CAPSULES & OFFLINE',
          processedWhere: 'Browser Client',
          retentionPolicy: 'Persists as opaque ciphertext until user deletes',
          encryption: 'XChaCha20-Poly1305 / AES-256-GCM client-encrypted',
          currentRecordCount: count('vault_objects') + count('research_capsules') + count('offline_documents'),
          details: 'Server holds zero decryption keys or passphrases.',
        },
        {
          category: 'ROOH DROP Cross-Device Transfers',
          processedWhere: 'Browser Client',
          retentionPolicy: 'Auto-expires on TTL, bounded by claim limit, revoked immediately on Panic',
          encryption: 'Client-encrypted ciphertext + SHA-256 digest verification',
          currentRecordCount: count('rooh_drops'),
          details: 'Bound to ROOH ID and optional target verified device ID.',
        },
        {
          category: 'ROOH INTELLIGENCE (Gemini)',
          processedWhere: 'External Opt-In (Gemini)',
          retentionPolicy: 'Zero server retention of prompt responses',
          encryption: 'HTTPS server-to-Gemini only after explicitConsent=true',
          currentRecordCount: 0,
          details: 'Internal rooh:// pages and unconsented requests are strictly rejected with HTTP 403.',
        },
      ],
    };
  }
}
