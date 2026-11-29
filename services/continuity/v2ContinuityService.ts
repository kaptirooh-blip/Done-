import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  BridgeHandoffTicket,
  MaskProfile,
  MemoryNote,
  RemotePageContent,
  RoutingMode,
  SessionVaultBackup,
  TimeMachineSnapshot,
  WatchtowerTelemetry,
} from '../../shared/types/index.ts';
import type { AuditService } from '../audit/auditService.ts';

export class V2ContinuityService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService
  ) {}

  // ==================== ROOH MASK ====================
  createMask(params: {
    userId: string;
    label: string;
    domainScope?: string;
    userAgentProfile?: MaskProfile['userAgentProfile'];
  }): MaskProfile {
    const label = params.label.trim().slice(0, 48);
    if (!label) throw new Error('Mask label is required.');
    const id = `msk_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const domainScope = (params.domainScope || '').trim().toLowerCase().slice(0, 120);
    const ua = params.userAgentProfile || 'firefox-linux';

    this.db
      .prepare(
        `INSERT INTO session_masks (
           id, user_id, label, domain_scope, user_agent_profile, isolated_cookies_json, created_at, last_used_at
         ) VALUES (?, ?, ?, ?, ?, '{}', ?, NULL)`
      )
      .run(id, params.userId, label, domainScope, ua, now);

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'mask.created',
      outcome: 'success',
      detail: `Created isolated ROOH MASK profile "${label}" (${ua}).`,
    });

    return {
      id,
      userId: params.userId,
      label,
      domainScope,
      userAgentProfile: ua,
      cookieCount: 0,
      createdAt: now,
      lastUsedAt: null,
    };
  }

  listMasks(userId: string): MaskProfile[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, label, domain_scope, user_agent_profile, isolated_cookies_json, created_at, last_used_at
         FROM session_masks WHERE user_id = ? ORDER BY created_at DESC LIMIT 20`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      label: string;
      domain_scope: string;
      user_agent_profile: MaskProfile['userAgentProfile'];
      isolated_cookies_json: string;
      created_at: string;
      last_used_at: string | null;
    }>;

    return rows.map((r) => {
      let cookieCount = 0;
      try {
        cookieCount = Object.keys(JSON.parse(r.isolated_cookies_json || '{}')).length;
      } catch {
        cookieCount = 0;
      }
      return {
        id: r.id,
        userId: r.user_id,
        label: r.label,
        domainScope: r.domain_scope,
        userAgentProfile: r.user_agent_profile,
        cookieCount,
        createdAt: r.created_at,
        lastUsedAt: r.last_used_at,
      };
    });
  }

  getMaskCookieHeader(userId: string, maskId: string, hostname: string): string {
    const row = this.db
      .prepare('SELECT domain_scope, isolated_cookies_json FROM session_masks WHERE id = ? AND user_id = ?')
      .get(maskId, userId) as { domain_scope: string; isolated_cookies_json: string } | undefined;
    if (!row) return '';
    if (row.domain_scope && !hostname.endsWith(row.domain_scope)) {
      return '';
    }
    try {
      const jar = JSON.parse(row.isolated_cookies_json || '{}') as Record<string, string>;
      return Object.entries(jar)
        .map(([k, v]) => `${k}=${v}`)
        .join('; ');
    } catch {
      return '';
    }
  }

  storeMaskCookiesFromHeaders(
    userId: string,
    maskId: string,
    hostname: string,
    setCookieHeaders: string[]
  ): void {
    if (!setCookieHeaders.length) return;
    const row = this.db
      .prepare('SELECT domain_scope, isolated_cookies_json FROM session_masks WHERE id = ? AND user_id = ?')
      .get(maskId, userId) as { domain_scope: string; isolated_cookies_json: string } | undefined;
    if (!row) return;
    if (row.domain_scope && !hostname.endsWith(row.domain_scope)) return;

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
      .prepare('UPDATE session_masks SET isolated_cookies_json = ?, last_used_at = ? WHERE id = ? AND user_id = ?')
      .run(JSON.stringify(jar), new Date().toISOString(), maskId, userId);
  }

  deleteMask(userId: string, maskId: string): boolean {
    const res = this.db.prepare('DELETE FROM session_masks WHERE id = ? AND user_id = ?').run(maskId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH TIME MACHINE ====================
  purgeExpiredSnapshots(): number {
    const res = this.db
      .prepare('DELETE FROM time_machine_snapshots WHERE expires_at <= ?')
      .run(new Date().toISOString());
    return Number(res.changes || 0);
  }

  saveTimeMachineSnapshot(params: {
    userId: string;
    sessionId: string;
    isGhost?: boolean;
    isCleanRoom?: boolean;
    page: RemotePageContent;
    ttlMinutes?: number;
  }): TimeMachineSnapshot {
    this.purgeExpiredSnapshots();
    if (params.isGhost || params.isCleanRoom) {
      throw new Error('Time Machine snapshots are disabled inside Ghost and Clean Room ephemeral sessions.');
    }
    if (params.page.isInternalPage) {
      throw new Error('Internal rooh:// pages are not stored in Time Machine.');
    }

    const ttl = Math.min(Math.max(15, params.ttlMinutes || 60), 1440);
    const id = `tm_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttl * 60 * 1000).toISOString();
    const serialized = JSON.stringify(params.page);
    const snapshotHash = crypto.createHash('sha256').update(serialized).digest('hex');

    this.db
      .prepare(
        `INSERT INTO time_machine_snapshots (
           id, user_id, session_id, url, title, summary, content_json, snapshot_hash, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.userId,
        params.sessionId,
        params.page.finalUrl || params.page.url,
        params.page.title.slice(0, 140),
        params.page.summary.slice(0, 300),
        serialized,
        snapshotHash,
        expiresAt,
        now.toISOString()
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'timemachine.snapshot_saved',
      outcome: 'success',
      detail: `Saved user-approved Time Machine snapshot (${ttl}m TTL, SHA-256 ${snapshotHash.slice(0, 12)}).`,
    });

    return {
      id,
      userId: params.userId,
      sessionId: params.sessionId,
      url: params.page.finalUrl || params.page.url,
      title: params.page.title.slice(0, 140),
      summary: params.page.summary.slice(0, 300),
      snapshotHash,
      expiresAt,
      createdAt: now.toISOString(),
    };
  }

  listSnapshots(userId: string): TimeMachineSnapshot[] {
    this.purgeExpiredSnapshots();
    const rows = this.db
      .prepare(
        `SELECT id, user_id, session_id, url, title, summary, snapshot_hash, expires_at, created_at
         FROM time_machine_snapshots WHERE user_id = ? ORDER BY created_at DESC LIMIT 30`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      session_id: string;
      url: string;
      title: string;
      summary: string;
      snapshot_hash: string;
      expires_at: string;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      sessionId: r.session_id,
      url: r.url,
      title: r.title,
      summary: r.summary,
      snapshotHash: r.snapshot_hash,
      expiresAt: r.expires_at,
      createdAt: r.created_at,
    }));
  }

  getSnapshot(userId: string, snapshotId: string): TimeMachineSnapshot | null {
    this.purgeExpiredSnapshots();
    const r = this.db
      .prepare(
        `SELECT id, user_id, session_id, url, title, summary, content_json, snapshot_hash, expires_at, created_at
         FROM time_machine_snapshots WHERE id = ? AND user_id = ?`
      )
      .get(snapshotId, userId) as
      | {
          id: string;
          user_id: string;
          session_id: string;
          url: string;
          title: string;
          summary: string;
          content_json: string;
          snapshot_hash: string;
          expires_at: string;
          created_at: string;
        }
      | undefined;
    if (!r) return null;
    return {
      id: r.id,
      userId: r.user_id,
      sessionId: r.session_id,
      url: r.url,
      title: r.title,
      summary: r.summary,
      content: JSON.parse(r.content_json) as RemotePageContent,
      snapshotHash: r.snapshot_hash,
      expiresAt: r.expires_at,
      createdAt: r.created_at,
    };
  }

  deleteSnapshot(userId: string, snapshotId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM time_machine_snapshots WHERE id = ? AND user_id = ?')
      .run(snapshotId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH MEMORY ====================
  createMemoryNote(params: {
    userId: string;
    title: string;
    sourceUrl?: string;
    tags?: string[];
    contentText: string;
    isEncrypted?: boolean;
  }): MemoryNote {
    const title = params.title.trim().slice(0, 120);
    const contentText = params.contentText.trim().slice(0, 20_000);
    if (!title || !contentText) {
      throw new Error('Memory note title and content are required.');
    }
    const id = `mem_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const tags = Array.isArray(params.tags)
      ? params.tags.map((t) => String(t).trim().slice(0, 24)).filter(Boolean).slice(0, 8)
      : [];
    const sourceUrl = (params.sourceUrl || '').trim().slice(0, 512);
    const isEncrypted = Boolean(params.isEncrypted);

    this.db
      .prepare(
        `INSERT INTO memory_notes (id, user_id, title, source_url, tags_json, content_text, is_encrypted, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, params.userId, title, sourceUrl, JSON.stringify(tags), contentText, isEncrypted ? 1 : 0, now, now);

    return {
      id,
      userId: params.userId,
      title,
      sourceUrl,
      tags,
      contentText,
      isEncrypted,
      createdAt: now,
      updatedAt: now,
    };
  }

  listMemoryNotes(userId: string): MemoryNote[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, title, source_url, tags_json, content_text, is_encrypted, created_at, updated_at
         FROM memory_notes WHERE user_id = ? ORDER BY updated_at DESC LIMIT 100`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      title: string;
      source_url: string;
      tags_json: string;
      content_text: string;
      is_encrypted: number;
      created_at: string;
      updated_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      title: r.title,
      sourceUrl: r.source_url,
      tags: JSON.parse(r.tags_json || '[]') as string[],
      contentText: r.content_text,
      isEncrypted: Boolean(r.is_encrypted),
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    }));
  }

  deleteMemoryNote(userId: string, noteId: string): boolean {
    const res = this.db.prepare('DELETE FROM memory_notes WHERE id = ? AND user_id = ?').run(noteId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH SESSION VAULT ====================
  saveSessionVaultBackup(params: {
    userId: string;
    label: string;
    encryptedBlob: string;
    nonce: string;
    kdfSalt: string;
  }): SessionVaultBackup {
    const label = params.label.trim().slice(0, 64) || 'Workspace Backup';
    if (!params.encryptedBlob || !params.nonce) {
      throw new Error('Encrypted ciphertext blob and nonce are required.');
    }
    const id = `svb_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const sha256 = crypto.createHash('sha256').update(params.encryptedBlob).digest('hex');

    this.db
      .prepare(
        `INSERT INTO session_vault_backups (id, user_id, label, encrypted_blob, nonce, kdf_salt, sha256, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, params.userId, label, params.encryptedBlob, params.nonce, params.kdfSalt || '', sha256, now);

    return {
      id,
      userId: params.userId,
      label,
      encryptedBlob: params.encryptedBlob,
      nonce: params.nonce,
      kdfSalt: params.kdfSalt || '',
      sha256,
      createdAt: now,
    };
  }

  listSessionVaultBackups(userId: string): SessionVaultBackup[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, label, encrypted_blob, nonce, kdf_salt, sha256, created_at
         FROM session_vault_backups WHERE user_id = ? ORDER BY created_at DESC LIMIT 25`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      label: string;
      encrypted_blob: string;
      nonce: string;
      kdf_salt: string;
      sha256: string;
      created_at: string;
    }>;
    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      label: r.label,
      encryptedBlob: r.encrypted_blob,
      nonce: r.nonce,
      kdfSalt: r.kdf_salt,
      sha256: r.sha256,
      createdAt: r.created_at,
    }));
  }

  deleteSessionVaultBackup(userId: string, backupId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM session_vault_backups WHERE id = ? AND user_id = ?')
      .run(backupId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH BRIDGE ====================
  createBridgeHandoff(params: {
    userId: string;
    sourceSessionId: string;
    sourceDeviceId: string;
    targetDeviceId?: string | null;
    routingMode: RoutingMode;
    activeUrl: string;
    stateJson?: Record<string, unknown>;
  }): { ticket: BridgeHandoffTicket; handoffCode: string } {
    const id = `br_${crypto.randomBytes(6).toString('hex')}`;
    const rawCode = `ROOH-BRIDGE-${crypto.randomBytes(4).toString('hex').toUpperCase()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const ticketHash = crypto.createHash('sha256').update(rawCode).digest('hex');
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 5 * 60 * 1000).toISOString();

    this.db
      .prepare(
        `INSERT INTO bridge_handoffs (
           id, user_id, source_session_id, source_device_id, target_device_id,
           ticket_hash, routing_mode, active_url, state_json, expires_at, claimed_at, revoked_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
      )
      .run(
        id,
        params.userId,
        params.sourceSessionId,
        params.sourceDeviceId,
        params.targetDeviceId || null,
        ticketHash,
        params.routingMode,
        params.activeUrl,
        JSON.stringify(params.stateJson || {}),
        expiresAt,
        now.toISOString()
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'bridge.handoff_created',
      outcome: 'success',
      detail: `Created 5-minute single-use ROOH BRIDGE handoff from device ${params.sourceDeviceId}.`,
    });

    return {
      handoffCode: rawCode,
      ticket: {
        id,
        userId: params.userId,
        sourceSessionId: params.sourceSessionId,
        sourceDeviceId: params.sourceDeviceId,
        targetDeviceId: params.targetDeviceId || null,
        routingMode: params.routingMode,
        activeUrl: params.activeUrl,
        expiresAt,
        claimedAt: null,
        revokedAt: null,
        createdAt: now.toISOString(),
      },
    };
  }

  claimBridgeHandoff(params: {
    userId: string;
    claimingDeviceId: string;
    handoffCode: string;
  }): BridgeHandoffTicket {
    const code = params.handoffCode.trim().toUpperCase();
    const hash = crypto.createHash('sha256').update(code).digest('hex');
    const row = this.db
      .prepare(
        `SELECT id, user_id, source_session_id, source_device_id, target_device_id,
                routing_mode, active_url, expires_at, claimed_at, revoked_at, created_at
         FROM bridge_handoffs WHERE user_id = ? AND ticket_hash = ?`
      )
      .get(params.userId, hash) as
      | {
          id: string;
          user_id: string;
          source_session_id: string;
          source_device_id: string;
          target_device_id: string | null;
          routing_mode: RoutingMode;
          active_url: string;
          expires_at: string;
          claimed_at: string | null;
          revoked_at: string | null;
          created_at: string;
        }
      | undefined;

    if (!row) {
      throw new Error('Bridge handoff code not found for this ROOH ID.');
    }
    if (row.revoked_at) {
      throw new Error('Bridge handoff ticket has been revoked.');
    }
    if (row.claimed_at) {
      throw new Error('Bridge handoff ticket was already claimed.');
    }
    if (row.expires_at <= new Date().toISOString()) {
      throw new Error('Bridge handoff ticket expired.');
    }
    if (row.target_device_id && row.target_device_id !== params.claimingDeviceId) {
      throw new Error('Bridge handoff ticket is restricted to a different verified device.');
    }

    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE bridge_handoffs SET claimed_at = ?, target_device_id = ? WHERE id = ?')
      .run(now, params.claimingDeviceId, row.id);

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'bridge.handoff_claimed',
      outcome: 'success',
      detail: `Device ${params.claimingDeviceId} claimed ROOH BRIDGE handoff.`,
    });

    return {
      id: row.id,
      userId: row.user_id,
      sourceSessionId: row.source_session_id,
      sourceDeviceId: row.source_device_id,
      targetDeviceId: params.claimingDeviceId,
      routingMode: row.routing_mode,
      activeUrl: row.active_url,
      expiresAt: row.expires_at,
      claimedAt: now,
      revokedAt: null,
      createdAt: row.created_at,
    };
  }

  listBridgeHandoffs(userId: string): BridgeHandoffTicket[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, source_session_id, source_device_id, target_device_id,
                routing_mode, active_url, expires_at, claimed_at, revoked_at, created_at
         FROM bridge_handoffs WHERE user_id = ? ORDER BY created_at DESC LIMIT 20`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      source_session_id: string;
      source_device_id: string;
      target_device_id: string | null;
      routing_mode: RoutingMode;
      active_url: string;
      expires_at: string;
      claimed_at: string | null;
      revoked_at: string | null;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      sourceSessionId: r.source_session_id,
      sourceDeviceId: r.source_device_id,
      targetDeviceId: r.target_device_id,
      routingMode: r.routing_mode,
      activeUrl: r.active_url,
      expiresAt: r.expires_at,
      claimedAt: r.claimed_at,
      revokedAt: r.revoked_at,
      createdAt: r.created_at,
    }));
  }

  revokeBridgeHandoff(userId: string, handoffId: string): boolean {
    const res = this.db
      .prepare('UPDATE bridge_handoffs SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL')
      .run(new Date().toISOString(), handoffId, userId);
    return Number(res.changes || 0) > 0;
  }

  // ==================== ROOH PANIC PURGE ====================
  executePanicPurgeForUser(userId: string, purgeSavedData = false): {
    revokedHandoffs: number;
    purgedSnapshots: number;
    purgedQuarantine: number;
    clearedMaskCookies: number;
  } {
    const now = new Date().toISOString();
    const handoffRes = this.db
      .prepare('UPDATE bridge_handoffs SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
      .run(now, userId);
    const snapRes = this.db
      .prepare('DELETE FROM time_machine_snapshots WHERE user_id = ?')
      .run(userId);
    const dqRes = this.db
      .prepare('DELETE FROM quarantined_downloads WHERE user_id = ?')
      .run(userId);
    const maskRes = this.db
      .prepare("UPDATE session_masks SET isolated_cookies_json = '{}' WHERE user_id = ?")
      .run(userId);

    if (purgeSavedData) {
      this.db.prepare('DELETE FROM memory_notes WHERE user_id = ?').run(userId);
    }

    return {
      revokedHandoffs: Number(handoffRes.changes || 0),
      purgedSnapshots: Number(snapRes.changes || 0),
      purgedQuarantine: Number(dqRes.changes || 0),
      clearedMaskCookies: Number(maskRes.changes || 0),
    };
  }

  // ==================== ROOH WATCHTOWER ====================
  getWatchtowerTelemetry(userId: string): WatchtowerTelemetry {
    this.purgeExpiredSnapshots();
    const nowIso = new Date().toISOString();
    const sessCounts = this.db
      .prepare(
        `SELECT
           COUNT(*) as active_total,
           SUM(CASE WHEN is_ghost = 1 THEN 1 ELSE 0 END) as ghost_count,
           SUM(CASE WHEN is_clean_room = 1 THEN 1 ELSE 0 END) as clean_count,
           SUM(CASE WHEN is_decoy = 1 THEN 1 ELSE 0 END) as decoy_count
         FROM browser_sessions
         WHERE user_id = ? AND session_status IN ('provisioning', 'active')`
      )
      .get(userId) as {
      active_total: number;
      ghost_count: number | null;
      clean_count: number | null;
      decoy_count: number | null;
    };

    const countTable = (sql: string, ...args: string[]): number => {
      const r = this.db.prepare(sql).get(...args) as { cnt: number };
      return Number(r?.cnt || 0);
    };

    const dqRow = this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN status = 'quarantined' THEN 1 ELSE 0 END) as q_cnt,
           SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) as b_cnt
         FROM quarantined_downloads WHERE user_id = ?`
      )
      .get(userId) as { q_cnt: number | null; b_cnt: number | null };

    return {
      activeSessionsCount: Number(sessCounts.active_total || 0),
      ghostSessionsCount: Number(sessCounts.ghost_count || 0),
      cleanRoomSessionsCount: Number(sessCounts.clean_count || 0),
      decoySessionsCount: Number(sessCounts.decoy_count || 0),
      torSessionsCount: 0,
      activeMasksCount: countTable('SELECT COUNT(*) as cnt FROM session_masks WHERE user_id = ?', userId),
      worldsCount: countTable('SELECT COUNT(*) as cnt FROM workspace_worlds WHERE user_id = ?', userId),
      quarantinedDownloadsCount: Number(dqRow.q_cnt || 0),
      blockedDownloadsCount: Number(dqRow.b_cnt || 0),
      activeBridgeHandoffsCount: countTable(
        'SELECT COUNT(*) as cnt FROM bridge_handoffs WHERE user_id = ? AND claimed_at IS NULL AND revoked_at IS NULL AND expires_at > ?',
        userId,
        nowIso
      ),
      activeDropsCount: countTable(
        'SELECT COUNT(*) as cnt FROM rooh_drops WHERE user_id = ? AND revoked_at IS NULL AND claim_count < max_claims AND expires_at > ?',
        userId,
        nowIso
      ),
      snapshotsCount: countTable('SELECT COUNT(*) as cnt FROM time_machine_snapshots WHERE user_id = ?', userId),
      archivesCount: countTable('SELECT COUNT(*) as cnt FROM archive_records WHERE user_id = ?', userId),
      signalsCount: countTable('SELECT COUNT(*) as cnt FROM signal_monitors WHERE user_id = ?', userId),
      capsulesCount: countTable('SELECT COUNT(*) as cnt FROM research_capsules WHERE user_id = ?', userId),
      offlinePackagesCount: countTable('SELECT COUNT(*) as cnt FROM offline_documents WHERE user_id = ?', userId),
      memoryNotesCount: countTable('SELECT COUNT(*) as cnt FROM memory_notes WHERE user_id = ?', userId),
      torGatewayConfigured: Boolean(process.env.TOR_GATEWAY_URL?.trim()),
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      searxngConfigured: Boolean(process.env.SEARXNG_URL?.trim()),
    };
  }
}
