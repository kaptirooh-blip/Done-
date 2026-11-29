import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import type {
  BrowserSessionRecord,
  DeviceRecord,
  RoutingMode,
  SilencePolicy,
  UserAccount,
} from '../../shared/types/index.ts';
import type { AuditService } from '../audit/auditService.ts';

export const DEFAULT_SILENCE_POLICY: SilencePolicy = {
  notifications: 'deny',
  popups: 'deny',
  geolocation: 'deny',
  camera: 'deny',
  microphone: 'deny',
  clipboard: 'restricted',
  downloads: 'quarantine',
};

export interface ConnectTicket {
  ticket: string;
  sessionId: string;
  userId: string;
  expiresAt: string;
  wsPath: string;
}

interface VerifiedTicket {
  jti: string;
  sessionId: string;
  userId: string;
  deviceId: string;
  exp: number;
}

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value: string): Buffer {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  const mod = padded.length % 4;
  return Buffer.from(mod ? padded + '='.repeat(4 - mod) : padded, 'base64');
}

export class SessionManager {
  private readonly ticketKey: Buffer;
  private readonly consumedTickets = new Set<string>();
  private readonly sessionWorkspaces = new Map<string, string>();
  private readonly baseTempDir: string;
  private onSessionTerminatedCallback?: (sessionId: string, reason: string) => void;

  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService,
    secretOverride?: string
  ) {
    const rawSecret = secretOverride || process.env.SESSION_SECRET || '';
    this.ticketKey = rawSecret
      ? crypto.createHash('sha256').update(`ticket:${rawSecret}`).digest()
      : crypto.randomBytes(32);

    this.baseTempDir = path.resolve(os.tmpdir(), 'rooh-browser-sessions');
    fs.mkdirSync(this.baseTempDir, { recursive: true });
  }

  setOnSessionTerminated(cb: (sessionId: string, reason: string) => void): void {
    this.onSessionTerminatedCallback = cb;
  }

  sweepExpiredSessions(): number {
    const nowIso = new Date().toISOString();
    const expiredRows = this.db
      .prepare(
        `SELECT id, user_id, container_reference
         FROM browser_sessions
         WHERE session_status IN ('provisioning', 'active') AND expires_at <= ?`
      )
      .all(nowIso) as Array<{ id: string; user_id: string; container_reference: string }>;

    for (const row of expiredRows) {
      this.db
        .prepare(
          `UPDATE browser_sessions
           SET session_status = 'expired', terminated_at = ?
           WHERE id = ?`
        )
        .run(nowIso, row.id);
      this.cleanupSessionWorkspace(row.id);
      this.audit.recordEvent({
        userId: row.user_id,
        eventType: 'session.expired',
        outcome: 'terminated',
        detail: `Session container ${row.container_reference} reached timeout and ephemeral storage was purged.`,
      });
      this.onSessionTerminatedCallback?.(row.id, 'Session expired');
    }

    return expiredRows.length;
  }

  private allocateSessionWorkspace(sessionId: string): string {
    const safeId = sessionId.replace(/[^a-zA-Z0-9_-]/g, '');
    const targetDir = path.resolve(this.baseTempDir, safeId);
    if (!targetDir.startsWith(this.baseTempDir + path.sep)) {
      throw new Error('Invalid session workspace path.');
    }
    fs.mkdirSync(targetDir, { recursive: true });
    this.sessionWorkspaces.set(sessionId, targetDir);
    return targetDir;
  }

  private cleanupSessionWorkspace(sessionId: string): void {
    const dir = this.sessionWorkspaces.get(sessionId);
    if (dir && dir.startsWith(this.baseTempDir + path.sep)) {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        // Ignore non-fatal tmp cleanup errors
      }
    }
    this.sessionWorkspaces.delete(sessionId);
  }

  async createSession(params: {
    user: UserAccount;
    device: DeviceRecord;
    routingMode: RoutingMode;
    ttlMinutes?: number;
    isGhost?: boolean;
    isCleanRoom?: boolean;
    isDecoy?: boolean;
    maskId?: string | null;
    worldId?: string | null;
    silencePolicy?: Partial<SilencePolicy>;
  }): Promise<BrowserSessionRecord> {
    this.sweepExpiredSessions();

    if (!['direct', 'privacy', 'normal'].includes(params.routingMode)) {
      throw new Error(`Invalid routing mode "${params.routingMode}". Tor browser mode has been removed.`);
    }

    if (params.user.accountStatus !== 'active') {
      throw new Error('Suspended accounts cannot create browser sessions.');
    }
    if (!params.device.approvedAt || params.device.revokedAt) {
      throw new Error('Device authorization missing or revoked.');
    }

    const activeCountRow = this.db
      .prepare(
        `SELECT COUNT(*) as cnt FROM browser_sessions
         WHERE user_id = ? AND session_status IN ('provisioning', 'active')`
      )
      .get(params.user.id) as { cnt: number };

    if (activeCountRow.cnt >= 3) {
      throw new Error('Maximum concurrent session quota (3) reached. Terminate an active session first.');
    }

    let torCircuitVerified = false;

    const isGhost = Boolean(params.isGhost);
    const isCleanRoom = Boolean(params.isCleanRoom);
    const isDecoy = Boolean(params.isDecoy);
    const maskId = params.maskId ? params.maskId.trim() : null;
    const worldId = params.worldId ? params.worldId.trim() : null;
    if (maskId && (isGhost || isCleanRoom || isDecoy)) {
      throw new Error('ROOH MASK profiles cannot be bound to Ghost, Clean Room, or Decoy ephemeral sessions.');
    }
    if (worldId && (isGhost || isCleanRoom || isDecoy)) {
      throw new Error('ROOH WORLDS profiles cannot be bound to Ghost, Clean Room, or Decoy ephemeral sessions.');
    }

    const silencePolicy: SilencePolicy =
      isDecoy || isCleanRoom
        ? {
            notifications: 'deny',
            popups: 'deny',
            geolocation: 'deny',
            camera: 'deny',
            microphone: 'deny',
            clipboard: 'restricted',
            downloads: 'deny',
          }
        : {
            ...DEFAULT_SILENCE_POLICY,
            ...(params.silencePolicy || {}),
          };

    const sessionId = `sess_${crypto.randomUUID()}`;
    const containerReference = `${isDecoy ? 'rooh-decoy' : 'rooh-fx'}-${crypto.randomBytes(4).toString('hex')}`;
    const ttlMinutes = isDecoy
      ? Math.min(Math.max(5, params.ttlMinutes || 15), 15)
      : isGhost
        ? Math.min(Math.max(5, params.ttlMinutes || 15), 30)
        : Math.min(Math.max(5, params.ttlMinutes || 45), 120);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60 * 1000).toISOString();
    const runtimeDriver = process.env.KASMVNC_ORCHESTRATOR_URL ? 'kasmvnc-docker' : 'gateway-sandbox';

    this.allocateSessionWorkspace(sessionId);

    this.db
      .prepare(
        `INSERT INTO browser_sessions (
           id, user_id, device_id, container_reference, routing_mode,
           session_status, runtime_driver, memory_limit_mb, cpu_quota,
           is_ghost, is_clean_room, is_decoy, mask_id, world_id, silence_policy_json,
           created_at, expires_at, terminated_at
         ) VALUES (?, ?, ?, ?, ?, 'active', ?, 2048, '2.0 vCPU', ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
      )
      .run(
        sessionId,
        params.user.id,
        params.device.id,
        containerReference,
        params.routingMode,
        runtimeDriver,
        isGhost ? 1 : 0,
        isCleanRoom ? 1 : 0,
        isDecoy ? 1 : 0,
        maskId,
        worldId,
        JSON.stringify(silencePolicy),
        now.toISOString(),
        expiresAt
      );

    const flags = [
      `${params.routingMode.toUpperCase()} route`,
      isDecoy ? 'DECOY' : null,
      isGhost ? 'GHOST' : null,
      isCleanRoom ? 'CLEAN-ROOM' : null,
      maskId ? `MASK:${maskId}` : null,
      worldId ? `WORLD:${worldId}` : null,
    ]
      .filter(Boolean)
      .join(' · ');

    this.audit.recordEvent({
      userId: params.user.id,
      eventType: isDecoy ? 'decoy.created' : 'session.created',
      outcome: 'success',
      detail: `Provisioned isolated runtime ${containerReference} (${flags}, ${ttlMinutes}m TTL).`,
    });

    return {
      id: sessionId,
      userId: params.user.id,
      deviceId: params.device.id,
      containerReference,
      routingMode: params.routingMode,
      sessionStatus: 'active',
      runtimeDriver,
      memoryLimitMb: 2048,
      cpuQuota: '2.0 vCPU',
      createdAt: now.toISOString(),
      expiresAt,
      terminatedAt: null,
      isGhost,
      isCleanRoom,
      isDecoy,
      maskId,
      worldId,
      silencePolicy,
    };
  }

  private mapRow(row: {
    id: string;
    user_id: string;
    device_id: string;
    container_reference: string;
    routing_mode: RoutingMode;
    session_status: BrowserSessionRecord['sessionStatus'];
    runtime_driver: BrowserSessionRecord['runtimeDriver'];
    memory_limit_mb: number;
    cpu_quota: string;
    is_ghost?: number;
    is_clean_room?: number;
    is_decoy?: number;
    mask_id?: string | null;
    world_id?: string | null;
    silence_policy_json?: string | null;
    created_at: string;
    expires_at: string;
    terminated_at: string | null;
  }): BrowserSessionRecord {
    let silencePolicy = DEFAULT_SILENCE_POLICY;
    if (row.silence_policy_json) {
      try {
        silencePolicy = { ...DEFAULT_SILENCE_POLICY, ...(JSON.parse(row.silence_policy_json) as Partial<SilencePolicy>) };
      } catch {
        silencePolicy = DEFAULT_SILENCE_POLICY;
      }
    }
    return {
      id: row.id,
      userId: row.user_id,
      deviceId: row.device_id,
      containerReference: row.container_reference,
      routingMode: row.routing_mode,
      sessionStatus: row.session_status,
      runtimeDriver: row.runtime_driver,
      memoryLimitMb: row.memory_limit_mb,
      cpuQuota: row.cpu_quota,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      terminatedAt: row.terminated_at,
      isGhost: Boolean(row.is_ghost),
      isCleanRoom: Boolean(row.is_clean_room),
      isDecoy: Boolean(row.is_decoy),
      maskId: row.mask_id ?? null,
      worldId: row.world_id ?? null,
      silencePolicy,
    };
  }

  getSessionsForUser(userId: string): BrowserSessionRecord[] {
    this.sweepExpiredSessions();
    const rows = this.db
      .prepare(
        `SELECT id, user_id, device_id, container_reference, routing_mode, session_status,
                runtime_driver, memory_limit_mb, cpu_quota,
                is_ghost, is_clean_room, is_decoy, mask_id, world_id, silence_policy_json,
                created_at, expires_at, terminated_at
         FROM browser_sessions
         WHERE user_id = ?
         ORDER BY created_at DESC
         LIMIT 25`
      )
      .all(userId) as Array<Parameters<SessionManager['mapRow']>[0]>;

    return rows.map((r) => this.mapRow(r));
  }

  getCurrentActiveSession(userId: string): BrowserSessionRecord | null {
    this.sweepExpiredSessions();
    const row = this.db
      .prepare(
        `SELECT id, user_id, device_id, container_reference, routing_mode, session_status,
                runtime_driver, memory_limit_mb, cpu_quota,
                is_ghost, is_clean_room, is_decoy, mask_id, world_id, silence_policy_json,
                created_at, expires_at, terminated_at
         FROM browser_sessions
         WHERE user_id = ? AND session_status = 'active'
         ORDER BY created_at DESC
         LIMIT 1`
      )
      .get(userId) as Parameters<SessionManager['mapRow']>[0] | undefined;

    return row ? this.mapRow(row) : null;
  }

  getOwnedSession(sessionId: string, userId: string): BrowserSessionRecord | null {
    this.sweepExpiredSessions();
    const row = this.db
      .prepare(
        `SELECT id, user_id, device_id, container_reference, routing_mode, session_status,
                runtime_driver, memory_limit_mb, cpu_quota,
                is_ghost, is_clean_room, is_decoy, mask_id, world_id, silence_policy_json,
                created_at, expires_at, terminated_at
         FROM browser_sessions
         WHERE id = ? AND user_id = ?`
      )
      .get(sessionId, userId) as Parameters<SessionManager['mapRow']>[0] | undefined;

    return row ? this.mapRow(row) : null;
  }

  updateSessionSilencePolicy(
    sessionId: string,
    userId: string,
    partial: Partial<SilencePolicy>
  ): SilencePolicy | null {
    const owned = this.getOwnedSession(sessionId, userId);
    if (!owned || owned.sessionStatus !== 'active') return null;

    if (owned.isDecoy || owned.isCleanRoom) {
      const locked: SilencePolicy = {
        notifications: 'deny',
        popups: 'deny',
        geolocation: 'deny',
        camera: 'deny',
        microphone: 'deny',
        clipboard: 'restricted',
        downloads: 'deny',
      };
      this.db
        .prepare('UPDATE browser_sessions SET silence_policy_json = ? WHERE id = ? AND user_id = ?')
        .run(JSON.stringify(locked), sessionId, userId);
      return locked;
    }

    const next: SilencePolicy = {
      ...(owned.silencePolicy || DEFAULT_SILENCE_POLICY),
      ...(partial.notifications ? { notifications: partial.notifications } : {}),
      ...(partial.popups ? { popups: partial.popups } : {}),
      ...(partial.downloads ? { downloads: partial.downloads } : {}),
      ...(partial.geolocation ? { geolocation: partial.geolocation } : {}),
      ...(partial.camera ? { camera: partial.camera } : {}),
      ...(partial.microphone ? { microphone: partial.microphone } : {}),
      ...(partial.clipboard ? { clipboard: partial.clipboard } : {}),
    };
    this.db
      .prepare('UPDATE browser_sessions SET silence_policy_json = ? WHERE id = ? AND user_id = ?')
      .run(JSON.stringify(next), sessionId, userId);
    return next;
  }

  createConnectTicket(sessionId: string, userId: string): ConnectTicket {
    const session = this.getOwnedSession(sessionId, userId);
    if (!session) {
      throw new Error('FORBIDDEN: Session does not exist or is outside caller ownership.');
    }
    if (session.sessionStatus !== 'active') {
      throw new Error(`Session is ${session.sessionStatus} and cannot accept new streaming tickets.`);
    }

    const exp = Date.now() + 30 * 1000; // 30-second short-lived single-use connection ticket
    const payload: VerifiedTicket = {
      jti: crypto.randomUUID(),
      sessionId: session.id,
      userId: session.userId,
      deviceId: session.deviceId,
      exp,
    };

    const encoded = toBase64Url(Buffer.from(JSON.stringify(payload), 'utf8'));
    const sig = toBase64Url(
      crypto.createHmac('sha256', this.ticketKey).update(encoded).digest()
    );
    const ticket = `${encoded}.${sig}`;

    this.audit.recordEvent({
      userId,
      eventType: 'session.ticket_issued',
      outcome: 'success',
      detail: `Short-lived single-use streaming ticket issued for ${session.containerReference}.`,
    });

    return {
      ticket,
      sessionId: session.id,
      userId: session.userId,
      expiresAt: new Date(exp).toISOString(),
      wsPath: `/ws/v1/session?ticket=${encodeURIComponent(ticket)}`,
    };
  }

  consumeConnectTicket(ticket: string): BrowserSessionRecord | null {
    const parts = ticket.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;

    const expectedSig = toBase64Url(
      crypto.createHmac('sha256', this.ticketKey).update(encoded).digest()
    );
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    let payload: VerifiedTicket;
    try {
      payload = JSON.parse(fromBase64Url(encoded).toString('utf8')) as VerifiedTicket;
    } catch {
      return null;
    }

    if (!payload.jti || !payload.sessionId || !payload.userId || payload.exp < Date.now()) {
      return null;
    }

    // Strict replay prevention: single-use JTI
    if (this.consumedTickets.has(payload.jti)) {
      return null;
    }
    this.consumedTickets.add(payload.jti);

    const session = this.getOwnedSession(payload.sessionId, payload.userId);
    if (!session || session.sessionStatus !== 'active') {
      return null;
    }

    // Also verify bound device wasn't revoked
    const devRow = this.db
      .prepare('SELECT revoked_at FROM devices WHERE id = ? AND user_id = ?')
      .get(session.deviceId, session.userId) as { revoked_at: string | null } | undefined;

    if (!devRow || devRow.revoked_at) {
      return null;
    }

    return session;
  }

  terminateSession(sessionId: string, userId: string, reason = 'Terminated by user'): BrowserSessionRecord | null {
    const session = this.getOwnedSession(sessionId, userId);
    if (!session) return null;

    if (session.sessionStatus === 'active' || session.sessionStatus === 'provisioning') {
      const now = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE browser_sessions
           SET session_status = 'terminated', terminated_at = ?
           WHERE id = ? AND user_id = ?`
        )
        .run(now, sessionId, userId);

      this.cleanupSessionWorkspace(sessionId);
      this.audit.recordEvent({
        userId,
        eventType: 'session.terminated',
        outcome: 'terminated',
        detail: `${session.containerReference} destroyed (${reason}). Ephemeral profile purged.`,
      });

      this.onSessionTerminatedCallback?.(sessionId, reason);
      return {
        ...session,
        sessionStatus: 'terminated',
        terminatedAt: now,
        torCircuitVerified: false,
      };
    }

    return session;
  }

  terminateSessionsForDevice(userId: string, deviceId: string): number {
    const rows = this.db
      .prepare(
        `SELECT id FROM browser_sessions
         WHERE user_id = ? AND device_id = ? AND session_status IN ('provisioning', 'active')`
      )
      .all(userId, deviceId) as Array<{ id: string }>;

    let count = 0;
    for (const row of rows) {
      if (this.terminateSession(row.id, userId, 'Bound device revoked')) {
        count += 1;
      }
    }
    return count;
  }

  terminateAllUserSessions(userId: string, reason = 'ROOH PANIC emergency termination'): number {
    const rows = this.db
      .prepare(
        `SELECT id FROM browser_sessions
         WHERE user_id = ? AND session_status IN ('provisioning', 'active')`
      )
      .all(userId) as Array<{ id: string }>;

    let count = 0;
    for (const row of rows) {
      if (this.terminateSession(row.id, userId, reason)) {
        count += 1;
      }
    }
    return count;
  }
}
