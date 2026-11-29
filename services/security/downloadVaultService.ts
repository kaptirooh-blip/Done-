import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { DownloadQuarantineRecord } from '../../shared/types/index.ts';
import { MAX_TRANSFER_BYTES, sanitizeTransferFilename } from '../../shared/validation/transferPolicy.ts';
import type { AuditService } from '../audit/auditService.ts';
import { inspectDownloadBuffer } from './privacyThreatAnalyzer.ts';

export class DownloadVaultService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService
  ) {}

  quarantineDownload(params: {
    userId: string;
    sessionId: string;
    filename: string;
    declaredMime: string;
    sizeBytes?: number;
    sampleBytesBase64?: string;
  }): DownloadQuarantineRecord {
    const cleanName = sanitizeTransferFilename(params.filename);
    const bytes = params.sampleBytesBase64
      ? new Uint8Array(Buffer.from(params.sampleBytesBase64, 'base64'))
      : new Uint8Array(0);
    const sizeBytes = Number.isFinite(params.sizeBytes) && (params.sizeBytes || 0) > 0
      ? Number(params.sizeBytes)
      : bytes.byteLength;

    const inspection = inspectDownloadBuffer({
      filename: cleanName,
      declaredMime: params.declaredMime,
      bytes,
    });

    const reasons = [...inspection.riskReasons];
    let riskLevel = inspection.riskLevel;

    if (!Number.isFinite(sizeBytes) || sizeBytes <= 0 || sizeBytes > MAX_TRANSFER_BYTES) {
      riskLevel = 'malicious';
      reasons.push(`File size (${sizeBytes} B) exceeds 25 MB gateway quarantine bound.`);
    }

    const status: DownloadQuarantineRecord['status'] =
      riskLevel === 'malicious' ? 'rejected' : 'quarantined';
    const id = `dq_${crypto.randomUUID()}`;
    const now = new Date().toISOString();
    const resolvedAt = status === 'rejected' ? now : null;

    this.db
      .prepare(
        `INSERT INTO quarantined_downloads (
           id, user_id, session_id, filename, declared_mime, detected_mime,
           size_bytes, sha256, risk_level, risk_reasons_json, status, created_at, resolved_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.userId,
        params.sessionId,
        cleanName,
        params.declaredMime || 'application/octet-stream',
        inspection.detectedMime,
        sizeBytes,
        inspection.sha256,
        riskLevel,
        JSON.stringify(reasons),
        status,
        now,
        resolvedAt
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: status === 'rejected' ? 'transfer.blocked' : 'transfer.quarantined',
      outcome: status === 'rejected' ? 'denied' : 'success',
      detail:
        status === 'rejected'
          ? `Download Vault blocked "${cleanName}" (${riskLevel}): ${reasons[0] || 'policy violation'}`
          : `Download "${cleanName}" placed in Quarantine Vault (SHA-256 ${inspection.sha256.slice(0, 12)}).`,
    });

    return {
      id,
      userId: params.userId,
      sessionId: params.sessionId,
      filename: cleanName,
      declaredMime: params.declaredMime || 'application/octet-stream',
      detectedMime: inspection.detectedMime,
      sizeBytes,
      sha256: inspection.sha256,
      riskLevel,
      riskReasons: reasons,
      status,
      createdAt: now,
      resolvedAt,
    };
  }

  listForUser(userId: string): DownloadQuarantineRecord[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, session_id, filename, declared_mime, detected_mime, size_bytes,
                sha256, risk_level, risk_reasons_json, status, created_at, resolved_at
         FROM quarantined_downloads
         WHERE user_id = ?
         ORDER BY created_at DESC
         LIMIT 50`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      session_id: string;
      filename: string;
      declared_mime: string;
      detected_mime: string;
      size_bytes: number;
      sha256: string;
      risk_level: DownloadQuarantineRecord['riskLevel'];
      risk_reasons_json: string;
      status: DownloadQuarantineRecord['status'];
      created_at: string;
      resolved_at: string | null;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      sessionId: r.session_id,
      filename: r.filename,
      declaredMime: r.declared_mime,
      detectedMime: r.detected_mime,
      sizeBytes: r.size_bytes,
      sha256: r.sha256,
      riskLevel: r.risk_level,
      riskReasons: JSON.parse(r.risk_reasons_json || '[]') as string[],
      status: r.status,
      createdAt: r.created_at,
      resolvedAt: r.resolved_at,
    }));
  }

  resolveItem(
    userId: string,
    itemId: string,
    action: 'approve' | 'reject' | 'purge'
  ): DownloadQuarantineRecord | null {
    const existing = this.db
      .prepare(
        `SELECT id, user_id, session_id, filename, declared_mime, detected_mime, size_bytes,
                sha256, risk_level, risk_reasons_json, status, created_at, resolved_at
         FROM quarantined_downloads
         WHERE id = ? AND user_id = ?`
      )
      .get(itemId, userId) as
      | {
          id: string;
          user_id: string;
          session_id: string;
          filename: string;
          declared_mime: string;
          detected_mime: string;
          size_bytes: number;
          sha256: string;
          risk_level: DownloadQuarantineRecord['riskLevel'];
          risk_reasons_json: string;
          status: DownloadQuarantineRecord['status'];
          created_at: string;
          resolved_at: string | null;
        }
      | undefined;

    if (!existing) return null;

    if (action === 'approve' && existing.risk_level === 'malicious') {
      throw new Error('Malicious items identified by Download Vault cannot be released.');
    }

    const nextStatus: DownloadQuarantineRecord['status'] =
      action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'purged';
    const now = new Date().toISOString();

    if (action === 'purge') {
      this.db.prepare('DELETE FROM quarantined_downloads WHERE id = ? AND user_id = ?').run(itemId, userId);
    } else {
      this.db
        .prepare('UPDATE quarantined_downloads SET status = ?, resolved_at = ? WHERE id = ? AND user_id = ?')
        .run(nextStatus, now, itemId, userId);
    }

    this.audit.recordEvent({
      userId,
      eventType: 'transfer.quarantine_resolved',
      outcome: nextStatus === 'approved' ? 'success' : 'terminated',
      detail: `Quarantined file "${existing.filename}" marked ${nextStatus}.`,
    });

    return {
      id: existing.id,
      userId: existing.user_id,
      sessionId: existing.session_id,
      filename: existing.filename,
      declaredMime: existing.declared_mime,
      detectedMime: existing.detected_mime,
      sizeBytes: existing.size_bytes,
      sha256: existing.sha256,
      riskLevel: existing.risk_level,
      riskReasons: JSON.parse(existing.risk_reasons_json || '[]') as string[],
      status: nextStatus,
      createdAt: existing.created_at,
      resolvedAt: now,
    };
  }

  purgeAllForUser(userId: string): number {
    const res = this.db.prepare('DELETE FROM quarantined_downloads WHERE user_id = ?').run(userId);
    return Number(res.changes || 0);
  }
}
