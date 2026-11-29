import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { SecurityEventRecord } from '../../shared/types/index.ts';

export class AuditService {
  constructor(private readonly db: DatabaseSync) {}

  recordEvent(params: {
    userId: string;
    eventType: SecurityEventRecord['eventType'];
    outcome: SecurityEventRecord['outcome'];
    detail: string;
  }): SecurityEventRecord {
    const record: SecurityEventRecord = {
      id: `evt_${crypto.randomUUID()}`,
      userId: params.userId,
      eventType: params.eventType,
      timestamp: new Date().toISOString(),
      outcome: params.outcome,
      detail: params.detail.slice(0, 240),
    };

    this.db
      .prepare(
        `INSERT INTO security_events (id, user_id, event_type, timestamp, outcome, detail)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.id,
        record.userId,
        record.eventType,
        record.timestamp,
        record.outcome,
        record.detail
      );

    return record;
  }

  getEventsForUser(userId: string, limit: number = 50): SecurityEventRecord[] {
    const safeLimit = Math.min(Math.max(1, Math.floor(limit)), 100);
    const rows = this.db
      .prepare(
        `SELECT id, user_id, event_type, timestamp, outcome, detail
         FROM security_events
         WHERE user_id = ?
         ORDER BY timestamp DESC
         LIMIT ?`
      )
      .all(userId, safeLimit) as Array<{
      id: string;
      user_id: string;
      event_type: SecurityEventRecord['eventType'];
      timestamp: string;
      outcome: SecurityEventRecord['outcome'];
      detail: string;
    }>;

    return rows.map((row) => ({
      id: row.id,
      userId: row.user_id,
      eventType: row.event_type,
      timestamp: row.timestamp,
      outcome: row.outcome,
      detail: row.detail,
    }));
  }
}
