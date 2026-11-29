import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AtlasReport,
  CompareDiffResult,
  RemotePageContent,
  SignalMonitor,
} from '../../shared/types/index.ts';
import {
  isPrivateOrReservedIp,
  validateDestinationUrl,
} from '../../shared/validation/networkPolicy.ts';
import type { AuditService } from '../audit/auditService.ts';

export async function assertPublicAtlasTarget(rawUrl: string): Promise<{ normalizedUrl: string; hostname: string }> {
  const verdict = validateDestinationUrl(rawUrl, 'normal');
  if (!verdict.allowed || verdict.isInternalRoute) {
    throw new Error(verdict.reason || 'Only public HTTP/HTTPS domains can be explored.');
  }

  let addresses: Array<{ address: string }>;
  try {
    addresses = await dns.lookup(verdict.hostname, { all: true });
  } catch {
    throw new Error(`DNS lookup failed for public domain "${verdict.hostname}".`);
  }

  if (!addresses.length) {
    throw new Error(`No public DNS records returned for "${verdict.hostname}".`);
  }

  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new Error(
        `SSRF protection blocked inspection: "${verdict.hostname}" resolved to private/reserved address space.`
      );
    }
  }

  return { normalizedUrl: verdict.normalizedUrl, hostname: verdict.hostname };
}

async function inspectTlsCertificate(hostname: string): Promise<AtlasReport['tls']> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() || 'TLS';
          if (!cert || !cert.subject) {
            socket.destroy();
            resolve(null);
            return;
          }
          const sanList = typeof cert.subjectaltname === 'string'
            ? cert.subjectaltname.split(',').filter(Boolean).length
            : 0;
          resolve({
            issuer: String(cert.issuer?.O || cert.issuer?.CN || 'Unknown CA'),
            subject: String(cert.subject?.CN || hostname),
            validFrom: String(cert.valid_from || ''),
            validTo: String(cert.valid_to || ''),
            protocol,
            sha256Fingerprint: String(cert.fingerprint256 || ''),
            sanCount: sanList,
          });
        } catch {
          resolve(null);
        } finally {
          socket.destroy();
        }
      }
    );

    socket.setTimeout(3500, () => {
      socket.destroy();
      resolve(null);
    });
    socket.on('error', () => {
      socket.destroy();
      resolve(null);
    });
  });
}

function extractOutboundDomains(html: string, baseUrl: string, selfHost: string): string[] {
  const out = new Set<string>();
  const hrefRe = /href=["']([^"']+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = hrefRe.exec(html)) !== null && out.size < 25) {
    try {
      const resolved = new URL(m[1], baseUrl);
      const host = resolved.hostname.toLowerCase();
      if (
        (resolved.protocol === 'https:' || resolved.protocol === 'http:') &&
        host !== selfHost &&
        !isPrivateOrReservedIp(host) &&
        !host.endsWith('.local') &&
        !host.endsWith('.internal')
      ) {
        out.add(host);
      }
    } catch {
      // Ignore malformed links
    }
  }
  return Array.from(out);
}

export async function inspectPublicDomainAtlas(params: {
  url: string;
  userId?: string;
  audit?: AuditService;
}): Promise<AtlasReport> {
  const { normalizedUrl, hostname } = await assertPublicAtlasTarget(params.url);

  const [aRes, aaaaRes, mxRes, txtRes, nsRes, tlsInfo] = await Promise.all([
    dns.resolve4(hostname).catch(() => [] as string[]),
    dns.resolve6(hostname).catch(() => [] as string[]),
    dns.resolveMx(hostname).catch(() => []),
    dns.resolveTxt(hostname).catch(() => []),
    dns.resolveNs(hostname).catch(() => [] as string[]),
    normalizedUrl.startsWith('https://') ? inspectTlsCertificate(hostname) : Promise.resolve(null),
  ]);

  let httpStatus = 0;
  const securityHeaders: Record<string, string> = {};
  let outboundDomains: string[] = [];

  try {
    const res = await fetch(normalizedUrl, {
      redirect: 'manual',
      signal: AbortSignal.timeout(5500),
      headers: {
        'User-Agent': 'ROOH-Atlas-Public-Inspector/2.0',
        Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
      },
    });
    httpStatus = res.status;
    for (const key of [
      'strict-transport-security',
      'content-security-policy',
      'x-frame-options',
      'referrer-policy',
      'permissions-policy',
      'x-content-type-options',
    ]) {
      const v = res.headers.get(key);
      if (v) securityHeaders[key] = v.slice(0, 180);
    }
    const ctype = (res.headers.get('content-type') || '').toLowerCase();
    if (ctype.includes('html')) {
      const body = (await res.text()).slice(0, 200_000);
      outboundDomains = extractOutboundDomains(body, normalizedUrl, hostname);
    }
  } catch {
    httpStatus = 0;
  }

  if (params.audit && params.userId) {
    params.audit.recordEvent({
      userId: params.userId,
      eventType: 'atlas.inspected',
      outcome: 'success',
      detail: `ROOH ATLAS inspected public domain metadata (HTTP ${httpStatus || 'N/A'}).`,
    });
  }

  return {
    domain: hostname,
    normalizedUrl,
    dnsRecords: {
      a: aRes.filter((ip) => !isPrivateOrReservedIp(ip)).slice(0, 8),
      aaaa: aaaaRes.filter((ip) => !isPrivateOrReservedIp(ip)).slice(0, 8),
      mx: mxRes.map((m) => `${m.exchange} (prio ${m.priority})`).slice(0, 6),
      txt: txtRes.map((chunks) => chunks.join('').slice(0, 140)).slice(0, 6),
      ns: nsRes.slice(0, 6),
    },
    tls: tlsInfo,
    httpStatus,
    securityHeaders,
    outboundDomains,
    inspectedAt: new Date().toISOString(),
  };
}

export class RoohSignalService {
  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService
  ) {}

  async createMonitor(params: {
    userId: string;
    url: string;
    label?: string;
  }): Promise<SignalMonitor> {
    const { normalizedUrl, hostname } = await assertPublicAtlasTarget(params.url);
    const id = `sig_${crypto.randomBytes(6).toString('hex')}`;
    const label = (params.label || hostname).trim().slice(0, 80);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO signal_monitors (
           id, user_id, url, label, last_status_code, last_latency_ms,
           last_content_hash, last_tls_fingerprint, change_detected, change_summary,
           last_checked_at, created_at
         ) VALUES (?, ?, ?, ?, NULL, NULL, '', '', 0, 'Not checked yet', NULL, ?)`
      )
      .run(id, params.userId, normalizedUrl, label, now);

    return {
      id,
      userId: params.userId,
      url: normalizedUrl,
      label,
      lastStatusCode: null,
      lastLatencyMs: null,
      lastContentHash: '',
      lastTlsFingerprint: '',
      changeDetected: false,
      changeSummary: 'Not checked yet',
      lastCheckedAt: null,
      createdAt: now,
    };
  }

  listMonitors(userId: string): SignalMonitor[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, url, label, last_status_code, last_latency_ms,
                last_content_hash, last_tls_fingerprint, change_detected, change_summary,
                last_checked_at, created_at
         FROM signal_monitors WHERE user_id = ? ORDER BY created_at DESC LIMIT 30`
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      url: string;
      label: string;
      last_status_code: number | null;
      last_latency_ms: number | null;
      last_content_hash: string;
      last_tls_fingerprint: string;
      change_detected: number;
      change_summary: string;
      last_checked_at: string | null;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      url: r.url,
      label: r.label,
      lastStatusCode: r.last_status_code,
      lastLatencyMs: r.last_latency_ms,
      lastContentHash: r.last_content_hash,
      lastTlsFingerprint: r.last_tls_fingerprint,
      changeDetected: Boolean(r.change_detected),
      changeSummary: r.change_summary,
      lastCheckedAt: r.last_checked_at,
      createdAt: r.created_at,
    }));
  }

  async checkMonitor(userId: string, monitorId: string): Promise<SignalMonitor | null> {
    const existing = this.db
      .prepare('SELECT * FROM signal_monitors WHERE id = ? AND user_id = ?')
      .get(monitorId, userId) as
      | {
          id: string;
          user_id: string;
          url: string;
          label: string;
          last_status_code: number | null;
          last_content_hash: string;
          last_tls_fingerprint: string;
          last_checked_at: string | null;
          created_at: string;
        }
      | undefined;

    if (!existing) return null;

    const { normalizedUrl, hostname } = await assertPublicAtlasTarget(existing.url);
    const start = Date.now();
    let statusCode = 0;
    let contentHash = existing.last_content_hash;
    let tlsFingerprint = existing.last_tls_fingerprint;

    try {
      const [res, tlsInfo] = await Promise.all([
        fetch(normalizedUrl, {
          redirect: 'manual',
          signal: AbortSignal.timeout(6000),
          headers: { 'User-Agent': 'ROOH-Signal-Monitor/2.0' },
        }),
        normalizedUrl.startsWith('https://') ? inspectTlsCertificate(hostname) : Promise.resolve(null),
      ]);
      statusCode = res.status;
      const rawText = (await res.text()).slice(0, 250_000).replace(/\s+/g, ' ').trim();
      contentHash = crypto.createHash('sha256').update(rawText).digest('hex');
      if (tlsInfo?.sha256Fingerprint) {
        tlsFingerprint = tlsInfo.sha256Fingerprint;
      }
    } catch {
      statusCode = 0;
    }

    const latencyMs = Date.now() - start;
    const now = new Date().toISOString();
    const reasons: string[] = [];

    if (existing.last_content_hash && existing.last_content_hash !== contentHash) {
      reasons.push('Content hash changed');
    }
    if (existing.last_tls_fingerprint && tlsFingerprint && existing.last_tls_fingerprint !== tlsFingerprint) {
      reasons.push('TLS certificate fingerprint changed');
    }
    if (existing.last_status_code !== null && existing.last_status_code !== statusCode) {
      reasons.push(`Status changed (${existing.last_status_code} -> ${statusCode})`);
    }

    const changeDetected = reasons.length > 0;
    const changeSummary = changeDetected
      ? reasons.join(' · ')
      : existing.last_checked_at || existing.last_content_hash
        ? `Stable (HTTP ${statusCode || 'Timeout'}, ${latencyMs} ms)`
        : `Baseline captured (HTTP ${statusCode || 'Timeout'}, ${latencyMs} ms)`;

    this.db
      .prepare(
        `UPDATE signal_monitors
         SET last_status_code = ?, last_latency_ms = ?, last_content_hash = ?,
             last_tls_fingerprint = ?, change_detected = ?, change_summary = ?, last_checked_at = ?
         WHERE id = ? AND user_id = ?`
      )
      .run(
        statusCode,
        latencyMs,
        contentHash,
        tlsFingerprint,
        changeDetected ? 1 : 0,
        changeSummary,
        now,
        monitorId,
        userId
      );

    this.audit.recordEvent({
      userId,
      eventType: 'signal.checked',
      outcome: 'success',
      detail: `ROOH SIGNAL checked "${existing.label}" (HTTP ${statusCode}, ${changeDetected ? 'CHANGE DETECTED' : 'stable'}).`,
    });

    return {
      id: existing.id,
      userId: existing.user_id,
      url: existing.url,
      label: existing.label,
      lastStatusCode: statusCode,
      lastLatencyMs: latencyMs,
      lastContentHash: contentHash,
      lastTlsFingerprint: tlsFingerprint,
      changeDetected,
      changeSummary,
      lastCheckedAt: now,
      createdAt: existing.created_at,
    };
  }

  deleteMonitor(userId: string, monitorId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM signal_monitors WHERE id = ? AND user_id = ?')
      .run(monitorId, userId);
    return Number(res.changes || 0) > 0;
  }
}

export function comparePageSnapshots(params: {
  leftLabel: string;
  rightLabel: string;
  left: Pick<RemotePageContent, 'url' | 'finalUrl' | 'title' | 'summary' | 'paragraphs' | 'links'>;
  right: Pick<RemotePageContent, 'url' | 'finalUrl' | 'title' | 'summary' | 'paragraphs' | 'links'>;
}): CompareDiffResult {
  const leftParas = params.left.paragraphs.map((p) => p.trim()).filter(Boolean);
  const rightParas = params.right.paragraphs.map((p) => p.trim()).filter(Boolean);
  const leftSet = new Set(leftParas);
  const rightSet = new Set(rightParas);

  const addedParagraphs = rightParas.filter((p) => !leftSet.has(p)).slice(0, 20);
  const removedParagraphs = leftParas.filter((p) => !rightSet.has(p)).slice(0, 20);
  const unchangedCount = leftParas.filter((p) => rightSet.has(p)).length;

  const leftLinkUrls = new Set(params.left.links.map((l) => l.href));
  const rightLinkUrls = new Set(params.right.links.map((l) => l.href));
  const addedLinks = Array.from(rightLinkUrls).filter((u) => !leftLinkUrls.has(u)).slice(0, 20);
  const removedLinks = Array.from(leftLinkUrls).filter((u) => !rightLinkUrls.has(u)).slice(0, 20);

  const totalUnique = new Set([...leftParas, ...rightParas]).size;
  const similarityPercent =
    totalUnique === 0 ? 100 : Math.round((unchangedCount / totalUnique) * 100);

  return {
    leftLabel: params.leftLabel,
    rightLabel: params.rightLabel,
    leftUrl: params.left.finalUrl || params.left.url,
    rightUrl: params.right.finalUrl || params.right.url,
    leftTitle: params.left.title,
    rightTitle: params.right.title,
    titleChanged: params.left.title !== params.right.title,
    summaryChanged: params.left.summary !== params.right.summary,
    addedParagraphs,
    removedParagraphs,
    unchangedCount,
    addedLinks,
    removedLinks,
    similarityPercent,
    comparedAt: new Date().toISOString(),
  };
}
