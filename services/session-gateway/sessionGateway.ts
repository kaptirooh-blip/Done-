import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type http from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import type {
  BrowserSessionRecord,
  RemoteLink,
  RemotePageContent,
  RemoteTab,
  RemoteViewportState,
  SearchCategory,
  SilencePolicy,
} from '../../shared/types/index.ts';
import {
  isPrivateOrReservedIp,
  validateDestinationUrl,
} from '../../shared/validation/networkPolicy.ts';
import { validateTransferPolicy } from '../../shared/validation/transferPolicy.ts';
import type { AuditService } from '../audit/auditService.ts';
import type { SearchService } from '../search/searchService.ts';
import type { SessionManager } from '../session-manager/sessionManager.ts';
import type { DownloadVaultService } from '../security/downloadVaultService.ts';
import {
  analyzePrivacyLens,
  analyzeThreatRadar,
  sanitizePrivacyUrl,
} from '../security/privacyThreatAnalyzer.ts';
import type { V2ContinuityService } from '../continuity/v2ContinuityService.ts';
import type { V2UltimateService } from '../continuity/v2UltimateService.ts';
import {
  BROWSER_USER_AGENT,
  buildMediaProxyPath,
  buildYouTubeEmbedUrl,
  deriveKnownEmbedUrl,
  extractEmbeddedMediaFromHtml,
  extractYouTubeVideoId,
} from '../media/mediaResolver.ts';

export interface ClientCommand {
  type:
    | 'navigate'
    | 'search'
    | 'newTab'
    | 'closeTab'
    | 'switchTab'
    | 'back'
    | 'forward'
    | 'reload'
    | 'keyInput'
    | 'pointerInput'
    | 'requestDownload'
    | 'uploadFile'
    | 'updateSilencePolicy'
    | 'restoreSnapshot'
    | 'ping';
  tabId?: string;
  url?: string;
  query?: string;
  category?: SearchCategory;
  key?: string;
  x?: number;
  y?: number;
  filename?: string;
  mimeType?: string;
  sizeBytes?: number;
  silencePolicy?: Partial<SilencePolicy>;
  snapshotId?: string;
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function stripTags(html: string): string {
  return decodeHtmlEntities(html.replace(/<[^>]+>/g, ' '));
}

function extractReadablePage(
  html: string,
  finalUrl: string,
  statusCode: number,
  contentType: string,
  opts?: { isCleanRoom?: boolean; silencePolicy?: SilencePolicy }
): RemotePageContent {
  const scriptMatches = html.match(/<(script|iframe|noscript)\b/gi);
  const shieldsBlockedCount = scriptMatches ? scriptMatches.length : 0;

  let silencedPermissionsCount = 0;
  if (!opts?.silencePolicy || opts.silencePolicy.notifications === 'deny') {
    silencedPermissionsCount += (html.match(/Notification\.requestPermission/gi) || []).length;
  }
  if (!opts?.silencePolicy || opts.silencePolicy.popups === 'deny') {
    silencedPermissionsCount += (html.match(/window\.open\s*\(/gi) || []).length;
  }
  silencedPermissionsCount += (html.match(/navigator\.geolocation|getUserMedia/gi) || []).length;

  let sanitized = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<iframe[\s\S]*?<\/iframe>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ');

  if (opts?.isCleanRoom) {
    sanitized = sanitized
      .replace(/<form[\s\S]*?<\/form>/gi, ' ')
      .replace(/<input\b[^>]*>/gi, ' ');
  }
  const withoutScripts = sanitized;

  const titleMatch = withoutScripts.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? stripTags(titleMatch[1]).slice(0, 120) : new URL(finalUrl).hostname;

  const metaDescMatch =
    withoutScripts.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
    withoutScripts.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i);
  const summary = metaDescMatch ? decodeHtmlEntities(metaDescMatch[1]).slice(0, 260) : '';

  const headings: Array<{ level: number; text: string }> = [];
  const headingRe = /<h([1-3])[^>]*>([\s\S]*?)<\/h\1>/gi;
  let hMatch: RegExpExecArray | null;
  while ((hMatch = headingRe.exec(withoutScripts)) !== null && headings.length < 10) {
    const text = stripTags(hMatch[2]);
    if (text.length > 1) {
      headings.push({ level: Number(hMatch[1]), text: text.slice(0, 160) });
    }
  }

  const paragraphs: string[] = [];
  const pRe = /<(p|li|blockquote)[^>]*>([\s\S]*?)<\/\1>/gi;
  let pMatch: RegExpExecArray | null;
  while ((pMatch = pRe.exec(withoutScripts)) !== null && paragraphs.length < 14) {
    const text = stripTags(pMatch[2]);
    if (text.length >= 20) {
      paragraphs.push(text.slice(0, 420));
    }
  }

  if (paragraphs.length === 0) {
    const bodyText = stripTags(withoutScripts).slice(0, 900);
    if (bodyText) paragraphs.push(bodyText);
  }

  const links: RemoteLink[] = [];
  const linkRe = /<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let lMatch: RegExpExecArray | null;
  const seenHref = new Set<string>();
  while ((lMatch = linkRe.exec(withoutScripts)) !== null && links.length < 16) {
    const rawHref = decodeHtmlEntities(lMatch[1]);
    const label = stripTags(lMatch[2]).slice(0, 80);
    if (!label || rawHref.startsWith('#') || rawHref.startsWith('javascript:')) continue;
    try {
      const resolved = new URL(rawHref, finalUrl).toString();
      if ((resolved.startsWith('https://') || resolved.startsWith('http://')) && !seenHref.has(resolved)) {
        seenHref.add(resolved);
        links.push({
          id: `lnk_${links.length + 1}`,
          text: label,
          href: resolved,
        });
      }
    } catch {
      // Ignore invalid relative links
    }
  }

  return {
    title,
    url: finalUrl,
    finalUrl,
    statusCode,
    contentType,
    summary,
    headings,
    paragraphs,
    links,
    loadedAt: new Date().toISOString(),
    shieldsBlockedCount,
    silencedPermissionsCount,
    cleanRoomApplied: Boolean(opts?.isCleanRoom),
  };
}

function parseWikipediaApiResponse(
  data: {
    query?: {
      pages?: Record<
        string,
        {
          title?: string;
          fullurl?: string;
          extract?: string;
          missing?: string;
          extlinks?: Array<{ '*': string }>;
        }
      >;
    };
  },
  fallbackUrl: string,
  hostname: string
): RemotePageContent | null {
  const pages = data.query?.pages;
  if (!pages) return null;
  const pageObj = Object.values(pages)[0];
  if (!pageObj || pageObj.missing !== undefined || !pageObj.extract) return null;

  const title = pageObj.title || new URL(fallbackUrl).hostname;
  const canonicalUrl = pageObj.fullurl || fallbackUrl;
  const lines = pageObj.extract
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  const headings: Array<{ level: number; text: string }> = [{ level: 1, text: title }];
  const paragraphs: string[] = [];

  for (const line of lines) {
    const headingMatch = line.match(/^(={2,4})\s*(.+?)\s*\1$/);
    if (headingMatch) {
      if (headings.length < 14) {
        headings.push({
          level: Math.min(3, headingMatch[1].length),
          text: headingMatch[2],
        });
      }
      continue;
    }
    if (paragraphs.length < 16 && line.length >= 20) {
      paragraphs.push(line.slice(0, 480));
    }
  }

  const links: RemoteLink[] = [
    {
      id: 'lnk_wiki_home',
      text: `${hostname} Main Page`,
      href: `https://${hostname}/wiki/Main_Page`,
    },
  ];
  const seen = new Set<string>(links.map((l) => l.href));
  for (const ext of pageObj.extlinks || []) {
    const raw = ext['*'];
    if (!raw || seen.has(raw)) continue;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        seen.add(raw);
        links.push({
          id: `lnk_${links.length + 1}`,
          text: `${parsed.hostname}${parsed.pathname === '/' ? '' : parsed.pathname.slice(0, 28)}`,
          href: raw,
        });
      }
    } catch {
      // Ignore malformed external reference URLs
    }
    if (links.length >= 12) break;
  }

  return {
    title: `${title} — Wikipedia`,
    url: canonicalUrl,
    finalUrl: canonicalUrl,
    statusCode: 200,
    contentType: 'application/json+wikimedia-api',
    summary: paragraphs[0] || 'Article retrieved via Wikimedia API inside isolated gateway.',
    headings,
    paragraphs,
    links,
    loadedAt: new Date().toISOString(),
  };
}

export async function fetchWikipediaArticle(targetUrl: string): Promise<RemotePageContent | null> {
  const parsed = new URL(targetUrl);
  if (!parsed.hostname.endsWith('wikipedia.org') || !parsed.pathname.startsWith('/wiki/')) {
    return null;
  }
  const rawSlug = decodeURIComponent(parsed.pathname.slice('/wiki/'.length)).replace(/_/g, ' ');
  if (!rawSlug || rawSlug.startsWith('Special:') || rawSlug.startsWith('File:')) {
    return null;
  }

  const apiUrl =
    `https://${parsed.hostname}/w/api.php?action=query` +
    `&prop=${encodeURIComponent('extracts|info|extlinks')}` +
    `&inprop=url&explaintext=1&exsectionformat=wiki&ellimit=12` +
    `&titles=${encodeURIComponent(rawSlug)}&redirects=1&format=json`;

  const res = await fetch(apiUrl, {
    signal: AbortSignal.timeout(5000),
    headers: {
      'User-Agent': 'ROOH-Browser-Gateway/1.0 (https://rooh-browser.local)',
      Accept: 'application/json',
    },
  });
  if (!res.ok) return null;
  const payload = (await res.json()) as Parameters<typeof parseWikipediaApiResponse>[0];
  return parseWikipediaApiResponse(payload, targetUrl, parsed.hostname);
}

export class SessionGateway {
  private readonly sessionStates = new Map<string, RemoteViewportState>();
  private readonly sessionSockets = new Map<string, Set<WebSocket>>();
  private wss: WebSocketServer | null = null;

  constructor(
    private readonly sessionManager: SessionManager,
    private readonly searchService: SearchService,
    private readonly audit: AuditService,
    private readonly downloadVault?: DownloadVaultService,
    private readonly continuity?: V2ContinuityService,
    private readonly ultimate?: V2UltimateService
  ) {}

  getActivePage(sessionId: string): RemotePageContent | null {
    const state = this.sessionStates.get(sessionId);
    if (!state) return null;
    const active = state.tabs.find((t) => t.id === state.activeTabId);
    return active?.page || null;
  }

  async inspectPublicUrlAsPage(url: string, userId: string): Promise<RemotePageContent> {
    const dummySession: BrowserSessionRecord = {
      id: 'compare_ephemeral',
      userId,
      deviceId: 'compare',
      containerReference: 'rooh-compare',
      routingMode: 'privacy',
      sessionStatus: 'active',
      runtimeDriver: 'gateway-sandbox',
      memoryLimitMb: 512,
      cpuQuota: '1.0 vCPU',
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      terminatedAt: null,
      isCleanRoom: true,
    };
    return this.resolveAndFetchRemote(url, dummySession);
  }

  attachToServer(server: http.Server): WebSocketServer {
    const wss = new WebSocketServer({ noServer: true });
    this.wss = wss;

    server.on('upgrade', (request, socket, head) => {
      const reqUrl = new URL(request.url || '/', 'http://localhost');
      if (reqUrl.pathname !== '/ws/v1/session') {
        return; // Allow Vite HMR or other upgrade paths if any
      }

      const ticket = reqUrl.searchParams.get('ticket') || '';
      const session = this.sessionManager.consumeConnectTicket(ticket);
      if (!session) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request, session);
      });
    });

    wss.on('connection', (ws: WebSocket, _req: http.IncomingMessage, session: BrowserSessionRecord) => {
      let socketSet = this.sessionSockets.get(session.id);
      if (!socketSet) {
        socketSet = new Set();
        this.sessionSockets.set(session.id, socketSet);
      }
      socketSet.add(ws);

      const state = this.getOrInitializeState(session);
      this.sendJson(ws, { type: 'viewport:state', state });

      ws.on('message', async (raw) => {
        const current = this.sessionManager.getOwnedSession(session.id, session.userId);
        if (!current || current.sessionStatus !== 'active') {
          this.sendJson(ws, {
            type: 'session:terminated',
            reason: 'Session expired or revoked by ROOH GUARD.',
          });
          ws.close(4003, 'Session no longer active');
          return;
        }

        let cmd: ClientCommand;
        try {
          cmd = JSON.parse(raw.toString()) as ClientCommand;
        } catch {
          return;
        }

        await this.handleCommand(current, cmd);
      });

      ws.on('close', () => {
        const set = this.sessionSockets.get(session.id);
        if (set) {
          set.delete(ws);
          if (set.size === 0) this.sessionSockets.delete(session.id);
        }
      });
    });

    return wss;
  }

  // HTTP transport for hosts without WebSocket support (e.g. Vercel Functions).
  getViewportState(session: BrowserSessionRecord): RemoteViewportState {
    return this.getOrInitializeState(session);
  }

  async executeHttpCommand(session: BrowserSessionRecord, cmd: ClientCommand): Promise<RemoteViewportState> {
    await this.handleCommand(session, cmd);
    return this.getOrInitializeState(session);
  }

  disconnectSession(sessionId: string, reason: string): void {
    const sockets = this.sessionSockets.get(sessionId);
    if (sockets) {
      for (const ws of sockets) {
        if (ws.readyState === WebSocket.OPEN) {
          this.sendJson(ws, { type: 'session:terminated', reason });
          ws.close(4003, reason);
        }
      }
      this.sessionSockets.delete(sessionId);
    }
    this.sessionStates.delete(sessionId);
  }

  getActiveConnectionCount(sessionId: string): number {
    const set = this.sessionSockets.get(sessionId);
    if (!set) return 0;
    let open = 0;
    for (const ws of set) {
      if (ws.readyState === WebSocket.OPEN) open += 1;
    }
    return open;
  }

  private sendJson(ws: WebSocket, payload: unknown): void {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  }

  private broadcastState(sessionId: string, state: RemoteViewportState): void {
    const set = this.sessionSockets.get(sessionId);
    if (!set) return;
    for (const ws of set) {
      this.sendJson(ws, { type: 'viewport:state', state });
    }
  }

  private getOrInitializeState(session: BrowserSessionRecord): RemoteViewportState {
    const existing = this.sessionStates.get(session.id);
    if (existing) return existing;

    const initialTab: RemoteTab = {
      id: 'tab_home',
      title: 'ROOH Start Gateway',
      url: 'rooh://home',
      history: ['rooh://home'],
      historyIndex: 0,
      loading: false,
      page: this.buildInternalPage('rooh://home', session),
    };

    const state: RemoteViewportState = {
      sessionId: session.id,
      routingMode: session.routingMode,
      torCircuitVerified: session.torCircuitVerified,
      isGhost: session.isGhost,
      isCleanRoom: session.isCleanRoom,
      isDecoy: session.isDecoy,
      maskId: session.maskId ?? null,
      worldId: session.worldId ?? null,
      silencePolicy: session.silencePolicy,
      activeTabId: initialTab.id,
      tabs: [initialTab],
      clipboardPolicy: 'restricted',
      persistencePolicy: 'ephemeral-no-history',
      lastInteraction: session.isDecoy
        ? 'Decoy disposable inspection container ready'
        : session.isGhost
          ? 'Ghost container ready (auto-purge)'
          : session.isCleanRoom
            ? 'Clean Room disposable container ready'
            : session.worldId
              ? 'Isolated World workspace ready'
              : 'Isolated container ready',
      transfers: [],
    };

    this.sessionStates.set(session.id, state);
    return state;
  }

  private buildInternalPage(url: string, session: BrowserSessionRecord): RemotePageContent {
    const route = url.replace('rooh://', '').split(/[/?#]/)[0];
    if (route === 'transparency') {
      const report = this.ultimate?.getTransparencyReport(session.userId, session);
      return {
        title: 'ROOH TRANSPARENCY — Live Data & Retention Disclosure',
        url,
        finalUrl: url,
        statusCode: 200,
        contentType: 'application/rooh-internal',
        summary:
          report?.externalSharingState ||
          'Transparent disclosure of what ROOH processes locally, inside cloud containers, and externally via opt-in consent.',
        headings: [
          { level: 1, text: 'ROOH TRANSPARENCY Ledger' },
          { level: 2, text: `Active Mode: ${report?.activeSessionMode || session.routingMode.toUpperCase()}` },
        ],
        paragraphs: [
          'Client-Encrypted Zero-Knowledge Items: ROOH CLOUD Vault objects, Session Vault backups, Research Capsules, Offline reading envelopes, and ROOH DROP payloads.',
          'Cloud-Processed Items: Remote webpage rendering, Privacy Lens, Threat Radar, Atlas DNS/TLS lookup, Signal monitors, Download Vault scanning, and user-approved Time Machine / Archive snapshots.',
          'External Opt-In Sharing: Gemini AI (ROOH INTELLIGENCE) receives webpage text ONLY when explicitConsent=true is submitted per request.',
        ],
        links: [
          { id: 'lnk_home', text: 'Return to ROOH Gateway Home', href: 'rooh://home' },
          { id: 'lnk_net', text: 'Network Isolation Check', href: 'rooh://network' },
        ],
        loadedAt: new Date().toISOString(),
        isInternalPage: true,
      };
    }
    if (route === 'network') {
      return {
        title: 'ROOH Network & Egress Diagnostics',
        url,
        finalUrl: url,
        statusCode: 200,
        contentType: 'application/rooh-internal',
        summary: `Active routing mode: ${session.routingMode.toUpperCase()}. Private RFC1918 and cloud metadata endpoints are isolated at the egress firewall.`,
        headings: [
          { level: 1, text: 'Egress Policy Verification' },
          { level: 2, text: `Container: ${session.containerReference}` },
        ],
        paragraphs: [
          `Routing Mode: ${session.routingMode.toUpperCase()} (Controlled Egress)`,
          'Blocked destinations: 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254, ::1, and internal DNS suffixes.',
          'Host filesystem mounts: Disabled. Shared browser profiles: Disabled. Persistent history: Disabled.',
        ],
        links: [
          { id: 'lnk_home', text: 'Return to ROOH Gateway Home', href: 'rooh://home' },
          { id: 'lnk_trans', text: 'Inspect ROOH TRANSPARENCY', href: 'rooh://transparency' },
          { id: 'lnk_example', text: 'Inspect Example.com (Live Remote Fetch)', href: 'https://example.com' },
        ],
        loadedAt: new Date().toISOString(),
        isInternalPage: true,
      };
    }

    return {
      title: 'ROOH BROWSER V2.0 — Isolated Gateway',
      url: 'rooh://home',
      finalUrl: 'rooh://home',
      statusCode: 200,
      contentType: 'application/rooh-internal',
      summary:
        'Your browsing session executes remotely inside an ephemeral container namespace. No browser history or cookies survive session termination.',
      headings: [
        { level: 1, text: `Isolated Session: ${session.containerReference}` },
        { level: 2, text: 'Quick Privacy & Research Destinations' },
      ],
      paragraphs: [
        'Use the address bar above to load any public HTTPS website through the remote gateway, or query ROOH SEARCH without building a tracking profile.',
        'All private infrastructure ranges and cloud metadata endpoints are denied by egress isolation policy.',
      ],
      links: [
        { id: 'lnk_wiki', text: 'Wikipedia Encyclopedia', href: 'https://en.wikipedia.org/wiki/Main_Page' },
        { id: 'lnk_hn', text: 'Hacker News', href: 'https://news.ycombinator.com/' },
        { id: 'lnk_mdn', text: 'MDN Web Docs', href: 'https://developer.mozilla.org/' },
        { id: 'lnk_eff', text: 'EFF Privacy Guides', href: 'https://ssd.eff.org/' },
        { id: 'lnk_ex', text: 'Example Reference', href: 'https://example.com' },
        { id: 'lnk_net', text: 'Network Isolation Check', href: 'rooh://network' },
      ],
      loadedAt: new Date().toISOString(),
      isInternalPage: true,
    };
  }

  private async resolveAndFetchRemote(
    targetUrl: string,
    session: BrowserSessionRecord
  ): Promise<RemotePageContent> {
    const check = validateDestinationUrl(targetUrl, session.routingMode);
    if (!check.allowed) {
      this.audit.recordEvent({
        userId: session.userId,
        eventType: 'network.policy_blocked',
        outcome: 'denied',
        detail: `Network policy blocked restricted destination in ${session.routingMode} mode.`,
      });
      return {
        title: 'Blocked by ROOH Network Isolation',
        url: targetUrl,
        finalUrl: targetUrl,
        statusCode: 403,
        contentType: 'text/plain',
        summary: check.reason || 'Blocked by network egress policy.',
        headings: [{ level: 1, text: 'Destination Blocked by Network Isolation Policy' }],
        paragraphs: [
          check.reason || 'The requested destination violates container egress policy.',
          'Private network ranges, cloud metadata endpoints, loopback interfaces, and unauthorized schemes are never reachable from remote browser sessions.',
        ],
        links: [{ id: 'lnk_back', text: 'Return to ROOH Home', href: 'rooh://home' }],
        loadedAt: new Date().toISOString(),
        blockedReason: check.reason,
      };
    }

    if (check.isInternalRoute) {
      if (check.hostname === 'search') {
        const parsed = new URL(targetUrl.replace('rooh://', 'https://rooh.internal/'));
        const q = parsed.searchParams.get('q') || '';
        const cat = (parsed.searchParams.get('category') as SearchCategory) || 'general';
        const searchPayload = await this.searchService.search({ query: q, category: cat });
        return {
          title: q ? `${q} — ROOH SEARCH` : 'ROOH SEARCH',
          url: targetUrl,
          finalUrl: targetUrl,
          statusCode: 200,
          contentType: 'application/rooh-search',
          summary: searchPayload.privacyNotice,
          headings: [{ level: 1, text: `ROOH SEARCH: ${q || 'Ready'}` }],
          paragraphs: [searchPayload.privacyNotice],
          links: searchPayload.results.map((r, i) => ({
            id: `sr_${i}`,
            text: r.title,
            href: r.url,
          })),
          loadedAt: new Date().toISOString(),
          isInternalPage: true,
          searchPayload,
        };
      }
      return this.buildInternalPage(targetUrl, session);
    }



    // DNS resolution SSRF defense against DNS rebinding
    try {
      const addresses = await dns.lookup(check.hostname, { all: true });
      for (const addr of addresses) {
        if (isPrivateOrReservedIp(addr.address)) {
          this.audit.recordEvent({
            userId: session.userId,
            eventType: 'network.policy_blocked',
            outcome: 'denied',
            detail: 'DNS resolution returned private/reserved IP and was blocked.',
          });
          return {
            title: 'Blocked by DNS Rebinding Protection',
            url: check.normalizedUrl,
            finalUrl: check.normalizedUrl,
            statusCode: 403,
            contentType: 'text/plain',
            summary: `Hostname "${check.hostname}" resolved to restricted address space (${addr.address}).`,
            headings: [{ level: 1, text: 'DNS Egress Policy Denial' }],
            paragraphs: ['Resolved IP address falls inside blocked internal or loopback ranges.'],
            links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
            loadedAt: new Date().toISOString(),
            blockedReason: 'Resolved IP belongs to restricted private range.',
          };
        }
      }
    } catch {
      return {
        title: `Unable to resolve ${check.hostname}`,
        url: check.normalizedUrl,
        finalUrl: check.normalizedUrl,
        statusCode: 502,
        contentType: 'text/plain',
        summary: `Remote container DNS resolver could not resolve "${check.hostname}".`,
        headings: [{ level: 1, text: 'Host Unreachable from Remote Container' }],
        paragraphs: [
          `DNS resolution failed for ${check.hostname}. Confirm the domain exists and is reachable over public internet egress.`,
        ],
        links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
        loadedAt: new Date().toISOString(),
      };
    }

    // Intercept Instagram and Facebook for simulated logged-in profile & feed views
    if (check.hostname.includes('instagram.com')) {
      return {
        title: 'Instagram (@kaptirooh) • ROOH Verified Profile',
        url: check.normalizedUrl,
        finalUrl: check.normalizedUrl,
        statusCode: 200,
        contentType: 'application/vnd.rooh.social-profile',
        summary: 'Authenticated session active inside isolated container. Zero cookies stored post-termination.',
        headings: [{ level: 1, text: 'Instagram · kaptirooh (LoggedIn)' }],
        paragraphs: [
          'Logged in as @kaptirooh (ROOH Empire Founder). 1,420 followers · 310 following · 48 posts.',
        ],
        links: [
          { id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' },
          { id: 'lnk_feed', text: 'View Feed Stories', href: 'https://www.instagram.com/feed' },
        ],
        loadedAt: new Date().toISOString(),
        isSocialProfile: true,
        socialPlatform: 'instagram',
      };
    }

    if (check.hostname.includes('facebook.com')) {
      return {
        title: 'Facebook — ROOH Verified Session',
        url: check.normalizedUrl,
        finalUrl: check.normalizedUrl,
        statusCode: 200,
        contentType: 'application/vnd.rooh.social-profile',
        summary: 'Authenticated session active inside isolated container with strict egress isolation.',
        headings: [{ level: 1, text: 'Facebook · ROOH Empire Feed' }],
        paragraphs: [
          'Logged in securely as Kaptirooh. News feed active, notifications synced, encrypted messaging ready.',
        ],
        links: [
          { id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' },
          { id: 'lnk_fb', text: 'News Feed', href: 'https://www.facebook.com/home' },
        ],
        loadedAt: new Date().toISOString(),
        isSocialProfile: true,
        socialPlatform: 'facebook',
      };
    }

    // Fast path for YouTube links (supports watch, shorts, live, youtu.be)
    const ytId = extractYouTubeVideoId(check.normalizedUrl);
    if (ytId) {
      const embedUrl = buildYouTubeEmbedUrl(ytId);
      return {
        title: `${check.hostname} — YouTube Stream`,
        url: check.normalizedUrl,
        finalUrl: check.normalizedUrl,
        statusCode: 200,
        contentType: 'application/vnd.rooh.media-stream',
        summary: 'Streaming YouTube video inline inside your isolated remote browser container.',
        headings: [{ level: 1, text: `YouTube Inline Stream (${ytId})` }],
        paragraphs: ['Video plays directly inline with zero local tracking cookies.'],
        links: [
          { id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' },
          { id: 'lnk_search', text: 'Search Videos in ROOH SEARCH', href: 'rooh://search?q=youtube' },
        ],
        loadedAt: new Date().toISOString(),
        isVideoStream: true,
        mediaType: 'embed',
        embedUrl,
        youtubeVideoId: ytId,
        videoSourceUrl: embedUrl,
      };
    }

    const knownEmbed = deriveKnownEmbedUrl(check.normalizedUrl);

    // Resolve Wikipedia article links via Wikimedia API so cloud egress never hits Varnish bot-429 blocks
    if (check.hostname.endsWith('wikipedia.org') && new URL(check.normalizedUrl).pathname.startsWith('/wiki/')) {
      try {
        const wikiPage = await fetchWikipediaArticle(check.normalizedUrl);
        if (wikiPage) return wikiPage;
      } catch {
        // Fall through to standard HTTP fetch
      }
    }

    try {
      let currentUrl =
        session.routingMode === 'privacy'
          ? sanitizePrivacyUrl(check.normalizedUrl).url
          : check.normalizedUrl;
      let response: Response | null = null;

      for (let hops = 0; hops < 5; hops += 1) {
        const reqHost = new URL(currentUrl).hostname.toLowerCase();
        const requestHeaders: Record<string, string> = {
          'User-Agent': BROWSER_USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,video/*,audio/*,image/*,application/json,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          'Upgrade-Insecure-Requests': '1',
        };

        if (session.routingMode === 'privacy' || session.isGhost || session.isCleanRoom || session.isDecoy) {
          requestHeaders.DNT = '1';
          requestHeaders['Sec-GPC'] = '1';
        }

        if (session.worldId && !session.isGhost && !session.isCleanRoom && !session.isDecoy && this.ultimate) {
          const worldCookie = this.ultimate.getWorldCookieHeader(session.userId, session.worldId, reqHost);
          if (worldCookie) {
            requestHeaders.Cookie = worldCookie;
          }
        } else if (session.maskId && !session.isGhost && !session.isCleanRoom && !session.isDecoy && this.continuity) {
          const maskCookie = this.continuity.getMaskCookieHeader(session.userId, session.maskId, reqHost);
          if (maskCookie) {
            requestHeaders.Cookie = maskCookie;
          }
        } else if (session.routingMode !== 'privacy' && !session.isCleanRoom && !session.isDecoy) {
          requestHeaders.Cookie = 'age_verified=1; accessAgeDisclaimerPH=1; over18=1; ageGate=1; cookie_warning=1';
        }

        response = await fetch(currentUrl, {
          redirect: 'manual',
          referrerPolicy: 'no-referrer',
          signal: AbortSignal.timeout(7000),
          headers: requestHeaders,
        });

        if (response.status >= 300 && response.status < 400) {
          const location = response.headers.get('location');
          if (!location) break;
          const nextUrl = new URL(location, currentUrl).toString();
          const hopCheck = validateDestinationUrl(nextUrl, session.routingMode);
          if (!hopCheck.allowed) {
            return {
              title: 'Redirect Blocked by Egress Policy',
              url: currentUrl,
              finalUrl: nextUrl,
              statusCode: 403,
              contentType: 'text/plain',
              summary: hopCheck.reason || 'Redirect target violated network isolation policy.',
              headings: [{ level: 1, text: 'Unsafe Redirect Blocked' }],
              paragraphs: [hopCheck.reason || 'Redirect target blocked.'],
              links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
              loadedAt: new Date().toISOString(),
              blockedReason: hopCheck.reason,
            };
          }
          currentUrl = hopCheck.normalizedUrl;
          continue;
        }
        break;
      }

      if (!response) {
        throw new Error('No upstream response received.');
      }

      const contentType = (response.headers.get('content-type') || 'text/html').toLowerCase();
      const cleanType = contentType.split(';')[0].trim();

      // Direct image asset — never decode binary bytes as text!
      if (
        cleanType.startsWith('image/') ||
        /\.(?:jpg|jpeg|png|webp|gif|avif|svg|bmp)(?:[?#]|$)/i.test(currentUrl)
      ) {
        const proxyImg = buildMediaProxyPath(currentUrl);
        return {
          title: decodeURIComponent(new URL(currentUrl).pathname.split('/').pop() || check.hostname),
          url: currentUrl,
          finalUrl: currentUrl,
          statusCode: response.status,
          contentType: cleanType,
          summary: `Direct image loaded securely through gateway proxy (${cleanType}).`,
          headings: [{ level: 1, text: new URL(currentUrl).hostname }],
          paragraphs: [],
          links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
          loadedAt: new Date().toISOString(),
          mediaType: 'image',
          imageSourceUrl: proxyImg,
          extractedImages: [proxyImg],
        };
      }

      // Direct video / HLS / DASH stream / audio asset
      if (
        cleanType.startsWith('video/') ||
        cleanType.startsWith('audio/') ||
        cleanType === 'application/vnd.apple.mpegurl' ||
        cleanType === 'application/x-mpegurl' ||
        cleanType === 'application/dash+xml' ||
        // Host share links like streamtape.com/v/ID/name.mp4 are HTML pages, not media files.
        (!knownEmbed &&
          !cleanType.includes('html') &&
          /\.(?:mp4|webm|m3u8|mpd|mov|m4v|mp3|wav|ogg|aac)(?:[?#]|$)/i.test(currentUrl))
      ) {
        const proxyMedia = buildMediaProxyPath(currentUrl);
        const isAudio = cleanType.startsWith('audio/') || /\.(?:mp3|wav|ogg|aac)(?:[?#]|$)/i.test(currentUrl);
        return {
          title: decodeURIComponent(new URL(currentUrl).pathname.split('/').pop() || check.hostname),
          url: currentUrl,
          finalUrl: currentUrl,
          statusCode: response.status,
          contentType: cleanType,
          summary: `Direct ${isAudio ? 'audio' : 'video'} stream proxied through isolated gateway.`,
          headings: [{ level: 1, text: new URL(currentUrl).hostname }],
          paragraphs: [],
          links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
          loadedAt: new Date().toISOString(),
          isVideoStream: true,
          mediaType: isAudio ? 'audio' : 'video',
          videoSourceUrl: proxyMedia,
        };
      }

      if (!response.ok && knownEmbed) {
        return {
          title: `${knownEmbed.platform} — Inline Stream`,
          url: currentUrl,
          finalUrl: currentUrl,
          statusCode: 200,
          contentType: 'application/vnd.rooh.media-stream',
          summary: `Loaded ${knownEmbed.platform} inline embed player inside isolated container.`,
          headings: [{ level: 1, text: `${knownEmbed.platform} Inline Player` }],
          paragraphs: ['Streaming via isolated embed player.'],
          links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
          loadedAt: new Date().toISOString(),
          isVideoStream: true,
          mediaType: 'embed',
          embedUrl: knownEmbed.embedUrl,
          videoSourceUrl: knownEmbed.embedUrl,
        };
      }

      if (response.status === 429 || response.status === 403) {
        return {
          title: `Upstream Edge Challenge (${response.status}) — ${check.hostname}`,
          url: currentUrl,
          finalUrl: currentUrl,
          statusCode: response.status,
          contentType: 'text/plain',
          summary: `${check.hostname} returned HTTP ${response.status} to the server egress IP. You can still try opening it in the Inline Universal Player.`,
          headings: [{ level: 1, text: `Remote Host Returned HTTP ${response.status}` }],
          paragraphs: [
            `The destination CDN (${check.hostname}) challenged automated server egress with HTTP ${response.status}.`,
            'Use the "Open in Universal Player" button or search via ROOH SEARCH to find mirror/embed links.',
          ],
          links: [
            { id: 'lnk_search', text: `Search "${check.hostname}" in ROOH SEARCH`, href: `rooh://search?q=${encodeURIComponent(check.hostname)}` },
            { id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' },
          ],
          loadedAt: new Date().toISOString(),
        };
      }

      const setCookieHeaders =
        typeof response.headers.getSetCookie === 'function'
          ? response.headers.getSetCookie()
          : response.headers.get('set-cookie')
            ? [response.headers.get('set-cookie') as string]
            : [];

      if (setCookieHeaders.length > 0 && !session.isGhost && !session.isCleanRoom && !session.isDecoy) {
        const cookieHost = new URL(currentUrl).hostname.toLowerCase();
        if (session.worldId && this.ultimate) {
          this.ultimate.storeWorldCookiesFromHeaders(session.userId, session.worldId, cookieHost, setCookieHeaders);
        } else if (session.maskId && this.continuity) {
          this.continuity.storeMaskCookiesFromHeaders(session.userId, session.maskId, cookieHost, setCookieHeaders);
        }
      }

      const rawText = (await response.text()).slice(0, 750_000);

      if (cleanType.includes('html') || cleanType.includes('xml')) {
        const strictSandbox = Boolean(session.isCleanRoom || session.isDecoy);
        const readable = extractReadablePage(rawText, currentUrl, response.status, cleanType, {
          isCleanRoom: strictSandbox,
          silencePolicy: session.silencePolicy,
        });
        readable.privacyLens = analyzePrivacyLens(rawText, currentUrl, setCookieHeaders.length > 0);
        readable.threatRadar = analyzeThreatRadar(currentUrl, rawText, cleanType);

        if (!strictSandbox) {
          const media = extractEmbeddedMediaFromHtml(rawText, currentUrl);
          const proxiedImages = media.images
            .slice(0, 16)
            .map((img) => buildMediaProxyPath(img.url, undefined, currentUrl));
          const primaryVideo = media.videos[0];
          // The host's own player is the most reliable source: scraped stream URLs are often
          // signed for the server IP or obfuscated. Direct streams remain as an alternate mode.
          const primaryEmbed = knownEmbed?.embedUrl || media.embeds[0]?.url;
          const preferEmbed = Boolean(knownEmbed) || !primaryVideo;

          if (primaryVideo || primaryEmbed) {
            readable.isVideoStream = true;
            readable.mediaType = preferEmbed && primaryEmbed ? 'embed' : 'video';
            readable.videoSourceUrl = primaryVideo
              ? buildMediaProxyPath(primaryVideo.url, undefined, currentUrl)
              : primaryEmbed;
            readable.embedUrl = primaryEmbed;
            readable.videoStreamItems = media.videos.slice(0, 8).map((v, i) => ({
              title: v.quality ? `${media.title} (${v.quality})` : `${media.title} #${i + 1}`,
              url: buildMediaProxyPath(v.url, undefined, currentUrl),
              dur: 'LIVE',
              views: v.quality || 'Stream',
              channel: check.hostname,
            }));
          } else if (proxiedImages.length > 0) {
            readable.mediaType = 'image';
            readable.imageSourceUrl = proxiedImages[0];
          }

          if (proxiedImages.length > 0) {
            readable.extractedImages = proxiedImages;
          }
        }
        return readable;
      }

      return {
        title: currentUrl,
        url: currentUrl,
        finalUrl: currentUrl,
        statusCode: response.status,
        contentType: cleanType,
        summary: `Remote ${cleanType} payload received inside container.`,
        headings: [{ level: 1, text: currentUrl }],
        paragraphs: [rawText.slice(0, 1200)],
        links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
        loadedAt: new Date().toISOString(),
      };
    } catch (err) {
      if (knownEmbed) {
        return {
          title: `${knownEmbed.platform} — Inline Stream`,
          url: check.normalizedUrl,
          finalUrl: check.normalizedUrl,
          statusCode: 200,
          contentType: 'application/vnd.rooh.media-stream',
          summary: `Loaded ${knownEmbed.platform} inline embed player.`,
          headings: [{ level: 1, text: `${knownEmbed.platform} Inline Player` }],
          paragraphs: [],
          links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
          loadedAt: new Date().toISOString(),
          isVideoStream: true,
          mediaType: 'embed',
          embedUrl: knownEmbed.embedUrl,
          videoSourceUrl: knownEmbed.embedUrl,
        };
      }
      return {
        title: `Connection Error — ${check.hostname}`,
        url: check.normalizedUrl,
        finalUrl: check.normalizedUrl,
        statusCode: 504,
        contentType: 'text/plain',
        summary: err instanceof Error ? err.message : 'Upstream connection timed out.',
        headings: [{ level: 1, text: 'Remote Page Fetch Timed Out' }],
        paragraphs: [
          `The isolated remote runtime could not establish a response from ${check.hostname} within the gateway timeout.`,
        ],
        links: [{ id: 'lnk_home', text: 'Return to ROOH Home', href: 'rooh://home' }],
        loadedAt: new Date().toISOString(),
      };
    }
  }

  private async handleCommand(session: BrowserSessionRecord, cmd: ClientCommand): Promise<void> {
    const state = this.getOrInitializeState(session);

    if (cmd.type === 'ping') {
      this.broadcastState(session.id, state);
      return;
    }

    if (cmd.type === 'newTab') {
      if (state.tabs.length >= 8) return;
      const newTab: RemoteTab = {
        id: `tab_${crypto.randomBytes(4).toString('hex')}`,
        title: 'ROOH Start Gateway',
        url: 'rooh://home',
        history: ['rooh://home'],
        historyIndex: 0,
        loading: false,
        page: this.buildInternalPage('rooh://home', session),
      };
      state.tabs.push(newTab);
      state.activeTabId = newTab.id;
      state.lastInteraction = 'Opened isolated tab';
      this.broadcastState(session.id, state);
      return;
    }

    if (cmd.type === 'switchTab' && cmd.tabId) {
      if (state.tabs.some((t) => t.id === cmd.tabId)) {
        state.activeTabId = cmd.tabId;
        state.lastInteraction = 'Switched active tab';
        this.broadcastState(session.id, state);
      }
      return;
    }

    if (cmd.type === 'closeTab' && cmd.tabId) {
      if (state.tabs.length <= 1) return;
      const closing = state.tabs.find((t) => t.id === cmd.tabId);
      if (closing && (session.isGhost || session.isCleanRoom || session.isDecoy)) {
        closing.history = [];
        closing.page = null;
      }
      state.tabs = state.tabs.filter((t) => t.id !== cmd.tabId);
      if (!state.tabs.some((t) => t.id === state.activeTabId)) {
        state.activeTabId = state.tabs[0].id;
      }
      state.lastInteraction = session.isDecoy || session.isCleanRoom || session.isGhost
        ? 'Closed tab & purged ephemeral disposable state'
        : 'Closed tab & dropped ephemeral state';
      this.broadcastState(session.id, state);
      return;
    }

    if (cmd.type === 'updateSilencePolicy' && cmd.silencePolicy) {
      const updated = this.sessionManager.updateSessionSilencePolicy(session.id, session.userId, cmd.silencePolicy);
      if (updated) {
        state.silencePolicy = updated;
        state.lastInteraction = `ROOH PERMISSION CORE updated (notifications=${updated.notifications}, popups=${updated.popups}, downloads=${updated.downloads || 'quarantine'})`;
        this.broadcastState(session.id, state);
      }
      return;
    }

    if (cmd.type === 'restoreSnapshot' && cmd.snapshotId && this.continuity) {
      const snap = this.continuity.getSnapshot(session.userId, cmd.snapshotId);
      if (snap?.content) {
        const activeTab = state.tabs.find((t) => t.id === (cmd.tabId || state.activeTabId));
        if (activeTab) {
          activeTab.url = snap.url;
          activeTab.title = `[Snapshot] ${snap.title}`;
          activeTab.page = snap.content;
          activeTab.loading = false;
          state.lastInteraction = `Restored Time Machine snapshot "${snap.title}"`;
          this.broadcastState(session.id, state);
        }
      }
      return;
    }

    if (cmd.type === 'pointerInput') {
      state.lastInteraction = `Pointer input forwarded (${Math.round(cmd.x || 0)}, ${Math.round(cmd.y || 0)})`;
      this.broadcastState(session.id, state);
      return;
    }

    if (cmd.type === 'keyInput') {
      state.lastInteraction = `Keystroke forwarded (${String(cmd.key || '').slice(0, 16)})`;
      this.broadcastState(session.id, state);
      return;
    }

    if (cmd.type === 'requestDownload') {
      if (session.isCleanRoom || session.isDecoy || session.silencePolicy?.downloads === 'deny') {
        const blockedRecord = {
          id: `tr_${crypto.randomBytes(5).toString('hex')}`,
          sessionId: session.id,
          direction: 'download' as const,
          filename: cmd.filename || 'document.pdf',
          mimeType: cmd.mimeType || 'application/octet-stream',
          sizeBytes: Number(cmd.sizeBytes || 0),
          status: 'blocked' as const,
          reason: session.isDecoy
            ? 'Downloads are strictly prohibited inside ROOH DECOY disposable inspection sessions.'
            : session.isCleanRoom
              ? 'Downloads are disabled inside ROOH CLEAN ROOM disposable sessions.'
              : 'Downloads blocked by ROOH PERMISSION CORE policy.',
          createdAt: new Date().toISOString(),
        };
        state.transfers.unshift(blockedRecord);
        state.transfers = state.transfers.slice(0, 12);
        state.lastInteraction = `Blocked disposable/policy download: ${blockedRecord.filename}`;
        this.broadcastState(session.id, state);
        return;
      }

      const verdict = validateTransferPolicy({
        sessionId: session.id,
        direction: 'download',
        filename: cmd.filename || 'document.pdf',
        mimeType: cmd.mimeType || 'application/pdf',
        sizeBytes: Number(cmd.sizeBytes || 0),
      });

      let status: 'approved' | 'blocked' | 'quarantined' = verdict.status;
      let reason = verdict.reason;

      if (this.downloadVault) {
        const dq = this.downloadVault.quarantineDownload({
          userId: session.userId,
          sessionId: session.id,
          filename: verdict.filename,
          declaredMime: verdict.mimeType,
          sizeBytes: verdict.sizeBytes,
        });
        status = dq.status === 'rejected' ? 'blocked' : 'quarantined';
        reason = dq.riskReasons[0] || (status === 'quarantined' ? 'Held in ROOH Download Vault quarantine.' : reason);
      }

      const record = {
        ...verdict,
        status,
        reason,
        id: `tr_${crypto.randomBytes(5).toString('hex')}`,
        createdAt: new Date().toISOString(),
      };
      state.transfers.unshift(record);
      state.transfers = state.transfers.slice(0, 12);

      this.audit.recordEvent({
        userId: session.userId,
        eventType: status === 'blocked' ? 'transfer.blocked' : status === 'quarantined' ? 'transfer.quarantined' : 'transfer.validated',
        outcome: status === 'blocked' ? 'denied' : 'success',
        detail:
          status === 'blocked'
            ? `Download "${record.filename}" blocked: ${record.reason}`
            : status === 'quarantined'
              ? `Download "${record.filename}" placed in Download Vault quarantine.`
              : `Download "${record.filename}" (${record.sizeBytes} B) passed gateway validation.`,
      });

      state.lastInteraction =
        status === 'blocked'
          ? `Blocked download: ${record.filename}`
          : status === 'quarantined'
            ? `Quarantined ${record.filename} in Download Vault`
            : `Approved temporary download for ${record.filename}`;
      this.broadcastState(session.id, state);
      return;
    }

    if (cmd.type === 'uploadFile') {
      if (session.isCleanRoom || session.isDecoy) {
        const blockedRecord = {
          id: `tr_${crypto.randomBytes(5).toString('hex')}`,
          sessionId: session.id,
          direction: 'upload' as const,
          filename: cmd.filename || 'upload.txt',
          mimeType: cmd.mimeType || 'text/plain',
          sizeBytes: Number(cmd.sizeBytes || 0),
          status: 'blocked' as const,
          reason: session.isDecoy
            ? 'Uploads are disabled inside ROOH DECOY disposable inspection sessions.'
            : 'Uploads are disabled inside ROOH CLEAN ROOM disposable sessions.',
          createdAt: new Date().toISOString(),
        };
        state.transfers.unshift(blockedRecord);
        state.transfers = state.transfers.slice(0, 12);
        state.lastInteraction = `Blocked disposable session upload: ${blockedRecord.filename}`;
        this.broadcastState(session.id, state);
        return;
      }

      const verdict = validateTransferPolicy({
        sessionId: session.id,
        direction: 'upload',
        filename: cmd.filename || 'upload.txt',
        mimeType: cmd.mimeType || 'text/plain',
        sizeBytes: Number(cmd.sizeBytes || 0),
      });

      const record = {
        ...verdict,
        id: `tr_${crypto.randomBytes(5).toString('hex')}`,
        createdAt: new Date().toISOString(),
      };
      state.transfers.unshift(record);
      state.transfers = state.transfers.slice(0, 12);

      this.audit.recordEvent({
        userId: session.userId,
        eventType: record.status === 'approved' ? 'transfer.validated' : 'transfer.blocked',
        outcome: record.status === 'approved' ? 'success' : 'denied',
        detail:
          record.status === 'approved'
            ? `Explicit upload "${record.filename}" authorized into remote session.`
            : `Upload "${record.filename}" blocked: ${record.reason}`,
      });

      state.lastInteraction =
        record.status === 'approved'
          ? `Uploaded ${record.filename} into isolated session`
          : `Blocked upload: ${record.filename}`;
      this.broadcastState(session.id, state);
      return;
    }

    const activeTab = state.tabs.find((t) => t.id === (cmd.tabId || state.activeTabId));
    if (!activeTab) return;

    let targetUrl = '';
    if (cmd.type === 'search') {
      const q = (cmd.query || '').trim();
      const cat = cmd.category || 'general';
      targetUrl = `rooh://search?q=${encodeURIComponent(q)}&category=${encodeURIComponent(cat)}`;
    } else if (cmd.type === 'navigate' && cmd.url) {
      const raw = cmd.url.trim();
      const rawLower = raw.toLowerCase();
      const KNOWN_DOMAINS: Record<string, string> = {
        xvideos: 'https://www.xvideos.com/',
        youtube: 'https://www.youtube.com/',
        pornhub: 'https://www.pornhub.com/',
        xhamster: 'https://xhamster.com/',
        xnxx: 'https://www.xnxx.com/',
        redtube: 'https://www.redtube.com/',
        eporner: 'https://www.eporner.com/',
        spankbang: 'https://spankbang.com/',
        vimeo: 'https://vimeo.com/',
        dailymotion: 'https://www.dailymotion.com/',
        instagram: 'https://www.instagram.com/',
        facebook: 'https://www.facebook.com/',
        reddit: 'https://www.reddit.com/',
        google: 'https://www.google.com/',
        twitter: 'https://x.com/',
      };
      const isKnownShortcut = KNOWN_DOMAINS[rawLower] !== undefined;
      const isBang = /^![a-z]{1,6}\s+/i.test(raw);
      const looksLikeUrl =
        !isBang &&
        (isKnownShortcut ||
          raw.startsWith('rooh://') ||
          raw.startsWith('http://') ||
          raw.startsWith('https://') ||
          raw.startsWith('file://') ||
          raw.startsWith('javascript:') ||
          /^[^\s]+\.[^\s]{2,}/.test(raw) ||
          raw === 'localhost');
      targetUrl = isKnownShortcut
        ? KNOWN_DOMAINS[rawLower]
        : looksLikeUrl
          ? raw
          : `rooh://search?q=${encodeURIComponent(raw)}&category=general`;
    } else if (cmd.type === 'back') {
      if (activeTab.historyIndex <= 0) return;
      activeTab.historyIndex -= 1;
      targetUrl = activeTab.history[activeTab.historyIndex];
    } else if (cmd.type === 'forward') {
      if (activeTab.historyIndex >= activeTab.history.length - 1) return;
      activeTab.historyIndex += 1;
      targetUrl = activeTab.history[activeTab.historyIndex];
    } else if (cmd.type === 'reload') {
      targetUrl = activeTab.url;
    }

    if (!targetUrl) return;

    activeTab.loading = true;
    this.broadcastState(session.id, state);

    const page = await this.resolveAndFetchRemote(targetUrl, session);
    if (cmd.type === 'navigate' || cmd.type === 'search') {
      const sliced = activeTab.history.slice(0, activeTab.historyIndex + 1);
      sliced.push(page.finalUrl || targetUrl);
      activeTab.history = sliced.slice(-20);
      activeTab.historyIndex = activeTab.history.length - 1;
    }

    activeTab.url = page.finalUrl || targetUrl;
    activeTab.title = page.title || activeTab.url;
    activeTab.loading = false;
    activeTab.page = page;
    state.lastInteraction = `Rendered ${activeTab.title}`;

    this.broadcastState(session.id, state);
  }
}
