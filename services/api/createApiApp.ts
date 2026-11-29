import { Readable } from 'node:stream';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createDatabase, type RoohDatabase } from '../database/db.ts';
import { AuditService } from '../audit/auditService.ts';
import { IdentityService } from '../identity/identityService.ts';
import { SessionManager } from '../session-manager/sessionManager.ts';
import { SearchService } from '../search/searchService.ts';
import { SessionGateway, type ClientCommand } from '../session-gateway/sessionGateway.ts';
import { VaultService } from '../vault/vaultService.ts';
import { DownloadVaultService } from '../security/downloadVaultService.ts';
import { IntelligenceService } from '../intelligence/intelligenceService.ts';
import { V2ContinuityService } from '../continuity/v2ContinuityService.ts';
import { V2UltimateService } from '../continuity/v2UltimateService.ts';
import {
  comparePageSnapshots,
  inspectPublicDomainAtlas,
  RoohSignalService,
} from '../intelligence/atlasSignalService.ts';
import { CommandService } from '../intelligence/commandService.ts';
import {
  BROWSER_USER_AGENT,
  resolveRemoteMedia,
  rewriteHlsManifest,
  verifyPublicHostname,
} from '../media/mediaResolver.ts';
import { detectDrmInManifest } from '../../src/browser/mediaPlaybackDiagnostics.ts';
import { validateDestinationUrl } from '../../shared/validation/networkPolicy.ts';
import type {
  DeviceRecord,
  MaskProfile,
  PermissionCorePolicy,
  RemotePageContent,
  RoutingMode,
  SearchCategory,
  SearchSafeMode,
  SilencePolicy,
  UserAccount,
} from '../../shared/types/index.ts';

interface AuthenticatedRequest extends Request {
  auth?: {
    user: UserAccount;
    device: DeviceRecord;
    jti: string;
  };
}

export interface RoohBackendBundle {
  app: express.Express;
  db: RoohDatabase;
  audit: AuditService;
  identity: IdentityService;
  sessionManager: SessionManager;
  searchService: SearchService;
  sessionGateway: SessionGateway;
  vaultService: VaultService;
  downloadVault: DownloadVaultService;
  intelligence: IntelligenceService;
  continuity: V2ContinuityService;
  ultimate: V2UltimateService;
  signalService: RoohSignalService;
  commandService: CommandService;
}

export function createRoohBrowserBackend(options?: {
  dbPath?: string;
  sessionSecret?: string;
}): RoohBackendBundle {
  const db = createDatabase(options?.dbPath || ':memory:');
  const audit = new AuditService(db.raw);
  const identity = new IdentityService(db.raw, audit, options?.sessionSecret);
  const sessionManager = new SessionManager(db.raw, audit, options?.sessionSecret);
  const searchService = new SearchService();
  const downloadVault = new DownloadVaultService(db.raw, audit);
  const intelligence = new IntelligenceService(audit);
  const continuity = new V2ContinuityService(db.raw, audit);
  const ultimate = new V2UltimateService(db.raw, audit);
  const signalService = new RoohSignalService(db.raw, audit);
  const commandService = new CommandService(audit);
  const sessionGateway = new SessionGateway(
    sessionManager,
    searchService,
    audit,
    downloadVault,
    continuity,
    ultimate
  );
  const vaultService = new VaultService(db.raw, audit);

  // Wire immediate disconnection across services when sessions or devices are revoked
  sessionManager.setOnSessionTerminated((sessionId, reason) => {
    sessionGateway.disconnectSession(sessionId, reason);
  });
  identity.setOnDeviceRevoked((userId, deviceId) => {
    sessionManager.terminateSessionsForDevice(userId, deviceId);
  });

  const app = express();
  app.set('trust proxy', false);
  app.use('/api/v1/vault/objects', express.json({ limit: '25mb' }));
  app.use(express.json({ limit: '512kb' }));

  // Hardened HTTP security headers without breaking AI Studio preview iframe framing & zero referrer/IP leak
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    // Embedded players (YouTube, Streamtape, etc.) refuse to play without at least the origin.
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Zero-IP sliding-window abuse limiter (keyed only by Bearer token JTI or shared anonymous burst counter)
  const tokenHits = new Map<string, { count: number; resetAt: number }>();
  let anonBurst = { count: 0, resetAt: Date.now() + 60_000 };
  app.use('/api/v1', (req, res, next) => {
    const now = Date.now();
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const tokenKey = authHeader.slice(-24);
      const entry = tokenHits.get(tokenKey);
      if (!entry || entry.resetAt < now) {
        tokenHits.set(tokenKey, { count: 1, resetAt: now + 60_000 });
        next();
        return;
      }
      entry.count += 1;
      if (entry.count > 240) {
        res.status(429).json({ error: 'Rate limit exceeded. Slow down API requests.' });
        return;
      }
      next();
      return;
    }

    if (anonBurst.resetAt < now) {
      anonBurst = { count: 1, resetAt: now + 60_000 };
      next();
      return;
    }
    anonBurst.count += 1;
    if (anonBurst.count > 300) {
      res.status(429).json({ error: 'Gateway busy. Retry shortly.' });
      return;
    }
    next();
  });

  const requireAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Unauthorized: Bearer ROOH access token required.' });
      return;
    }
    const token = header.slice('Bearer '.length).trim();
    const verified = identity.verifyAccessToken(token);
    if (!verified) {
      res.status(401).json({ error: 'Unauthorized: Access token invalid, expired, or revoked.' });
      return;
    }
    req.auth = verified;
    next();
  };

  // Health endpoint
  app.get('/api/v1/health', (_req, res) => {
    res.json({
      status: 'ok',
      product: 'ROOH BROWSER V2.0',
      runtimeDriver: process.env.KASMVNC_ORCHESTRATOR_URL ? 'kasmvnc-docker' : 'gateway-sandbox',
    });
  });

  // Identity routes
  app.post('/api/v1/auth/register', (req, res) => {
    try {
      const { username, password, displayName, deviceLabel, platform } = req.body || {};
      const result = identity.registerUser({
        username: String(username || ''),
        password: String(password || ''),
        displayName: displayName ? String(displayName) : undefined,
        deviceLabel: deviceLabel ? String(deviceLabel) : undefined,
        platform: platform ? String(platform) : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Registration failed.' });
    }
  });

  app.post('/api/v1/auth/login', (req, res) => {
    try {
      const { username, password, deviceLabel, platform } = req.body || {};
      const result = identity.loginWithPassword({
        username: String(username || ''),
        password: String(password || ''),
        deviceLabel: deviceLabel ? String(deviceLabel) : undefined,
        platform: platform ? String(platform) : undefined,
      });
      res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Authentication failed.';
      const status = msg.startsWith('RATE_LIMITED:') ? 429 : 401;
      res.status(status).json({ error: msg.replace('RATE_LIMITED: ', '') });
    }
  });

  // Open public guest session route (works in both dev and production without hardcoding kaptirooh)
  app.post('/api/v1/auth/guest-session', (req, res) => {
    try {
      const { deviceLabel, platform } = req.body || {};
      const result = identity.issueGuestSession({
        deviceLabel: deviceLabel ? String(deviceLabel) : undefined,
        platform: platform ? String(platform) : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Guest login failed.' });
    }
  });

  app.post('/api/v1/auth/passkey/register/options', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const optionsPayload = identity.createPasskeyRegisterOptions(req.auth!.user);
      res.json(optionsPayload);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to build passkey options.' });
    }
  });

  app.post('/api/v1/auth/passkey/register/verify', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { challengeId, credentialId, publicKeySpkiBase64, label, transports } = req.body || {};
      const authenticator = identity.verifyPasskeyRegister({
        userId: req.auth!.user.id,
        challengeId: String(challengeId || ''),
        credentialId: String(credentialId || ''),
        publicKeySpkiBase64: String(publicKeySpkiBase64 || ''),
        label: label ? String(label) : undefined,
        transports: Array.isArray(transports) ? transports.map(String) : undefined,
      });
      res.status(201).json({ authenticator });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Passkey enrollment rejected.' });
    }
  });

  app.post('/api/v1/auth/passkey/login/options', (req, res) => {
    try {
      const { username } = req.body || {};
      const opts = identity.createPasskeyLoginOptions(String(username || ''));
      res.json(opts);
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Passkey login unavailable.' });
    }
  });

  app.post('/api/v1/auth/passkey/login/verify', (req, res) => {
    try {
      const {
        challengeId,
        credentialId,
        signatureBase64Url,
        authenticatorDataBase64Url,
        clientDataJsonBase64Url,
        signCount,
        deviceLabel,
        platform,
      } = req.body || {};
      const result = identity.verifyPasskeyLogin({
        challengeId: String(challengeId || ''),
        credentialId: String(credentialId || ''),
        signatureBase64Url: String(signatureBase64Url || ''),
        authenticatorDataBase64Url: String(authenticatorDataBase64Url || ''),
        clientDataJsonBase64Url: String(clientDataJsonBase64Url || ''),
        signCount: typeof signCount === 'number' ? signCount : undefined,
        deviceLabel: deviceLabel ? String(deviceLabel) : undefined,
        platform: platform ? String(platform) : undefined,
      });
      res.json(result);
    } catch (err) {
      res.status(401).json({ error: err instanceof Error ? err.message : 'Passkey assertion denied.' });
    }
  });

  app.post('/api/v1/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    identity.logout(req.auth!.jti, req.auth!.user.id);
    res.json({ success: true });
  });

  app.get('/api/v1/identity/devices', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({
      currentDeviceId: req.auth!.device.id,
      devices: identity.getDevices(req.auth!.user.id),
    });
  });

  app.delete('/api/v1/identity/devices/:deviceId', requireAuth, (req: AuthenticatedRequest, res) => {
    const revoked = identity.revokeDevice(req.auth!.user.id, req.params.deviceId);
    if (!revoked) {
      res.status(404).json({ error: 'Device not found for authenticated ROOH ID.' });
      return;
    }
    res.json({ device: revoked });
  });

  // Browser Session Orchestration routes
  app.post('/api/v1/sessions', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const rawMode = String(req.body?.routingMode || 'privacy').toLowerCase();
      if (!['direct', 'privacy', 'normal'].includes(rawMode)) {
        res.status(400).json({ error: 'routingMode must be "privacy", "direct", or "normal".' });
        return;
      }
      const ttlMinutes = req.body?.ttlMinutes ? Number(req.body.ttlMinutes) : undefined;
      const isGhost = Boolean(req.body?.isGhost);
      const isCleanRoom = Boolean(req.body?.isCleanRoom);
      const isDecoy = Boolean(req.body?.isDecoy);
      const maskId = req.body?.maskId ? String(req.body.maskId) : null;
      const worldId = req.body?.worldId ? String(req.body.worldId) : null;
      if (maskId) {
        const ownedMasks = continuity.listMasks(req.auth!.user.id);
        if (!ownedMasks.some((m) => m.id === maskId)) {
          res.status(403).json({ error: 'Selected ROOH MASK profile is not owned by this ROOH ID.' });
          return;
        }
      }
      let worldDefaultPolicy: Partial<PermissionCorePolicy> | undefined;
      if (worldId) {
        const ownedWorld = ultimate.getOwnedWorld(req.auth!.user.id, worldId);
        if (!ownedWorld) {
          res.status(403).json({ error: 'Selected ROOH WORLD profile is not owned by this ROOH ID.' });
          return;
        }
        worldDefaultPolicy = ownedWorld.permissionPolicy;
      }
      const silencePolicy = {
        ...(worldDefaultPolicy || {}),
        ...((req.body?.silencePolicy as Partial<SilencePolicy> | undefined) || {}),
      };
      const session = await sessionManager.createSession({
        user: req.auth!.user,
        device: req.auth!.device,
        routingMode: rawMode as RoutingMode,
        ttlMinutes,
        isGhost,
        isCleanRoom,
        isDecoy,
        maskId,
        worldId,
        silencePolicy,
      });
      res.status(201).json({ session });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Session allocation failed.' });
    }
  });

  app.get('/api/v1/sessions', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ sessions: sessionManager.getSessionsForUser(req.auth!.user.id) });
  });

  app.get('/api/v1/sessions/current', requireAuth, (req: AuthenticatedRequest, res) => {
    const session = sessionManager.getCurrentActiveSession(req.auth!.user.id);
    res.json({ session });
  });

  app.get('/api/v1/sessions/:sessionId/status', requireAuth, (req: AuthenticatedRequest, res) => {
    const session = sessionManager.getOwnedSession(req.params.sessionId, req.auth!.user.id);
    if (!session) {
      res.status(404).json({ error: 'Session not found or access denied.' });
      return;
    }
    res.json({
      session,
      activeStreams: sessionGateway.getActiveConnectionCount(session.id),
    });
  });

  app.post('/api/v1/sessions/:sessionId/connect-ticket', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const ticket = sessionManager.createConnectTicket(req.params.sessionId, req.auth!.user.id);
      res.json(ticket);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Ticket error';
      res.status(msg.startsWith('FORBIDDEN:') ? 403 : 400).json({ error: msg });
    }
  });

  const HTTP_SESSION_COMMANDS = new Set([
    'navigate',
    'search',
    'newTab',
    'closeTab',
    'switchTab',
    'back',
    'forward',
    'reload',
    'requestDownload',
    'uploadFile',
    'updateSilencePolicy',
    'restoreSnapshot',
    'ping',
  ]);

  app.get('/api/v1/sessions/:sessionId/viewport', requireAuth, (req: AuthenticatedRequest, res) => {
    const session = sessionManager.getOwnedSession(req.params.sessionId, req.auth!.user.id);
    if (!session || session.sessionStatus !== 'active') {
      res.status(410).json({ error: 'Session expired or revoked.' });
      return;
    }
    res.json({ state: sessionGateway.getViewportState(session) });
  });

  app.post('/api/v1/sessions/:sessionId/command', requireAuth, async (req: AuthenticatedRequest, res) => {
    const session = sessionManager.getOwnedSession(req.params.sessionId, req.auth!.user.id);
    if (!session || session.sessionStatus !== 'active') {
      res.status(410).json({ error: 'Session expired or revoked.' });
      return;
    }
    const cmd = req.body as ClientCommand | undefined;
    if (!cmd || typeof cmd.type !== 'string' || !HTTP_SESSION_COMMANDS.has(cmd.type)) {
      res.status(400).json({ error: 'Unsupported session command.' });
      return;
    }
    try {
      const state = await sessionGateway.executeHttpCommand(session, cmd);
      res.json({ state });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Session command failed.' });
    }
  });

  app.post('/api/v1/sessions/:sessionId/terminate', requireAuth, (req: AuthenticatedRequest, res) => {
    const terminated = sessionManager.terminateSession(req.params.sessionId, req.auth!.user.id);
    if (!terminated) {
      res.status(404).json({ error: 'Session not found or access denied.' });
      return;
    }
    res.json({ session: terminated });
  });

  // ROOH SEARCH route (Authenticated gateway, zero search query persistence)
  app.get('/api/v1/search', requireAuth, async (req, res) => {
    const query = String(req.query.q || '');
    const category = String(req.query.category || 'general') as SearchCategory;
    const safeMode: SearchSafeMode = req.query.safeMode === 'moderate' ? 'moderate' : 'off';

    const validCategories = new Set([
      'general',
      'images',
      'news',
      'science',
      'technology',
      'research',
      'privacy',
    ]);

    const payload = await searchService.search({
      query,
      category: validCategories.has(category) ? category : 'general',
      safeMode,
    });
    res.json(payload);
  });

  app.get('/api/v1/search/suggest', requireAuth, async (req, res) => {
    const query = String(req.query.q || '');
    const suggestions = await searchService.suggest(query);
    res.json({ suggestions });
  });

  // Universal Inline Media Resolver & Streaming Proxy (SSRF-safe, supports Range & HLS rewriting)
  app.post('/api/v1/media/resolve', requireAuth, async (req, res) => {
    const rawUrl = String(req.body?.url || '').trim();
    if (!rawUrl) {
      res.status(400).json({ error: 'URL is required.' });
      return;
    }
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : undefined;
    const resolved = await resolveRemoteMedia(rawUrl, token);
    if (resolved.blockedReason) {
      res.status(403).json(resolved);
      return;
    }
    res.json(resolved);
  });

  app.options('/api/v1/media/proxy', (_req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Range, Authorization, Content-Type');
    res.setHeader('Access-Control-Expose-Headers', 'Content-Range, Content-Length, Accept-Ranges');
    res.status(204).end();
  });

  app.get('/api/v1/media/proxy', async (req, res) => {
    const header = req.headers.authorization || '';
    const queryToken = typeof req.query.token === 'string' ? req.query.token.trim() : '';
    const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : queryToken;
    if (!token || !identity.verifyAccessToken(token)) {
      res.status(401).json({ error: 'Unauthorized: Valid ROOH access token required.' });
      return;
    }

    const rawUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
    const verdict = validateDestinationUrl(rawUrl, 'normal');
    if (!verdict.allowed || verdict.isInternalRoute) {
      res.status(403).json({ error: verdict.reason || 'Blocked destination URL.' });
      return;
    }

    if (!(await verifyPublicHostname(verdict.hostname))) {
      res.status(403).json({ error: 'Private or reserved IP targets are blocked by SSRF policy.' });
      return;
    }

    const rawReferer = typeof req.query.referer === 'string' ? req.query.referer.trim() : '';
    let customReferer = '';
    if (rawReferer) {
      try {
        const refParsed = new URL(rawReferer);
        if (refParsed.protocol === 'http:' || refParsed.protocol === 'https:') {
          customReferer = refParsed.origin + '/';
        }
      } catch {
        // Ignore malformed referer
      }
    }

    try {
      let currentUrl = verdict.normalizedUrl;
      let upstream: globalThis.Response | null = null;
      const baseHeaders: Record<string, string> = {
        'User-Agent': BROWSER_USER_AGENT,
        Accept: '*/*',
        'Accept-Language': 'en-US,en;q=0.9',
        Referer: customReferer || `${new URL(currentUrl).origin}/`,
        Origin: customReferer ? new URL(customReferer).origin : new URL(currentUrl).origin,
        Cookie: 'age_verified=1; accessAgeDisclaimerPH=1; over18=1; ageGate=1; cookie_warning=1; age_check=1',
      };
      if (req.headers.range) {
        baseHeaders.Range = String(req.headers.range);
      }

      const fetchWithRedirects = async (startUrl: string, headers: Record<string, string>) => {
        let urlCursor = startUrl;
        let lastRes: globalThis.Response | null = null;
        for (let hops = 0; hops < 5; hops += 1) {
          lastRes = await fetch(urlCursor, {
            redirect: 'manual',
            signal: AbortSignal.timeout(15000),
            headers,
          });
          if (lastRes.status >= 300 && lastRes.status < 400) {
            const loc = lastRes.headers.get('location');
            if (!loc) break;
            const nextUrl = new URL(loc, urlCursor).toString();
            const hopVerdict = validateDestinationUrl(nextUrl, 'normal');
            if (!hopVerdict.allowed || !(await verifyPublicHostname(hopVerdict.hostname))) {
              return { blocked: true as const, res: null, finalUrl: nextUrl };
            }
            urlCursor = hopVerdict.normalizedUrl;
            continue;
          }
          break;
        }
        return { blocked: false as const, res: lastRes, finalUrl: urlCursor };
      };

      const firstTry = await fetchWithRedirects(currentUrl, baseHeaders);
      if (firstTry.blocked) {
        res.status(403).json({ error: 'Redirect target blocked by SSRF isolation policy.' });
        return;
      }
      upstream = firstTry.res;
      currentUrl = firstTry.finalUrl;

      // Retry once without Referer/Origin if upstream rejected hotlink check (401/403)
      if (upstream && (upstream.status === 401 || upstream.status === 403)) {
        const noRefHeaders = { ...baseHeaders };
        delete noRefHeaders.Referer;
        delete noRefHeaders.Origin;
        const retryTry = await fetchWithRedirects(verdict.normalizedUrl, noRefHeaders);
        if (!retryTry.blocked && retryTry.res && retryTry.res.ok) {
          upstream = retryTry.res;
          currentUrl = retryTry.finalUrl;
        }
      }

      if (!upstream) {
        res.status(502).json({ error: 'No response from upstream media host.' });
        return;
      }

      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Expose-Headers', 'Content-Range, Content-Length, Accept-Ranges');
      res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');

      if (!upstream.ok && upstream.status !== 206) {
        res.status(upstream.status >= 400 ? upstream.status : 502).json({
          error: `Upstream media host returned HTTP ${upstream.status}.`,
        });
        return;
      }

      const contentType = (upstream.headers.get('content-type') || 'application/octet-stream').toLowerCase();
      const isHls =
        contentType.includes('mpegurl') ||
        currentUrl.toLowerCase().includes('.m3u8');
      const isDash =
        contentType.includes('dash+xml') ||
        currentUrl.toLowerCase().includes('.mpd');

      if (isHls) {
        const manifestText = await upstream.text();
        if (detectDrmInManifest(manifestText)) {
          res.status(422).json({ error: 'DRM-protected content unsupported.' });
          return;
        }
        const rewritten = rewriteHlsManifest(manifestText, currentUrl, token, customReferer || currentUrl);
        res.status(200);
        res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
        res.setHeader('Cache-Control', 'no-store');
        res.send(rewritten);
        return;
      }

      if (isDash) {
        const mpdText = await upstream.text();
        if (detectDrmInManifest(mpdText)) {
          res.status(422).json({ error: 'DRM-protected content unsupported.' });
          return;
        }
        res.status(200);
        res.setHeader('Content-Type', 'application/dash+xml');
        res.setHeader('Cache-Control', 'no-store');
        res.send(mpdText);
        return;
      }

      res.status(upstream.status);
      const hasContentEncoding = Boolean(upstream.headers.get('content-encoding'));
      const passHeaders = hasContentEncoding
        ? ['content-type', 'content-range', 'accept-ranges']
        : ['content-type', 'content-length', 'content-range', 'accept-ranges'];
      for (const h of passHeaders) {
        const val = upstream.headers.get(h);
        if (val) res.setHeader(h, val);
      }
      if (!upstream.headers.get('accept-ranges')) {
        res.setHeader('Accept-Ranges', 'bytes');
      }
      res.setHeader('Cache-Control', 'private, max-age=300');

      if (!upstream.body) {
        res.end();
        return;
      }

      const nodeStream = Readable.fromWeb(upstream.body as unknown as import('node:stream/web').ReadableStream);
      req.on('close', () => {
        nodeStream.destroy();
      });
      nodeStream.on('error', () => {
        if (!res.headersSent) res.status(502).end();
        else res.end();
      });
      nodeStream.pipe(res);
    } catch (err) {
      if (!res.headersSent) {
        res.status(504).json({ error: err instanceof Error ? err.message : 'Upstream media proxy timed out.' });
      }
    }
  });

  // ROOH GUARD routes (Authoritative backend security states)
  app.get('/api/v1/guard/status', requireAuth, (req: AuthenticatedRequest, res) => {
    const user = req.auth!.user;
    const authenticators = identity.getAuthenticators(user.id).filter((a) => !a.revokedAt);
    const devices = identity.getDevices(user.id);
    const activeSession = sessionManager.getCurrentActiveSession(user.id);
    const connectedStreams = activeSession
      ? sessionGateway.getActiveConnectionCount(activeSession.id)
      : 0;

    res.json({
      user,
      passkeysCount: authenticators.length,
      authenticators,
      devices,
      activeSession,
      isolationPolicy: {
        nonRoot: true,
        privileged: false,
        dockerSocketMounted: false,
        persistentHistory: false,
        persistentCookiesAfterExit: false,
        privateNetworkBlocked: true,
        metadataEndpointBlocked: true,
        torFallbackDisabled: true,
      },
      watchtower: continuity.getWatchtowerTelemetry(user.id),
      connectionState: !activeSession
        ? 'no-session'
        : connectedStreams > 0
          ? 'connected'
          : 'disconnected',
    });
  });

  app.get('/api/v1/guard/events', requireAuth, (req: AuthenticatedRequest, res) => {
    const events = audit.getEventsForUser(req.auth!.user.id, 50);
    res.json({ events });
  });

  app.post('/api/v1/guard/revoke-session', requireAuth, (req: AuthenticatedRequest, res) => {
    const sessionId = String(req.body?.sessionId || '');
    const target = sessionId
      ? sessionManager.terminateSession(sessionId, req.auth!.user.id, 'Revoked via ROOH GUARD')
      : (() => {
          const current = sessionManager.getCurrentActiveSession(req.auth!.user.id);
          return current
            ? sessionManager.terminateSession(current.id, req.auth!.user.id, 'Revoked via ROOH GUARD')
            : null;
        })();

    if (!target) {
      res.status(404).json({ error: 'No active owned session found to revoke.' });
      return;
    }
    res.json({ session: target });
  });

  // ROOH PANIC — Emergency session termination, state purge & credential revocation
  app.post('/api/v1/guard/panic', requireAuth, (req: AuthenticatedRequest, res) => {
    const userId = req.auth!.user.id;
    const purgeSavedData = Boolean(req.body?.purgeSavedData);
    const terminatedSessions = sessionManager.terminateAllUserSessions(
      userId,
      'ROOH PANIC emergency reset triggered'
    );
    const purgeSummary = continuity.executePanicPurgeForUser(userId, purgeSavedData);
    const ultimatePurge = ultimate.executeUltimatePanicPurge(userId, purgeSavedData);
    const identitySummary = identity.revokeAllForPanic(userId, {
      currentDeviceId: req.auth!.device.id,
      includeCurrentToken: req.body?.revokeAllTokens !== false,
      revokeAllDevices: req.body?.revokeAllDevices !== false,
    });

    res.json({
      panicked: true,
      terminatedSessions,
      ...purgeSummary,
      ...ultimatePurge,
      ...identitySummary,
    });
  });

  // ==================== ROOH V2 DOWNLOAD VAULT ====================
  app.get('/api/v1/v2/downloads/quarantine', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ items: downloadVault.listForUser(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/downloads/quarantine', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { sessionId, filename, declaredMime, sizeBytes, sampleBytesBase64 } = req.body || {};
      const owned = sessionId ? sessionManager.getOwnedSession(String(sessionId), req.auth!.user.id) : null;
      if (owned?.isCleanRoom || owned?.isDecoy) {
        res.status(403).json({
          error: owned.isDecoy
            ? 'Downloads are prohibited inside ROOH DECOY disposable inspection sessions.'
            : 'Downloads are prohibited inside ROOH CLEAN ROOM sessions.',
        });
        return;
      }
      const item = downloadVault.quarantineDownload({
        userId: req.auth!.user.id,
        sessionId: owned?.id || String(sessionId || 'direct-check'),
        filename: String(filename || 'download.bin'),
        declaredMime: String(declaredMime || 'application/octet-stream'),
        sizeBytes: typeof sizeBytes === 'number' ? sizeBytes : undefined,
        sampleBytesBase64: typeof sampleBytesBase64 === 'string' ? sampleBytesBase64 : undefined,
      });
      res.status(201).json({ item });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Download inspection failed.' });
    }
  });

  app.post('/api/v1/v2/downloads/quarantine/:itemId/resolve', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const action = String(req.body?.action || '').toLowerCase();
      if (!['approve', 'reject', 'purge'].includes(action)) {
        res.status(400).json({ error: 'action must be "approve", "reject", or "purge".' });
        return;
      }
      const item = downloadVault.resolveItem(
        req.auth!.user.id,
        req.params.itemId,
        action as 'approve' | 'reject' | 'purge'
      );
      if (!item) {
        res.status(404).json({ error: 'Quarantined download record not found.' });
        return;
      }
      res.json({ item });
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Unable to resolve quarantine item.' });
    }
  });

  // ==================== ROOH V2 MASK ====================
  app.get('/api/v1/v2/masks', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ masks: continuity.listMasks(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/masks', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { label, domainScope, userAgentProfile } = req.body || {};
      const validUa = new Set(['firefox-linux', 'firefox-windows', 'firefox-android']);
      const ua = validUa.has(String(userAgentProfile))
        ? (String(userAgentProfile) as MaskProfile['userAgentProfile'])
        : 'firefox-linux';
      const mask = continuity.createMask({
        userId: req.auth!.user.id,
        label: String(label || ''),
        domainScope: domainScope ? String(domainScope) : undefined,
        userAgentProfile: ua,
      });
      res.status(201).json({ mask });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to create ROOH MASK.' });
    }
  });

  app.delete('/api/v1/v2/masks/:maskId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = continuity.deleteMask(req.auth!.user.id, req.params.maskId);
    if (!ok) {
      res.status(404).json({ error: 'ROOH MASK profile not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH V2 INTELLIGENCE (OPT-IN ONLY) ====================
  app.post('/api/v1/intelligence/analyze', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const body = req.body || {};
      const explicitConsent = body.explicitConsent === true;
      const session = body.sessionId
        ? sessionManager.getOwnedSession(String(body.sessionId), req.auth!.user.id)
        : null;
      const result = await intelligence.analyzePageWithConsent({
        userId: req.auth!.user.id,
        explicitConsent,
        url: String(body.url || ''),
        title: String(body.title || ''),
        textContent: String(body.textContent || ''),
        question: body.question ? String(body.question) : undefined,
        isGhost: session?.isGhost,
        isCleanRoom: session?.isCleanRoom,
      });
      res.json({ analysis: result });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'ROOH INTELLIGENCE failed.';
      const status = msg.includes('Explicit consent')
        ? 403
        : msg.includes('GEMINI_API_KEY')
          ? 503
          : 400;
      res.status(status).json({ error: msg });
    }
  });

  // ==================== ROOH V2 TIME MACHINE ====================
  app.get('/api/v1/v2/time-machine', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ snapshots: continuity.listSnapshots(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/time-machine', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { sessionId, page, ttlMinutes } = req.body || {};
      const session = sessionId
        ? sessionManager.getOwnedSession(String(sessionId), req.auth!.user.id)
        : sessionManager.getCurrentActiveSession(req.auth!.user.id);
      if (!session) {
        res.status(404).json({ error: 'Active owned session required to save a Time Machine snapshot.' });
        return;
      }
      const targetPage = (page as RemotePageContent | undefined) || sessionGateway.getActivePage(session.id);
      if (!targetPage) {
        res.status(400).json({ error: 'No loaded page state available to snapshot.' });
        return;
      }
      const snapshot = continuity.saveTimeMachineSnapshot({
        userId: req.auth!.user.id,
        sessionId: session.id,
        isGhost: session.isGhost,
        isCleanRoom: session.isCleanRoom,
        page: targetPage,
        ttlMinutes: typeof ttlMinutes === 'number' ? ttlMinutes : undefined,
      });
      res.status(201).json({ snapshot });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Snapshot creation rejected.' });
    }
  });

  app.get('/api/v1/v2/time-machine/:snapshotId', requireAuth, (req: AuthenticatedRequest, res) => {
    const snapshot = continuity.getSnapshot(req.auth!.user.id, req.params.snapshotId);
    if (!snapshot) {
      res.status(404).json({ error: 'Snapshot not found or expired.' });
      return;
    }
    res.json({ snapshot });
  });

  app.delete('/api/v1/v2/time-machine/:snapshotId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = continuity.deleteSnapshot(req.auth!.user.id, req.params.snapshotId);
    if (!ok) {
      res.status(404).json({ error: 'Snapshot not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH V2 MEMORY ====================
  app.get('/api/v1/v2/memory', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ notes: continuity.listMemoryNotes(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/memory', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { title, sourceUrl, tags, contentText, isEncrypted } = req.body || {};
      const note = continuity.createMemoryNote({
        userId: req.auth!.user.id,
        title: String(title || ''),
        sourceUrl: sourceUrl ? String(sourceUrl) : '',
        tags: Array.isArray(tags) ? tags.map(String) : [],
        contentText: String(contentText || ''),
        isEncrypted: Boolean(isEncrypted),
      });
      res.status(201).json({ note });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save Memory note.' });
    }
  });

  app.delete('/api/v1/v2/memory/:noteId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = continuity.deleteMemoryNote(req.auth!.user.id, req.params.noteId);
    if (!ok) {
      res.status(404).json({ error: 'Memory note not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH V2 SESSION VAULT ====================
  app.get('/api/v1/v2/session-vault', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ backups: continuity.listSessionVaultBackups(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/session-vault', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { label, encryptedBlob, nonce, kdfSalt } = req.body || {};
      const backup = continuity.saveSessionVaultBackup({
        userId: req.auth!.user.id,
        label: String(label || 'Session Config'),
        encryptedBlob: String(encryptedBlob || ''),
        nonce: String(nonce || ''),
        kdfSalt: String(kdfSalt || ''),
      });
      res.status(201).json({ backup });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save encrypted backup.' });
    }
  });

  app.delete('/api/v1/v2/session-vault/:backupId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = continuity.deleteSessionVaultBackup(req.auth!.user.id, req.params.backupId);
    if (!ok) {
      res.status(404).json({ error: 'Session vault backup not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH V2 BRIDGE ====================
  app.get('/api/v1/v2/bridge/handoffs', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ handoffs: continuity.listBridgeHandoffs(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/bridge/handoffs', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { sessionId, targetDeviceId, activeUrl, stateJson } = req.body || {};
      const session = sessionId
        ? sessionManager.getOwnedSession(String(sessionId), req.auth!.user.id)
        : sessionManager.getCurrentActiveSession(req.auth!.user.id);
      if (!session || session.sessionStatus !== 'active') {
        res.status(404).json({ error: 'Active session required to create a ROOH BRIDGE handoff.' });
        return;
      }
      if (session.isGhost || session.isCleanRoom) {
        res.status(403).json({ error: 'Ghost and Clean Room sessions cannot be bridged across devices.' });
        return;
      }
      const created = continuity.createBridgeHandoff({
        userId: req.auth!.user.id,
        sourceSessionId: session.id,
        sourceDeviceId: req.auth!.device.id,
        targetDeviceId: targetDeviceId ? String(targetDeviceId) : null,
        routingMode: session.routingMode,
        activeUrl: String(activeUrl || sessionGateway.getActivePage(session.id)?.finalUrl || 'rooh://home'),
        stateJson: typeof stateJson === 'object' && stateJson ? stateJson : {},
      });
      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to create Bridge handoff.' });
    }
  });

  app.post('/api/v1/v2/bridge/handoffs/claim', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const handoffCode = String(req.body?.handoffCode || '');
      const claimed = continuity.claimBridgeHandoff({
        userId: req.auth!.user.id,
        claimingDeviceId: req.auth!.device.id,
        handoffCode,
      });
      res.json({ ticket: claimed });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to claim Bridge handoff.' });
    }
  });

  app.delete('/api/v1/v2/bridge/handoffs/:handoffId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = continuity.revokeBridgeHandoff(req.auth!.user.id, req.params.handoffId);
    if (!ok) {
      res.status(404).json({ error: 'Bridge handoff not found or already revoked.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH WORLDS ====================
  app.get('/api/v1/v2/worlds', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ worlds: ultimate.listWorlds(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/worlds', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { name, description, colorTag, defaultRoutingMode, permissionPolicy } = req.body || {};
      const world = ultimate.createWorld({
        userId: req.auth!.user.id,
        name: String(name || ''),
        description: description ? String(description) : undefined,
        colorTag: colorTag ? String(colorTag) : undefined,
        defaultRoutingMode: defaultRoutingMode ? (String(defaultRoutingMode) as RoutingMode) : 'privacy',
        permissionPolicy: permissionPolicy as Partial<PermissionCorePolicy> | undefined,
      });
      res.status(201).json({ world });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to create ROOH WORLD.' });
    }
  });

  app.delete('/api/v1/v2/worlds/:worldId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = ultimate.deleteWorld(req.auth!.user.id, req.params.worldId);
    if (!ok) {
      res.status(404).json({ error: 'ROOH WORLD workspace not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH ARCHIVE ====================
  app.get('/api/v1/v2/archive', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ archives: ultimate.listArchives(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/archive', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { sessionId, page, annotation, tags } = req.body || {};
      const session = sessionId
        ? sessionManager.getOwnedSession(String(sessionId), req.auth!.user.id)
        : sessionManager.getCurrentActiveSession(req.auth!.user.id);
      if (!session) {
        res.status(404).json({ error: 'Active owned session required to save to ROOH ARCHIVE.' });
        return;
      }
      const targetPage = (page as RemotePageContent | undefined) || sessionGateway.getActivePage(session.id);
      if (!targetPage) {
        res.status(400).json({ error: 'No loaded page state available to archive.' });
        return;
      }
      const archive = ultimate.saveArchive({
        userId: req.auth!.user.id,
        sessionId: session.id,
        worldId: session.worldId,
        isGhost: session.isGhost,
        isCleanRoom: session.isCleanRoom,
        isDecoy: session.isDecoy,
        page: targetPage,
        annotation: annotation ? String(annotation) : '',
        tags: Array.isArray(tags) ? tags.map(String) : [],
      });
      res.status(201).json({ archive });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to archive webpage.' });
    }
  });

  app.get('/api/v1/v2/archive/:archiveId', requireAuth, (req: AuthenticatedRequest, res) => {
    const archive = ultimate.getArchive(req.auth!.user.id, req.params.archiveId);
    if (!archive) {
      res.status(404).json({ error: 'Archive record not found.' });
      return;
    }
    res.json({ archive });
  });

  app.patch('/api/v1/v2/archive/:archiveId', requireAuth, (req: AuthenticatedRequest, res) => {
    const updated = ultimate.updateArchiveAnnotation(
      req.auth!.user.id,
      req.params.archiveId,
      String(req.body?.annotation || ''),
      Array.isArray(req.body?.tags) ? req.body.tags.map(String) : undefined
    );
    if (!updated) {
      res.status(404).json({ error: 'Archive record not found.' });
      return;
    }
    res.json({ archive: updated });
  });

  app.delete('/api/v1/v2/archive/:archiveId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = ultimate.deleteArchive(req.auth!.user.id, req.params.archiveId);
    if (!ok) {
      res.status(404).json({ error: 'Archive record not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH ATLAS ====================
  app.post('/api/v1/v2/atlas', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const url = String(req.body?.url || '').trim();
      if (!url) {
        res.status(400).json({ error: 'Public URL or domain is required for ROOH ATLAS.' });
        return;
      }
      const report = await inspectPublicDomainAtlas({
        url,
        userId: req.auth!.user.id,
        audit,
      });
      res.json({ report });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'ROOH ATLAS inspection failed.';
      res.status(msg.includes('SSRF') || msg.includes('Private') ? 403 : 400).json({ error: msg });
    }
  });

  // ==================== ROOH SIGNAL ====================
  app.get('/api/v1/v2/signal', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ monitors: signalService.listMonitors(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/signal', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const { url, label } = req.body || {};
      const monitor = await signalService.createMonitor({
        userId: req.auth!.user.id,
        url: String(url || ''),
        label: label ? String(label) : undefined,
      });
      res.status(201).json({ monitor });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to register ROOH SIGNAL monitor.';
      res.status(msg.includes('SSRF') || msg.includes('Private') ? 403 : 400).json({ error: msg });
    }
  });

  app.post('/api/v1/v2/signal/:monitorId/check', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const monitor = await signalService.checkMonitor(req.auth!.user.id, req.params.monitorId);
      if (!monitor) {
        res.status(404).json({ error: 'ROOH SIGNAL monitor not found.' });
        return;
      }
      res.json({ monitor });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Signal check failed.' });
    }
  });

  app.delete('/api/v1/v2/signal/:monitorId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = signalService.deleteMonitor(req.auth!.user.id, req.params.monitorId);
    if (!ok) {
      res.status(404).json({ error: 'ROOH SIGNAL monitor not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH COMPARE ====================
  app.post('/api/v1/v2/compare', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const { leftArchiveId, rightArchiveId, leftSnapshotId, rightSnapshotId, leftUrl, rightUrl, leftPage, rightPage } =
        req.body || {};

      const resolveSide = async (
        archiveId?: string,
        snapshotId?: string,
        url?: string,
        inlinePage?: RemotePageContent,
        fallbackLabel = 'Target'
      ): Promise<{ label: string; page: RemotePageContent }> => {
        if (inlinePage && inlinePage.title) {
          return { label: inlinePage.title, page: inlinePage };
        }
        if (archiveId) {
          const arc = ultimate.getArchive(req.auth!.user.id, archiveId);
          if (!arc?.content) throw new Error(`Archive ${archiveId} not found.`);
          return { label: `Archive: ${arc.title}`, page: arc.content };
        }
        if (snapshotId) {
          const snap = continuity.getSnapshot(req.auth!.user.id, snapshotId);
          if (!snap?.content) throw new Error(`Snapshot ${snapshotId} not found.`);
          return { label: `Snapshot: ${snap.title}`, page: snap.content };
        }
        if (url) {
          const fetched = await sessionGateway.inspectPublicUrlAsPage(url, req.auth!.user.id);
          if (fetched.blockedReason) throw new Error(fetched.blockedReason);
          return { label: fetched.finalUrl || url, page: fetched };
        }
        throw new Error(`Missing comparison source for ${fallbackLabel}.`);
      };

      const left = await resolveSide(leftArchiveId, leftSnapshotId, leftUrl, leftPage, 'Left');
      const right = await resolveSide(rightArchiveId, rightSnapshotId, rightUrl, rightPage, 'Right');

      const diff = comparePageSnapshots({
        leftLabel: left.label,
        rightLabel: right.label,
        left: left.page,
        right: right.page,
      });
      res.json({ diff });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Page comparison failed.' });
    }
  });

  // ==================== ROOH COMMAND ====================
  app.post('/api/v1/v2/command', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const { command, hasExplicitAiConsent } = req.body || {};
      const interpretation = await commandService.interpretCommand({
        userId: req.auth!.user.id,
        command: String(command || ''),
        hasExplicitAiConsent: Boolean(hasExplicitAiConsent),
      });
      res.json({ interpretation });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to interpret command.' });
    }
  });

  // ==================== ROOH CAPSULE ====================
  app.get('/api/v1/v2/capsules', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ capsules: ultimate.listCapsules(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/capsules', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { title, description, encryptedPayload, nonce, kdfSalt, itemCount } = req.body || {};
      const capsule = ultimate.createCapsule({
        userId: req.auth!.user.id,
        title: String(title || ''),
        description: description ? String(description) : undefined,
        encryptedPayload: String(encryptedPayload || ''),
        nonce: String(nonce || ''),
        kdfSalt: String(kdfSalt || ''),
        itemCount: Number(itemCount || 0),
      });
      res.status(201).json({ capsule });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save Research Capsule.' });
    }
  });

  app.delete('/api/v1/v2/capsules/:capsuleId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = ultimate.deleteCapsule(req.auth!.user.id, req.params.capsuleId);
    if (!ok) {
      res.status(404).json({ error: 'Research Capsule not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH OFFLINE ====================
  app.get('/api/v1/v2/offline', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ packages: ultimate.listOfflinePackages(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/offline', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { title, sourceUrl, contentType, sizeBytes, cipherAlgorithm, encryptedEnvelopeJson } = req.body || {};
      const pkg = ultimate.saveOfflinePackage({
        userId: req.auth!.user.id,
        title: String(title || ''),
        sourceUrl: String(sourceUrl || ''),
        contentType: contentType ? String(contentType) : undefined,
        sizeBytes: Number(sizeBytes || 0),
        cipherAlgorithm,
        encryptedEnvelopeJson: String(encryptedEnvelopeJson || ''),
      });
      res.status(201).json({ pkg });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save encrypted offline package.' });
    }
  });

  app.delete('/api/v1/v2/offline/:offlineId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = ultimate.deleteOfflinePackage(req.auth!.user.id, req.params.offlineId);
    if (!ok) {
      res.status(404).json({ error: 'Offline package not found.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH DROP ====================
  app.get('/api/v1/v2/drop', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ drops: ultimate.listDrops(req.auth!.user.id) });
  });

  app.post('/api/v1/v2/drop', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { targetDeviceId, filename, mimeType, sizeBytes, encryptedBlob, nonce, sha256, maxClaims, ttlMinutes } =
        req.body || {};
      const drop = ultimate.createDrop({
        userId: req.auth!.user.id,
        senderDeviceId: req.auth!.device.id,
        targetDeviceId: targetDeviceId ? String(targetDeviceId) : null,
        filename: String(filename || ''),
        mimeType: mimeType ? String(mimeType) : undefined,
        sizeBytes: Number(sizeBytes || 0),
        encryptedBlob: String(encryptedBlob || ''),
        nonce: String(nonce || ''),
        sha256: sha256 ? String(sha256) : undefined,
        maxClaims: typeof maxClaims === 'number' ? maxClaims : undefined,
        ttlMinutes: typeof ttlMinutes === 'number' ? ttlMinutes : undefined,
      });
      res.status(201).json({ drop });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to create ROOH DROP.' });
    }
  });

  app.post('/api/v1/v2/drop/:dropId/claim', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const drop = ultimate.claimDrop({
        userId: req.auth!.user.id,
        dropId: req.params.dropId,
        claimingDeviceId: req.auth!.device.id,
      });
      res.json({ drop });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to claim ROOH DROP.' });
    }
  });

  app.delete('/api/v1/v2/drop/:dropId', requireAuth, (req: AuthenticatedRequest, res) => {
    const ok = ultimate.revokeDrop(req.auth!.user.id, req.params.dropId);
    if (!ok) {
      res.status(404).json({ error: 'ROOH DROP not found or already revoked.' });
      return;
    }
    res.json({ success: true });
  });

  // ==================== ROOH TRANSPARENCY ====================
  app.get('/api/v1/transparency/report', requireAuth, (req: AuthenticatedRequest, res) => {
    const activeSession = sessionManager.getCurrentActiveSession(req.auth!.user.id);
    const report = ultimate.getTransparencyReport(req.auth!.user.id, activeSession);
    res.json({ report });
  });

  // ROOH CLOUD Zero-Knowledge Vault routes (stores ONLY opaque IDs, wrapped DEKs, & ciphertext)
  app.get('/api/v1/vault/config', requireAuth, (req: AuthenticatedRequest, res) => {
    const config = vaultService.getConfig(req.auth!.user.id);
    res.json({ config });
  });

  app.put('/api/v1/vault/config', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const {
        kdfSalt,
        kdfParams,
        encryptedMasterKey,
        masterKeyNonce,
        encryptedRecoveryCheck,
        recoveryCheckNonce,
        keyVersion,
      } = req.body || {};
      if (!kdfSalt || !encryptedMasterKey || !masterKeyNonce || !encryptedRecoveryCheck || !recoveryCheckNonce) {
        res.status(400).json({ error: 'All encrypted key-wrapping envelope fields are required.' });
        return;
      }
      const config = vaultService.saveConfig({
        userId: req.auth!.user.id,
        kdfSalt: String(kdfSalt),
        kdfParams: String(kdfParams || 'argon2id-t2-m16384-p1'),
        encryptedMasterKey: String(encryptedMasterKey),
        masterKeyNonce: String(masterKeyNonce),
        encryptedRecoveryCheck: String(encryptedRecoveryCheck),
        recoveryCheckNonce: String(recoveryCheckNonce),
        keyVersion: Number(keyVersion || 1),
      });
      res.json({ config });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save vault config.' });
    }
  });

  app.get('/api/v1/vault/objects', requireAuth, (req: AuthenticatedRequest, res) => {
    const objects = vaultService.listObjects(req.auth!.user.id);
    res.json({ objects });
  });

  app.post('/api/v1/vault/objects', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const body = req.body || {};
      const stored = vaultService.createObject({
        userId: req.auth!.user.id,
        opaqueObjectId: body.opaqueObjectId ? String(body.opaqueObjectId) : undefined,
        isFolder: Boolean(body.isFolder),
        encryptedSize: Number(body.encryptedSize || 0),
        paddedSize: Number(body.paddedSize || body.encryptedSize || 0),
        chunkCount: Number(body.chunkCount || 1),
        keyVersion: Number(body.keyVersion || 1),
        containerVersion: body.containerVersion ? String(body.containerVersion) : 'ROOH-V1',
        encryptedMetadataBlob: String(body.encryptedMetadataBlob || ''),
        encryptedMetadataNonce: String(body.encryptedMetadataNonce || ''),
        wrappedDek: String(body.wrappedDek || ''),
        wrappedDekNonce: String(body.wrappedDekNonce || ''),
        ciphertextB64: String(body.ciphertextB64 || ''),
      });
      res.status(201).json({ object: stored });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to store encrypted object.' });
    }
  });

  app.get('/api/v1/vault/objects/:objectId', requireAuth, (req: AuthenticatedRequest, res) => {
    const found = vaultService.getObject(req.auth!.user.id, req.params.objectId);
    if (!found) {
      res.status(404).json({ error: 'Opaque vault object not found.' });
      return;
    }
    res.json({ object: found });
  });

  app.patch('/api/v1/vault/objects/:objectId', requireAuth, (req: AuthenticatedRequest, res) => {
    const updated = vaultService.updateFlags(req.auth!.user.id, req.params.objectId, {
      isFavorite: req.body?.isFavorite,
      isDeleted: req.body?.isDeleted,
    });
    if (!updated) {
      res.status(404).json({ error: 'Opaque vault object not found.' });
      return;
    }
    res.json({ object: updated });
  });

  app.delete('/api/v1/vault/objects/:objectId', requireAuth, (req: AuthenticatedRequest, res) => {
    const deleted = vaultService.deleteObjectPermanently(req.auth!.user.id, req.params.objectId);
    if (!deleted) {
      res.status(404).json({ error: 'Opaque vault object not found.' });
      return;
    }
    res.json({ success: true });
  });

  // Guarantee JSON errors on unmatched API endpoints
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  return {
    app,
    db,
    audit,
    identity,
    sessionManager,
    searchService,
    sessionGateway,
    vaultService,
    downloadVault,
    intelligence,
    continuity,
    ultimate,
    signalService,
    commandService,
  };
}
