export type RoutingMode = 'direct' | 'privacy' | 'normal';

export type SearchEngineId = 'duckduckgo' | 'brave' | 'searxng';

export type SessionStatus = 'provisioning' | 'active' | 'expired' | 'terminated';

export type AccountStatus = 'active' | 'suspended';

export type SearchCategory =
  | 'general'
  | 'images'
  | 'news'
  | 'science'
  | 'technology'
  | 'research'
  | 'privacy';

export type SearchSafeMode = 'off' | 'moderate';

export interface PermissionCorePolicy {
  notifications: 'deny' | 'ask' | 'prompt';
  popups: 'deny' | 'allow';
  geolocation: 'deny' | 'ask';
  camera: 'deny' | 'ask';
  microphone: 'deny' | 'ask';
  clipboard: 'restricted' | 'ask';
  downloads?: 'quarantine' | 'deny' | 'ask';
}

export type SilencePolicy = PermissionCorePolicy;

export interface PrivacyLensReport {
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  trackersDetected: string[];
  trackerScriptsCount: number;
  thirdPartyDomains: string[];
  trackingPixelsCount: number;
  fingerprintingApis: string[];
  thirdPartyFramesCount: number;
  cookiesHeaderDetected: boolean;
  analyzedAt: string;
}

export interface ThreatFinding {
  severity: 'info' | 'warn' | 'high' | 'critical';
  category: string;
  message: string;
}

export interface ThreatRadarReport {
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  score: number;
  findings: ThreatFinding[];
  blockedRecommended: boolean;
  analyzedAt: string;
}

export interface DownloadQuarantineRecord {
  id: string;
  userId: string;
  sessionId: string;
  filename: string;
  declaredMime: string;
  detectedMime: string;
  sizeBytes: number;
  sha256: string;
  riskLevel: 'safe' | 'suspicious' | 'malicious';
  riskReasons: string[];
  status: 'quarantined' | 'approved' | 'rejected' | 'purged';
  createdAt: string;
  resolvedAt: string | null;
}

export interface MaskProfile {
  id: string;
  userId: string;
  label: string;
  domainScope: string;
  userAgentProfile: 'firefox-linux' | 'firefox-windows' | 'firefox-android';
  cookieCount: number;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface TimeMachineSnapshot {
  id: string;
  userId: string;
  sessionId: string;
  url: string;
  title: string;
  summary: string;
  content?: RemotePageContent;
  snapshotHash: string;
  expiresAt: string;
  createdAt: string;
}

export interface MemoryNote {
  id: string;
  userId: string;
  title: string;
  sourceUrl: string;
  tags: string[];
  contentText: string;
  isEncrypted: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SessionVaultBackup {
  id: string;
  userId: string;
  label: string;
  encryptedBlob: string;
  nonce: string;
  kdfSalt: string;
  sha256: string;
  createdAt: string;
}

export interface BridgeHandoffTicket {
  id: string;
  userId: string;
  sourceSessionId: string;
  sourceDeviceId: string;
  targetDeviceId: string | null;
  routingMode: RoutingMode;
  activeUrl: string;
  expiresAt: string;
  claimedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface IntelligenceSummaryResult {
  url: string;
  title: string;
  model: string;
  summary: string;
  keyPoints: string[];
  safetyNotes: string[];
  consentedAt: string;
}

export interface WatchtowerTelemetry {
  activeSessionsCount: number;
  ghostSessionsCount: number;
  cleanRoomSessionsCount: number;
  decoySessionsCount: number;
  torSessionsCount: number;
  activeMasksCount: number;
  worldsCount: number;
  quarantinedDownloadsCount: number;
  blockedDownloadsCount: number;
  activeBridgeHandoffsCount: number;
  activeDropsCount: number;
  snapshotsCount: number;
  archivesCount: number;
  signalsCount: number;
  capsulesCount: number;
  offlinePackagesCount: number;
  memoryNotesCount: number;
  torGatewayConfigured: boolean;
  geminiConfigured: boolean;
  searxngConfigured: boolean;
}

export interface UserAccount {
  id: string;
  roohId: string;
  username: string;
  displayName: string;
  accountStatus: AccountStatus;
  createdAt: string;
}

export interface AuthenticatorRecord {
  id: string;
  userId: string;
  credentialId: string;
  label: string;
  transports: string[];
  signCount: number;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface DeviceRecord {
  id: string;
  userId: string;
  deviceLabel: string;
  platform: string;
  approvedAt: string | null;
  revokedAt: string | null;
}

export interface BrowserSessionRecord {
  id: string;
  userId: string;
  deviceId: string;
  containerReference: string;
  routingMode: RoutingMode;
  sessionStatus: SessionStatus;
  runtimeDriver: 'gateway-sandbox' | 'kasmvnc-docker';
  memoryLimitMb: number;
  cpuQuota: string;
  createdAt: string;
  expiresAt: string;
  terminatedAt: string | null;
  torCircuitVerified?: boolean;
  isGhost?: boolean;
  isCleanRoom?: boolean;
  isDecoy?: boolean;
  maskId?: string | null;
  worldId?: string | null;
  silencePolicy?: SilencePolicy;
}

export interface SecurityEventRecord {
  id: string;
  userId: string;
  eventType:
    | 'auth.register'
    | 'auth.login'
    | 'auth.login_failed'
    | 'auth.logout'
    | 'auth.password_reset'
    | 'auth.passkey_registered'
    | 'auth.passkey_verified'
    | 'device.approved'
    | 'device.revoked'
    | 'session.created'
    | 'session.ticket_issued'
    | 'session.terminated'
    | 'session.expired'
    | 'network.policy_blocked'
    | 'transfer.validated'
    | 'transfer.blocked'
    | 'transfer.quarantined'
    | 'transfer.quarantine_resolved'
    | 'vault.key_config_updated'
    | 'vault.object_stored'
    | 'vault.object_purged'
    | 'security.panic_executed'
    | 'intelligence.analyzed'
    | 'bridge.handoff_created'
    | 'bridge.handoff_claimed'
    | 'timemachine.snapshot_saved'
    | 'mask.created'
    | 'world.created'
    | 'archive.saved'
    | 'signal.checked'
    | 'atlas.inspected'
    | 'drop.created'
    | 'drop.claimed'
    | 'drop.revoked'
    | 'decoy.created'
    | 'command.interpreted'
    | 'capsule.created'
    | 'offline.saved';
  timestamp: string;
  outcome: 'success' | 'denied' | 'terminated';
  detail: string;
}

export interface SearchResultItem {
  id: string;
  title: string;
  url: string;
  displayDomain: string;
  snippet: string;
  category: SearchCategory;
  engineSource: string;
}

export interface DeepSearchOperators {
  site?: string;
  exactPhrases: string[];
  excludedTerms: string[];
  filetype?: string;
  intitle?: string;
  keywords: string[];
}

export interface SearchResponsePayload {
  query: string;
  category: SearchCategory;
  safeMode?: SearchSafeMode;
  engine?: SearchEngineId;
  backendEngine: 'searxng' | 'duckduckgo' | 'duckduckgo-gateway' | 'brave-api' | 'brave-web' | 'multi-web';
  directSearchUrl?: string;
  privacyNotice: string;
  parsedOperators?: DeepSearchOperators;
  results: SearchResultItem[];
}

export interface ResolvedMediaItem {
  url: string;
  proxyUrl?: string;
  kind: 'video' | 'audio' | 'image' | 'embed';
  title?: string;
  quality?: string;
  mimeType?: string;
  posterUrl?: string;
}

export interface ResolvedMediaPayload {
  inputUrl: string;
  finalUrl: string;
  kind: 'youtube' | 'video' | 'audio' | 'image' | 'embed' | 'page';
  title: string;
  summary?: string;
  contentType: string;
  primaryUrl: string;
  proxyUrl?: string;
  embedUrl?: string;
  youtubeVideoId?: string;
  videos: ResolvedMediaItem[];
  images: ResolvedMediaItem[];
  audios: ResolvedMediaItem[];
  embeds: ResolvedMediaItem[];
  blockedReason?: string;
  error?: string;
}

export interface YouTubeVideoItem {
  videoId: string;
  title: string;
  channelTitle: string;
  channelUrl?: string;
  thumbnailUrl: string;
  publishedAt?: string;
  description?: string;
  watchUrl: string;
  embedUrl: string;
  source: 'youtube-data-api' | 'youtube-oembed-feed';
}

export interface RemoteLink {
  id: string;
  text: string;
  href: string;
}

export interface RemotePageContent {
  title: string;
  url: string;
  finalUrl: string;
  statusCode: number;
  contentType: string;
  summary: string;
  headings: Array<{ level: number; text: string }>;
  paragraphs: string[];
  links: RemoteLink[];
  loadedAt: string;
  blockedReason?: string;
  isInternalPage?: boolean;
  shieldsBlockedCount?: number;
  silencedPermissionsCount?: number;
  cleanRoomApplied?: boolean;
  privacyLens?: PrivacyLensReport;
  threatRadar?: ThreatRadarReport;
  embedAllowed?: boolean;
  embedBlockedReason?: string;
  searchPayload?: SearchResponsePayload;
  youtubeVideoId?: string;
  isSocialProfile?: boolean;
  socialPlatform?: string;
  isVideoStream?: boolean;
  mediaType?: 'image' | 'video' | 'audio' | 'embed';
  imageSourceUrl?: string;
  extractedImages?: string[];
  embedUrl?: string;
  videoChannel?: string;
  videoDuration?: string;
  videoSourceUrl?: string;
  videoStreamItems?: Array<{
    title: string;
    url: string;
    dur: string;
    views: string;
    channel: string;
    isAdult?: boolean;
  }>;
}

export interface RemoteTab {
  id: string;
  title: string;
  url: string;
  history: string[];
  historyIndex: number;
  loading: boolean;
  page: RemotePageContent | null;
}

export interface TransferRecord {
  id: string;
  sessionId: string;
  direction: 'download' | 'upload';
  filename: string;
  mimeType: string;
  sizeBytes: number;
  status: 'approved' | 'blocked' | 'quarantined';
  reason?: string;
  expiresAt?: string;
  createdAt: string;
}

export interface RemoteViewportState {
  sessionId: string;
  routingMode: RoutingMode;
  torCircuitVerified?: boolean;
  isGhost?: boolean;
  isCleanRoom?: boolean;
  isDecoy?: boolean;
  maskId?: string | null;
  worldId?: string | null;
  silencePolicy?: SilencePolicy;
  activeTabId: string;
  tabs: RemoteTab[];
  clipboardPolicy: 'restricted';
  persistencePolicy: 'ephemeral-no-history';
  lastInteraction: string;
  transfers: TransferRecord[];
}

export interface GuardStatusPayload {
  user: UserAccount;
  passkeysCount: number;
  authenticators: AuthenticatorRecord[];
  devices: DeviceRecord[];
  activeSession: BrowserSessionRecord | null;
  isolationPolicy: {
    nonRoot: boolean;
    privileged: boolean;
    dockerSocketMounted: boolean;
    persistentHistory: boolean;
    persistentCookiesAfterExit: boolean;
    privateNetworkBlocked: boolean;
    metadataEndpointBlocked: boolean;
    torFallbackDisabled?: boolean;
  };
  watchtower?: WatchtowerTelemetry;
  connectionState: 'connected' | 'disconnected' | 'no-session';
}

// ==================== V2.0 ULTIMATE EXPANSION TYPES ====================

export interface WorkspaceWorld {
  id: string;
  userId: string;
  name: string;
  description: string;
  colorTag: string;
  defaultRoutingMode: RoutingMode;
  permissionPolicy: PermissionCorePolicy;
  cookieCount: number;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface TransparencyDataBucket {
  category: string;
  processedWhere: 'Browser Client' | 'Cloud Gateway' | 'External Opt-In (Gemini)';
  retentionPolicy: string;
  encryption: string;
  currentRecordCount: number;
  details: string;
}

export interface TransparencyReport {
  generatedAt: string;
  activeSessionMode: string | null;
  zeroKnowledgeItems: string[];
  cloudProcessedItems: string[];
  externalSharingState: string;
  buckets: TransparencyDataBucket[];
}

export interface AtlasReport {
  domain: string;
  normalizedUrl: string;
  dnsRecords: {
    a: string[];
    aaaa: string[];
    mx: string[];
    txt: string[];
    ns: string[];
  };
  tls: {
    issuer: string;
    subject: string;
    validFrom: string;
    validTo: string;
    protocol: string;
    sha256Fingerprint: string;
    sanCount: number;
  } | null;
  httpStatus: number;
  securityHeaders: Record<string, string>;
  outboundDomains: string[];
  inspectedAt: string;
}

export interface SignalMonitor {
  id: string;
  userId: string;
  url: string;
  label: string;
  lastStatusCode: number | null;
  lastLatencyMs: number | null;
  lastContentHash: string;
  lastTlsFingerprint: string;
  changeDetected: boolean;
  changeSummary: string;
  lastCheckedAt: string | null;
  createdAt: string;
}

export interface ArchiveRecord {
  id: string;
  userId: string;
  sessionId: string;
  worldId: string | null;
  url: string;
  title: string;
  summary: string;
  annotation: string;
  tags: string[];
  content?: RemotePageContent;
  snapshotHash: string;
  createdAt: string;
}

export interface CompareDiffResult {
  leftLabel: string;
  rightLabel: string;
  leftUrl: string;
  rightUrl: string;
  leftTitle: string;
  rightTitle: string;
  titleChanged: boolean;
  summaryChanged: boolean;
  addedParagraphs: string[];
  removedParagraphs: string[];
  unchangedCount: number;
  addedLinks: string[];
  removedLinks: string[];
  similarityPercent: number;
  comparedAt: string;
}

export interface CommandInterpretation {
  rawCommand: string;
  intent:
    | 'navigate'
    | 'search'
    | 'open_tab'
    | 'launch_session'
    | 'decoy_inspect'
    | 'switch_world'
    | 'save_archive'
    | 'open_atlas'
    | 'panic'
    | 'help';
  confidence: 'deterministic' | 'ai-assisted';
  requiresConfirmation: boolean;
  riskNote: string | null;
  summary: string;
  params: Record<string, string>;
}

export interface ResearchCapsule {
  id: string;
  userId: string;
  title: string;
  description: string;
  encryptedPayload: string;
  nonce: string;
  kdfSalt: string;
  itemCount: number;
  sha256: string;
  createdAt: string;
}

export interface OfflinePackageRecord {
  id: string;
  userId: string;
  title: string;
  sourceUrl: string;
  contentType: string;
  sizeBytes: number;
  cipherAlgorithm: 'XChaCha20-Poly1305' | 'AES-256-GCM';
  sha256: string;
  encryptedEnvelopeJson: string;
  createdAt: string;
}

export interface RoohDropRecord {
  id: string;
  userId: string;
  senderDeviceId: string;
  targetDeviceId: string | null;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  encryptedBlob: string;
  nonce: string;
  sha256: string;
  maxClaims: number;
  claimCount: number;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
}

