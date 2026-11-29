import type {
  ArchiveRecord,
  AtlasReport,
  AuthenticatorRecord,
  BridgeHandoffTicket,
  BrowserSessionRecord,
  CommandInterpretation,
  CompareDiffResult,
  DeviceRecord,
  DownloadQuarantineRecord,
  GuardStatusPayload,
  IntelligenceSummaryResult,
  MaskProfile,
  MemoryNote,
  OfflinePackageRecord,
  PermissionCorePolicy,
  RemotePageContent,
  RemoteViewportState,
  ResearchCapsule,
  ResolvedMediaPayload,
  RoohDropRecord,
  RoutingMode,
  SearchCategory,
  SearchResponsePayload,
  SearchSafeMode,
  SecurityEventRecord,
  SessionVaultBackup,
  SignalMonitor,
  SilencePolicy,
  TimeMachineSnapshot,
  TransparencyReport,
  UserAccount,
  WorkspaceWorld,
} from '../../shared/types/index.ts';

export function withProxyToken(url: string, token: string): string {
  if (!url.startsWith('/api/v1/media/proxy')) return url;
  if (url.includes('token=')) return url;
  const sep = url.includes('?') ? '&' : '?';
  return `${url}${sep}token=${encodeURIComponent(token)}`;
}

export interface AuthResponse {
  user: UserAccount;
  device: DeviceRecord;
  accessToken: string;
  expiresAt: string;
}

export interface ConnectTicketResponse {
  ticket: string;
  sessionId: string;
  userId: string;
  expiresAt: string;
  wsPath: string;
}

export interface VaultConfigDto {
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

export interface VaultObjectSummaryDto {
  id: string;
  userId: string;
  opaqueObjectId: string;
  isFolder: boolean;
  isFavorite: boolean;
  isDeleted: boolean;
  encryptedSize: number;
  paddedSize: number;
  chunkCount: number;
  keyVersion: number;
  containerVersion: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  wrappedDek: string;
  wrappedDekNonce: string;
  createdAt: string;
  updatedAt: string;
}

export interface VaultObjectFullDto extends VaultObjectSummaryDto {
  ciphertextB64: string;
}

async function requestJson<T>(
  url: string,
  options: RequestInit = {},
  token?: string | null
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(url, {
    ...options,
    headers,
  });

  const contentType = res.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    throw new Error(`Unexpected response from gateway (${res.status}).`);
  }

  const data = (await res.json()) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status}).`);
  }
  return data;
}

export const apiClient = {
  register(body: {
    username: string;
    password: string;
    displayName?: string;
    deviceLabel?: string;
    platform?: string;
  }) {
    return requestJson<AuthResponse>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  login(body: {
    username: string;
    password: string;
    deviceLabel?: string;
    platform?: string;
  }) {
    return requestJson<AuthResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  guestSession(body?: { deviceLabel?: string; platform?: string }) {
    return requestJson<AuthResponse>('/api/v1/auth/guest-session', {
      method: 'POST',
      body: JSON.stringify(body || {}),
    });
  },

  logout(token: string) {
    return requestJson<{ success: boolean }>('/api/v1/auth/logout', { method: 'POST' }, token);
  },

  passkeyRegisterOptions(token: string) {
    return requestJson<{
      challengeId: string;
      challenge: string;
      rp: { name: string; id: string };
      user: { id: string; name: string; displayName: string };
      pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>;
      timeout: number;
    }>('/api/v1/auth/passkey/register/options', { method: 'POST' }, token);
  },

  passkeyRegisterVerify(
    token: string,
    body: {
      challengeId: string;
      credentialId: string;
      publicKeySpkiBase64: string;
      label?: string;
      transports?: string[];
    }
  ) {
    return requestJson<{ authenticator: AuthenticatorRecord }>(
      '/api/v1/auth/passkey/register/verify',
      {
        method: 'POST',
        body: JSON.stringify(body),
      },
      token
    );
  },

  passkeyLoginOptions(username: string) {
    return requestJson<{
      challengeId: string;
      challenge: string;
      allowCredentials: Array<{ id: string; type: 'public-key' }>;
    }>('/api/v1/auth/passkey/login/options', {
      method: 'POST',
      body: JSON.stringify({ username }),
    });
  },

  passkeyLoginVerify(body: {
    challengeId: string;
    credentialId: string;
    signatureBase64Url: string;
    authenticatorDataBase64Url: string;
    clientDataJsonBase64Url: string;
    signCount?: number;
    deviceLabel?: string;
    platform?: string;
  }) {
    return requestJson<AuthResponse>('/api/v1/auth/passkey/login/verify', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getDevices(token: string) {
    return requestJson<{ currentDeviceId: string; devices: DeviceRecord[] }>(
      '/api/v1/identity/devices',
      { method: 'GET' },
      token
    );
  },

  revokeDevice(token: string, deviceId: string) {
    return requestJson<{ device: DeviceRecord }>(
      `/api/v1/identity/devices/${encodeURIComponent(deviceId)}`,
      { method: 'DELETE' },
      token
    );
  },

  createSession(
    token: string,
    routingMode: RoutingMode,
    ttlMinutes = 45,
    v2Options?: {
      isGhost?: boolean;
      isCleanRoom?: boolean;
      isDecoy?: boolean;
      maskId?: string | null;
      worldId?: string | null;
      silencePolicy?: Partial<SilencePolicy>;
    }
  ) {
    return requestJson<{ session: BrowserSessionRecord }>(
      '/api/v1/sessions',
      {
        method: 'POST',
        body: JSON.stringify({ routingMode, ttlMinutes, ...(v2Options || {}) }),
      },
      token
    );
  },

  getCurrentSession(token: string) {
    return requestJson<{ session: BrowserSessionRecord | null }>(
      '/api/v1/sessions/current',
      { method: 'GET' },
      token
    );
  },

  createConnectTicket(token: string, sessionId: string) {
    return requestJson<ConnectTicketResponse>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/connect-ticket`,
      { method: 'POST' },
      token
    );
  },

  getViewportState(token: string, sessionId: string) {
    return requestJson<{ state: RemoteViewportState }>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/viewport`,
      {},
      token
    );
  },

  sendSessionCommand(token: string, sessionId: string, cmd: Record<string, unknown>) {
    return requestJson<{ state: RemoteViewportState }>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/command`,
      { method: 'POST', body: JSON.stringify(cmd) },
      token
    );
  },

  terminateSession(token: string, sessionId: string) {
    return requestJson<{ session: BrowserSessionRecord }>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/terminate`,
      { method: 'POST' },
      token
    );
  },

  search(
    token: string,
    query: string,
    category: SearchCategory = 'general',
    safeMode: SearchSafeMode = 'off'
  ) {
    const qs = new URLSearchParams({
      q: query,
      category,
      safeMode,
    });
    return requestJson<SearchResponsePayload>(`/api/v1/search?${qs.toString()}`, { method: 'GET' }, token);
  },

  resolveMedia(token: string, url: string) {
    return requestJson<ResolvedMediaPayload>(
      '/api/v1/media/resolve',
      {
        method: 'POST',
        body: JSON.stringify({ url }),
      },
      token
    );
  },

  searchSuggest(token: string, query: string) {
    const qs = new URLSearchParams({ q: query });
    return requestJson<{ suggestions: string[] }>(
      `/api/v1/search/suggest?${qs.toString()}`,
      { method: 'GET' },
      token
    );
  },

  getGuardStatus(token: string) {
    return requestJson<GuardStatusPayload>('/api/v1/guard/status', { method: 'GET' }, token);
  },

  getGuardEvents(token: string) {
    return requestJson<{ events: SecurityEventRecord[] }>('/api/v1/guard/events', { method: 'GET' }, token);
  },

  revokeSessionViaGuard(token: string, sessionId?: string) {
    return requestJson<{ session: BrowserSessionRecord }>(
      '/api/v1/guard/revoke-session',
      {
        method: 'POST',
        body: JSON.stringify({ sessionId }),
      },
      token
    );
  },

  triggerPanic(
    token: string,
    opts?: { purgeSavedData?: boolean; revokeAllTokens?: boolean; revokeAllDevices?: boolean }
  ) {
    return requestJson<{
      panicked: boolean;
      terminatedSessions: number;
      revokedHandoffs: number;
      revokedDrops?: number;
      purgedSnapshots: number;
      purgedQuarantine: number;
      clearedMaskCookies: number;
      clearedWorldCookies?: number;
      revokedDevicesCount: number;
      tokensRevoked: boolean;
    }>(
      '/api/v1/guard/panic',
      {
        method: 'POST',
        body: JSON.stringify(opts || {}),
      },
      token
    );
  },

  // ROOH V2 Download Vault
  listQuarantinedDownloads(token: string) {
    return requestJson<{ items: DownloadQuarantineRecord[] }>(
      '/api/v1/v2/downloads/quarantine',
      { method: 'GET' },
      token
    );
  },

  quarantineDownload(
    token: string,
    payload: {
      sessionId?: string;
      filename: string;
      declaredMime: string;
      sizeBytes?: number;
      sampleBytesBase64?: string;
    }
  ) {
    return requestJson<{ item: DownloadQuarantineRecord }>(
      '/api/v1/v2/downloads/quarantine',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  resolveQuarantinedDownload(token: string, itemId: string, action: 'approve' | 'reject' | 'purge') {
    return requestJson<{ item: DownloadQuarantineRecord }>(
      `/api/v1/v2/downloads/quarantine/${encodeURIComponent(itemId)}/resolve`,
      {
        method: 'POST',
        body: JSON.stringify({ action }),
      },
      token
    );
  },

  // ROOH V2 Mask
  listMasks(token: string) {
    return requestJson<{ masks: MaskProfile[] }>('/api/v1/v2/masks', { method: 'GET' }, token);
  },

  createMask(
    token: string,
    payload: {
      label: string;
      domainScope?: string;
      userAgentProfile?: MaskProfile['userAgentProfile'];
    }
  ) {
    return requestJson<{ mask: MaskProfile }>(
      '/api/v1/v2/masks',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  deleteMask(token: string, maskId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/masks/${encodeURIComponent(maskId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH V2 Intelligence (opt-in only)
  analyzeIntelligence(
    token: string,
    payload: {
      explicitConsent: boolean;
      sessionId?: string;
      url: string;
      title: string;
      textContent: string;
      question?: string;
    }
  ) {
    return requestJson<{ analysis: IntelligenceSummaryResult }>(
      '/api/v1/intelligence/analyze',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  // ROOH V2 Time Machine
  listTimeMachine(token: string) {
    return requestJson<{ snapshots: TimeMachineSnapshot[] }>(
      '/api/v1/v2/time-machine',
      { method: 'GET' },
      token
    );
  },

  saveTimeMachineSnapshot(
    token: string,
    payload: { sessionId?: string; page?: RemotePageContent; ttlMinutes?: number }
  ) {
    return requestJson<{ snapshot: TimeMachineSnapshot }>(
      '/api/v1/v2/time-machine',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  getTimeMachineSnapshot(token: string, snapshotId: string) {
    return requestJson<{ snapshot: TimeMachineSnapshot }>(
      `/api/v1/v2/time-machine/${encodeURIComponent(snapshotId)}`,
      { method: 'GET' },
      token
    );
  },

  deleteTimeMachineSnapshot(token: string, snapshotId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/time-machine/${encodeURIComponent(snapshotId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH V2 Memory
  listMemoryNotes(token: string) {
    return requestJson<{ notes: MemoryNote[] }>('/api/v1/v2/memory', { method: 'GET' }, token);
  },

  createMemoryNote(
    token: string,
    payload: {
      title: string;
      sourceUrl?: string;
      tags?: string[];
      contentText: string;
      isEncrypted?: boolean;
    }
  ) {
    return requestJson<{ note: MemoryNote }>(
      '/api/v1/v2/memory',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  deleteMemoryNote(token: string, noteId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/memory/${encodeURIComponent(noteId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH V2 Session Vault
  listSessionVaultBackups(token: string) {
    return requestJson<{ backups: SessionVaultBackup[] }>(
      '/api/v1/v2/session-vault',
      { method: 'GET' },
      token
    );
  },

  saveSessionVaultBackup(
    token: string,
    payload: { label: string; encryptedBlob: string; nonce: string; kdfSalt: string }
  ) {
    return requestJson<{ backup: SessionVaultBackup }>(
      '/api/v1/v2/session-vault',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  deleteSessionVaultBackup(token: string, backupId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/session-vault/${encodeURIComponent(backupId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH V2 Bridge
  listBridgeHandoffs(token: string) {
    return requestJson<{ handoffs: BridgeHandoffTicket[] }>(
      '/api/v1/v2/bridge/handoffs',
      { method: 'GET' },
      token
    );
  },

  createBridgeHandoff(
    token: string,
    payload: { sessionId?: string; targetDeviceId?: string | null; activeUrl?: string }
  ) {
    return requestJson<{ ticket: BridgeHandoffTicket; handoffCode: string }>(
      '/api/v1/v2/bridge/handoffs',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  claimBridgeHandoff(token: string, handoffCode: string) {
    return requestJson<{ ticket: BridgeHandoffTicket }>(
      '/api/v1/v2/bridge/handoffs/claim',
      {
        method: 'POST',
        body: JSON.stringify({ handoffCode }),
      },
      token
    );
  },

  revokeBridgeHandoff(token: string, handoffId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/bridge/handoffs/${encodeURIComponent(handoffId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH WORLDS
  listWorlds(token: string) {
    return requestJson<{ worlds: WorkspaceWorld[] }>('/api/v1/v2/worlds', { method: 'GET' }, token);
  },

  createWorld(
    token: string,
    payload: {
      name: string;
      description?: string;
      colorTag?: string;
      defaultRoutingMode?: RoutingMode;
      permissionPolicy?: Partial<PermissionCorePolicy>;
    }
  ) {
    return requestJson<{ world: WorkspaceWorld }>(
      '/api/v1/v2/worlds',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  deleteWorld(token: string, worldId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/worlds/${encodeURIComponent(worldId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH ARCHIVE
  listArchives(token: string) {
    return requestJson<{ archives: ArchiveRecord[] }>('/api/v1/v2/archive', { method: 'GET' }, token);
  },

  saveArchive(
    token: string,
    payload: { sessionId?: string; page?: RemotePageContent; annotation?: string; tags?: string[] }
  ) {
    return requestJson<{ archive: ArchiveRecord }>(
      '/api/v1/v2/archive',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  getArchive(token: string, archiveId: string) {
    return requestJson<{ archive: ArchiveRecord }>(
      `/api/v1/v2/archive/${encodeURIComponent(archiveId)}`,
      { method: 'GET' },
      token
    );
  },

  updateArchiveAnnotation(token: string, archiveId: string, annotation: string, tags?: string[]) {
    return requestJson<{ archive: ArchiveRecord }>(
      `/api/v1/v2/archive/${encodeURIComponent(archiveId)}`,
      { method: 'PATCH', body: JSON.stringify({ annotation, tags }) },
      token
    );
  },

  deleteArchive(token: string, archiveId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/archive/${encodeURIComponent(archiveId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH ATLAS
  inspectAtlas(token: string, url: string) {
    return requestJson<{ report: AtlasReport }>(
      '/api/v1/v2/atlas',
      { method: 'POST', body: JSON.stringify({ url }) },
      token
    );
  },

  // ROOH SIGNAL
  listSignals(token: string) {
    return requestJson<{ monitors: SignalMonitor[] }>('/api/v1/v2/signal', { method: 'GET' }, token);
  },

  createSignal(token: string, payload: { url: string; label?: string }) {
    return requestJson<{ monitor: SignalMonitor }>(
      '/api/v1/v2/signal',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  checkSignal(token: string, monitorId: string) {
    return requestJson<{ monitor: SignalMonitor }>(
      `/api/v1/v2/signal/${encodeURIComponent(monitorId)}/check`,
      { method: 'POST' },
      token
    );
  },

  deleteSignal(token: string, monitorId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/signal/${encodeURIComponent(monitorId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH COMPARE
  compareTargets(
    token: string,
    payload: {
      leftArchiveId?: string;
      rightArchiveId?: string;
      leftSnapshotId?: string;
      rightSnapshotId?: string;
      leftUrl?: string;
      rightUrl?: string;
    }
  ) {
    return requestJson<{ diff: CompareDiffResult }>(
      '/api/v1/v2/compare',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  // ROOH COMMAND
  interpretCommand(token: string, command: string, hasExplicitAiConsent = false) {
    return requestJson<{ interpretation: CommandInterpretation }>(
      '/api/v1/v2/command',
      { method: 'POST', body: JSON.stringify({ command, hasExplicitAiConsent }) },
      token
    );
  },

  // ROOH CAPSULE
  listCapsules(token: string) {
    return requestJson<{ capsules: ResearchCapsule[] }>('/api/v1/v2/capsules', { method: 'GET' }, token);
  },

  createCapsule(
    token: string,
    payload: {
      title: string;
      description?: string;
      encryptedPayload: string;
      nonce: string;
      kdfSalt: string;
      itemCount?: number;
    }
  ) {
    return requestJson<{ capsule: ResearchCapsule }>(
      '/api/v1/v2/capsules',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  deleteCapsule(token: string, capsuleId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/capsules/${encodeURIComponent(capsuleId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH OFFLINE
  listOfflinePackages(token: string) {
    return requestJson<{ packages: OfflinePackageRecord[] }>('/api/v1/v2/offline', { method: 'GET' }, token);
  },

  saveOfflinePackage(
    token: string,
    payload: {
      title: string;
      sourceUrl: string;
      contentType?: string;
      sizeBytes: number;
      cipherAlgorithm?: 'XChaCha20-Poly1305' | 'AES-256-GCM';
      encryptedEnvelopeJson: string;
    }
  ) {
    return requestJson<{ pkg: OfflinePackageRecord }>(
      '/api/v1/v2/offline',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  deleteOfflinePackage(token: string, offlineId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/offline/${encodeURIComponent(offlineId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH DROP
  listDrops(token: string) {
    return requestJson<{ drops: RoohDropRecord[] }>('/api/v1/v2/drop', { method: 'GET' }, token);
  },

  createDrop(
    token: string,
    payload: {
      targetDeviceId?: string | null;
      filename: string;
      mimeType?: string;
      sizeBytes: number;
      encryptedBlob: string;
      nonce: string;
      sha256?: string;
      maxClaims?: number;
      ttlMinutes?: number;
    }
  ) {
    return requestJson<{ drop: RoohDropRecord }>(
      '/api/v1/v2/drop',
      { method: 'POST', body: JSON.stringify(payload) },
      token
    );
  },

  claimDrop(token: string, dropId: string) {
    return requestJson<{ drop: RoohDropRecord }>(
      `/api/v1/v2/drop/${encodeURIComponent(dropId)}/claim`,
      { method: 'POST' },
      token
    );
  },

  revokeDrop(token: string, dropId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/v2/drop/${encodeURIComponent(dropId)}`,
      { method: 'DELETE' },
      token
    );
  },

  // ROOH TRANSPARENCY
  getTransparencyReport(token: string) {
    return requestJson<{ report: TransparencyReport }>('/api/v1/transparency/report', { method: 'GET' }, token);
  },

  getVaultConfig(token: string) {
    return requestJson<{ config: VaultConfigDto | null }>('/api/v1/vault/config', { method: 'GET' }, token);
  },

  saveVaultConfig(
    token: string,
    payload: {
      kdfSalt: string;
      kdfParams: string;
      encryptedMasterKey: string;
      masterKeyNonce: string;
      encryptedRecoveryCheck: string;
      recoveryCheckNonce: string;
      keyVersion: number;
    }
  ) {
    return requestJson<{ config: VaultConfigDto }>(
      '/api/v1/vault/config',
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  listVaultObjects(token: string) {
    return requestJson<{ objects: VaultObjectSummaryDto[] }>(
      '/api/v1/vault/objects',
      { method: 'GET' },
      token
    );
  },

  createVaultObject(
    token: string,
    payload: {
      opaqueObjectId?: string;
      isFolder?: boolean;
      encryptedSize: number;
      paddedSize: number;
      chunkCount?: number;
      keyVersion?: number;
      containerVersion?: string;
      encryptedMetadataBlob: string;
      encryptedMetadataNonce: string;
      wrappedDek: string;
      wrappedDekNonce: string;
      ciphertextB64: string;
    }
  ) {
    return requestJson<{ object: VaultObjectSummaryDto }>(
      '/api/v1/vault/objects',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
      token
    );
  },

  getVaultObject(token: string, objectId: string) {
    return requestJson<{ object: VaultObjectFullDto }>(
      `/api/v1/vault/objects/${encodeURIComponent(objectId)}`,
      { method: 'GET' },
      token
    );
  },

  updateVaultObjectFlags(
    token: string,
    objectId: string,
    flags: { isFavorite?: boolean; isDeleted?: boolean }
  ) {
    return requestJson<{ object: VaultObjectSummaryDto }>(
      `/api/v1/vault/objects/${encodeURIComponent(objectId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(flags),
      },
      token
    );
  },

  deleteVaultObject(token: string, objectId: string) {
    return requestJson<{ success: boolean }>(
      `/api/v1/vault/objects/${encodeURIComponent(objectId)}`,
      { method: 'DELETE' },
      token
    );
  },
};
