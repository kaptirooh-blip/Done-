export type ActiveView =
  | 'overview'
  | 'vault'
  | 'zip-engine'
  | 'recent'
  | 'favourites'
  | 'backups'
  | 'time-machine'
  | 'sharing'
  | 'usb-vault'
  | 'migration'
  | 'security'
  | 'settings';

export interface RoohUser {
  id: string;
  username: string;
  email: string;
  fullName: string;
  organization: string;
  createdAt: string;
  twoFactorEnabled: boolean;
  passkeyCredentialId?: string;
  recoveryConfigured?: boolean;
  keyVersion?: number;
}

export interface RoohSession {
  id: string;
  userId: string;
  deviceId: string;
  deviceName: string;
  createdAt: string;
  expiresAt: string;
  isCurrent: boolean;
}

export interface EncryptedMetadata {
  originalName: string;
  extension: string;
  mimeType: string;
  folderPath: string;
  size: number;
  sha256: string;
  createdAt: number;
  updatedAt: number;
  exifStripped: boolean;
  note?: string;
  chunkSize?: number;
  totalChunks?: number;
}

export interface VaultFile {
  id: string;
  userId: string;
  opaqueObjectId: string;
  storageKey: string;
  encryptedSize: number;
  paddedSize: number;
  chunkCount: number;
  keyVersion: number;
  containerVersion: string;
  /** Encrypted metadata ciphertext (base64 XChaCha20-Poly1305) — server never sees plaintext filename or MIME */
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  /** Wrapped File Data Encryption Key (wrapped with User Master Key) */
  wrappedDek: string;
  wrappedDekNonce: string;
  isFolder: boolean;
  isFavorite: boolean;
  isDeleted: boolean;
  deletedAt: string | null;
  retentionExpiresAt: string | null;
  version: number;
  createdAt: string;
  updatedAt: string;
  /** Decrypted locally in client memory ONLY (never stored on server) */
  decryptedMeta?: EncryptedMetadata;
}

export interface FileVersion {
  id: string;
  fileId: string;
  userId: string;
  versionNumber: number;
  storageKey: string;
  encryptedSize: number;
  paddedSize: number;
  wrappedDek: string;
  wrappedDekNonce: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  createdAt: string;
}

export interface RoohDevice {
  id: string;
  userId: string;
  deviceName: string;
  platform: 'Windows' | 'macOS' | 'Linux' | 'Android' | 'iOS' | 'Web';
  lastActive: string;
  status: 'Active' | 'Revoked';
  isCurrent: boolean;
  wrappedKeyFingerprint?: string;
}

export interface RoohBackup {
  id: string;
  userId: string;
  name: string;
  status: 'Completed' | 'Verified' | 'Failed';
  totalEncryptedBytes: number;
  itemsCount: number;
  manifestHash: string;
  integrityVerified: boolean;
  lastRestoreTestAt: string | null;
  backupMode: 'browser-manual' | 'desktop-scheduled';
  createdAt: string;
}

export interface BackupSchedule {
  enabled: boolean;
  frequency: 'hourly' | 'daily' | 'weekly';
  incrementalOnly: boolean;
  verifyAfterBackup: boolean;
  nextRunAt: string;
}

export interface RoohShareLink {
  id: string;
  userId: string;
  fileId: string;
  opaqueObjectId: string;
  recipientLabel: string;
  /** Share URL base without the secret key fragment (#key=...) */
  sharePath: string;
  /** Wrapped DEK encrypted under ephemeral share secret (kept client-side or re-wrapped) */
  encryptedShareManifest: string;
  shareManifestNonce: string;
  createdAt: string;
  expiresAt: string;
  downloadsCount: number;
  maxDownloads: number;
  revoked: boolean;
}

export interface MigrationJob {
  id: string;
  userId: string;
  sourceProvider: string;
  targetProvider: string;
  objectsTotal: number;
  objectsTransferred: number;
  status: 'Completed' | 'InProgress' | 'Failed';
  manifestChecksum: string;
  createdAt: string;
}

export interface SecurityEvent {
  id: string;
  userId: string;
  event: string;
  severity: 'info' | 'success' | 'warning' | 'danger';
  timestamp: string;
  details: string;
}

export interface GhostModeConfig {
  enabled: boolean;
  hidePreviews: boolean;
  disableThumbnails: boolean;
  autoLockMinutes: number;
  clearClipboardOnLock: boolean;
  suppressNotifications: boolean;
  reduceLocalHistory: boolean;
}

export interface StorageProviderInfo {
  id: 'cloudflare-r2' | 'local-r2-sim' | 'custom-s3';
  name: string;
  endpoint: string;
  status: 'Active' | 'Standby';
  zeroKnowledgeGuaranteed: boolean;
}
