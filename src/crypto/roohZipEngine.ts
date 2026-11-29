import JSZip from 'jszip';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import {
  decryptVaultPayload,
  encryptVaultEntry,
  fromBase64,
  randomBytes,
  sha256Hex,
  toBase64,
  type EncryptedVaultUploadPayload,
} from './roohVaultCrypto.ts';

export class ZipSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZipSecurityError';
  }
}

export interface ExtractedZipEntry {
  relativePath: string;
  fileName: string;
  folderPath: string;
  mimeType: string;
  sizeBytes: number;
  compressedBytes: number;
  sha256: string;
  isNestedArchive: boolean;
  bytes: Uint8Array;
}

export interface ZipInspectionResult {
  entries: ExtractedZipEntry[];
  warnings: string[];
  totalOriginalBytes: number;
  totalCompressedBytes: number;
}

export interface ZipSafetyLimits {
  maxEntries?: number;
  maxSingleFileBytes?: number;
  maxTotalUncompressedBytes?: number;
  maxCompressionRatio?: number;
}

const DEFAULT_LIMITS: Required<ZipSafetyLimits> = {
  maxEntries: 250,
  maxSingleFileBytes: 15 * 1024 * 1024,
  maxTotalUncompressedBytes: 40 * 1024 * 1024,
  maxCompressionRatio: 100,
};

function guessMimeType(fileName: string): string {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.txt') || lower.endsWith('.md') || lower.endsWith('.log')) return 'text/plain';
  if (lower.endsWith('.json')) return 'application/json';
  if (lower.endsWith('.xml')) return 'application/xml';
  if (lower.endsWith('.csv')) return 'text/csv';
  if (lower.endsWith('.html') || lower.endsWith('.htm')) return 'text/html';
  if (lower.endsWith('.css')) return 'text/css';
  if (lower.endsWith('.js') || lower.endsWith('.mjs')) return 'application/javascript';
  if (lower.endsWith('.pdf')) return 'application/pdf';
  if (lower.endsWith('.png')) return 'image/png';
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
  if (lower.endsWith('.gif')) return 'image/gif';
  if (lower.endsWith('.webp')) return 'image/webp';
  if (lower.endsWith('.svg')) return 'image/svg+xml';
  if (lower.endsWith('.mp3')) return 'audio/mpeg';
  if (lower.endsWith('.wav')) return 'audio/wav';
  if (lower.endsWith('.aac')) return 'audio/aac';
  if (lower.endsWith('.flac')) return 'audio/flac';
  if (lower.endsWith('.ogg')) return 'audio/ogg';
  if (lower.endsWith('.m4a')) return 'audio/mp4';
  if (lower.endsWith('.mp4')) return 'video/mp4';
  if (lower.endsWith('.webm')) return 'video/webm';
  if (lower.endsWith('.mov')) return 'video/quicktime';
  if (lower.endsWith('.mkv')) return 'video/x-matroska';
  if (lower.endsWith('.avi')) return 'video/x-msvideo';
  if (lower.endsWith('.zip')) return 'application/zip';
  if (lower.endsWith('.rar')) return 'application/vnd.rar';
  if (lower.endsWith('.7z')) return 'application/x-7z-compressed';
  if (lower.endsWith('.doc')) return 'application/msword';
  if (lower.endsWith('.docx')) return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  if (lower.endsWith('.xls')) return 'application/vnd.ms-excel';
  if (lower.endsWith('.xlsx')) return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  if (lower.endsWith('.ppt')) return 'application/vnd.ms-powerpoint';
  if (lower.endsWith('.pptx')) return 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
  if (lower.endsWith('.apk')) return 'application/vnd.android.package-archive';
  return 'application/octet-stream';
}

export function validateArchiveEntryPath(rawName: string): string {
  if (!rawName || rawName.includes('\0')) {
    throw new ZipSecurityError('Rejected ZIP entry containing null byte or empty path.');
  }
  const normalized = rawName.replace(/\\/g, '/');
  if (normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    throw new ZipSecurityError(`Path traversal blocked: absolute path "${rawName}" is prohibited.`);
  }
  const parts = normalized.split('/').filter(Boolean);
  if (parts.some((p) => p === '..' || p === '.')) {
    throw new ZipSecurityError(`Path traversal blocked: unsafe segment in "${rawName}".`);
  }
  return parts.join('/');
}

export async function inspectAndExtractZipSafely(
  zipBytes: Uint8Array,
  limits?: ZipSafetyLimits
): Promise<ZipInspectionResult> {
  const cfg = { ...DEFAULT_LIMITS, ...limits };
  if (!zipBytes || zipBytes.length < 22) {
    throw new ZipSecurityError('Malformed or empty ZIP archive.');
  }

  let archive: JSZip;
  try {
    archive = await JSZip.loadAsync(zipBytes, { checkCRC32: true });
  } catch (err) {
    throw new ZipSecurityError(
      err instanceof Error ? `Malformed ZIP archive: ${err.message}` : 'Malformed ZIP archive.'
    );
  }

  const allKeys = Object.keys(archive.files);
  if (allKeys.length === 0) {
    throw new ZipSecurityError('ZIP archive contains zero entries.');
  }
  if (allKeys.length > cfg.maxEntries) {
    throw new ZipSecurityError(
      `Archive exceeds maximum safe entry limit (${allKeys.length} > ${cfg.maxEntries}).`
    );
  }

  const entries: ExtractedZipEntry[] = [];
  const warnings: string[] = [];
  let totalOriginalBytes = 0;
  let totalCompressedBytes = 0;

  for (const key of allKeys) {
    const obj = archive.files[key];
    // Symlink check from POSIX permissions upper 4 bits (0120000 = symlink)
    if (typeof obj.unixPermissions === 'number' && (obj.unixPermissions & 0o170000) === 0o120000) {
      throw new ZipSecurityError(`Symlink entry blocked for safety: "${key}".`);
    }

    const safePath = validateArchiveEntryPath(obj.name);
    if (obj.dir) continue;

    // Inspect zip internals for decompression bomb pre-check when metadata is available
    const metaData = (obj as unknown as { _data?: { compressedSize?: number; uncompressedSize?: number } })._data;
    const preCompressed = Number(metaData?.compressedSize || 0);
    const preUncompressed = Number(metaData?.uncompressedSize || 0);
    if (preUncompressed > cfg.maxSingleFileBytes) {
      throw new ZipSecurityError(
        `Entry "${safePath}" exceeds single-file cap (${preUncompressed} bytes > ${cfg.maxSingleFileBytes}).`
      );
    }

    const bytes = await obj.async('uint8array');
    if (bytes.length > cfg.maxSingleFileBytes) {
      throw new ZipSecurityError(
        `Decompression bomb defense triggered: "${safePath}" expanded to ${bytes.length} bytes.`
      );
    }

    const compressedEst = Math.max(1, preCompressed || bytes.length);
    if (bytes.length > 64 * 1024 && bytes.length / compressedEst > cfg.maxCompressionRatio) {
      throw new ZipSecurityError(
        `ZIP bomb compression ratio blocked on "${safePath}" (${Math.round(bytes.length / compressedEst)}:1 > ${cfg.maxCompressionRatio}:1).`
      );
    }

    totalOriginalBytes += bytes.length;
    totalCompressedBytes += preCompressed || bytes.length;
    if (totalOriginalBytes > cfg.maxTotalUncompressedBytes) {
      throw new ZipSecurityError(
        `Total extracted archive volume exceeds limit (${totalOriginalBytes} > ${cfg.maxTotalUncompressedBytes}).`
      );
    }

    const lastSlash = safePath.lastIndexOf('/');
    const fileName = lastSlash >= 0 ? safePath.slice(lastSlash + 1) : safePath;
    const folderPath = lastSlash >= 0 ? `/${safePath.slice(0, lastSlash)}` : '/';
    const isNestedArchive = fileName.toLowerCase().endsWith('.zip');
    if (isNestedArchive) {
      warnings.push(`Nested archive detected: "${safePath}" (stored as opaque blob, never auto-executed).`);
    }

    entries.push({
      relativePath: safePath,
      fileName,
      folderPath,
      mimeType: guessMimeType(fileName),
      sizeBytes: bytes.length,
      compressedBytes: preCompressed || bytes.length,
      sha256: sha256Hex(bytes),
      isNestedArchive,
      bytes,
    });
  }

  return {
    entries,
    warnings,
    totalOriginalBytes,
    totalCompressedBytes,
  };
}

export function encryptExtractedEntriesIndividually(params: {
  masterKey: Uint8Array;
  entries: ExtractedZipEntry[];
  keyVersion?: number;
  padBlockSize?: number;
}): EncryptedVaultUploadPayload[] {
  return params.entries.map((entry) =>
    encryptVaultEntry({
      masterKey: params.masterKey,
      plainBytes: entry.bytes,
      originalName: entry.fileName,
      mimeType: entry.mimeType,
      folderPath: entry.folderPath,
      keyVersion: params.keyVersion ?? 1,
      padBlockSize: params.padBlockSize ?? 4096,
      note: entry.isNestedArchive ? 'Nested archive encrypted client-side' : 'Imported via ROOH ZIP Engine',
    })
  );
}

export interface RoohEncryptedBackupManifestEntry {
  opaqueObjectId: string;
  relativePath: string;
  mimeType: string;
  originalSize: number;
  sha256: string;
  wrappedDek: string;
  wrappedDekNonce: string;
}

export interface RoohEncryptedBackupManifest {
  format: 'ROOH-ZIP-V1';
  createdAt: string;
  itemsCount: number;
  entries: RoohEncryptedBackupManifestEntry[];
}

export interface RoohEncryptedZipOuterHeader {
  format: 'ROOH-ZIP-V1';
  createdAt: string;
  itemsCount: number;
  encryptedManifestB64: string;
  encryptedManifestNonceB64: string;
  zeroKnowledgeNote: string;
}

export interface RoohBackupSourceItem {
  opaqueObjectId: string;
  relativePath: string;
  mimeType: string;
  bytes: Uint8Array;
}

export async function createEncryptedRoohZipBackup(params: {
  masterKey: Uint8Array;
  items: RoohBackupSourceItem[];
  compressBeforeEncrypt?: boolean;
}): Promise<{
  zipBytes: Uint8Array;
  manifestHash: string;
  itemsCount: number;
}> {
  if (params.items.length === 0) {
    throw new Error('Select at least one file to build an encrypted ROOH ZIP backup.');
  }

  const outerZip = new JSZip();
  const manifestEntries: RoohEncryptedBackupManifestEntry[] = [];

  for (const item of params.items) {
    const cleanRel = validateArchiveEntryPath(item.relativePath);
    const lastSlash = cleanRel.lastIndexOf('/');
    const fileName = lastSlash >= 0 ? cleanRel.slice(lastSlash + 1) : cleanRel;
    const folderPath = lastSlash >= 0 ? `/${cleanRel.slice(0, lastSlash)}` : '/';

    const encrypted = encryptVaultEntry({
      masterKey: params.masterKey,
      plainBytes: item.bytes,
      originalName: fileName,
      mimeType: item.mimeType,
      folderPath,
      padBlockSize: 4096,
    });

    const packedBytes = fromBase64(encrypted.ciphertextB64);
    outerZip.file(`objects/${encrypted.opaqueObjectId}.roohbin`, packedBytes, {
      compression: params.compressBeforeEncrypt === false ? 'STORE' : 'DEFLATE',
    });

    manifestEntries.push({
      opaqueObjectId: encrypted.opaqueObjectId,
      relativePath: cleanRel,
      mimeType: item.mimeType,
      originalSize: item.bytes.length,
      sha256: sha256Hex(item.bytes),
      wrappedDek: encrypted.wrappedDek,
      wrappedDekNonce: encrypted.wrappedDekNonce,
    });
  }

  const manifest: RoohEncryptedBackupManifest = {
    format: 'ROOH-ZIP-V1',
    createdAt: new Date().toISOString(),
    itemsCount: manifestEntries.length,
    entries: manifestEntries,
  };

  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest));
  const manifestHash = sha256Hex(manifestBytes);
  const manifestNonce = randomBytes(24);
  const encryptedManifest = xchacha20poly1305(params.masterKey, manifestNonce).encrypt(manifestBytes);

  const outerHeader: RoohEncryptedZipOuterHeader = {
    format: 'ROOH-ZIP-V1',
    createdAt: manifest.createdAt,
    itemsCount: manifest.itemsCount,
    encryptedManifestB64: toBase64(encryptedManifest),
    encryptedManifestNonceB64: toBase64(manifestNonce),
    zeroKnowledgeNote:
      'Opaque encrypted objects only. Plaintext master keys are NEVER included in ROOH ZIP archives.',
  };

  outerZip.file('rooh-manifest.enc.json', JSON.stringify(outerHeader, null, 2));

  const zipBytes = await outerZip.generateAsync({
    type: 'uint8array',
    compression: params.compressBeforeEncrypt === false ? 'STORE' : 'DEFLATE',
    compressionOptions: { level: 6 },
  });

  return {
    zipBytes,
    manifestHash,
    itemsCount: manifestEntries.length,
  };
}

export async function inspectEncryptedRoohZipPackage(zipBytes: Uint8Array): Promise<{
  header: RoohEncryptedZipOuterHeader;
  opaqueObjectFiles: string[];
}> {
  const archive = await JSZip.loadAsync(zipBytes);
  const manifestFile = archive.file('rooh-manifest.enc.json');
  if (!manifestFile) {
    throw new Error('Not a valid ROOH encrypted backup (.rooh.zip missing rooh-manifest.enc.json).');
  }
  const header = JSON.parse(await manifestFile.async('string')) as RoohEncryptedZipOuterHeader;
  if (header.format !== 'ROOH-ZIP-V1' || !header.encryptedManifestB64 || !header.encryptedManifestNonceB64) {
    throw new Error('Unsupported or corrupted ROOH encrypted manifest.');
  }

  const opaqueObjectFiles = Object.keys(archive.files).filter(
    (k) => k.startsWith('objects/') && k.endsWith('.roohbin')
  );

  return { header, opaqueObjectFiles };
}

export interface RestoredBackupFile {
  relativePath: string;
  mimeType: string;
  originalSize: number;
  sha256: string;
  integrityVerified: boolean;
  bytes: Uint8Array;
}

export async function restoreEncryptedRoohZipOffline(params: {
  zipBytes: Uint8Array;
  masterKey: Uint8Array;
}): Promise<{
  manifest: RoohEncryptedBackupManifest;
  files: RestoredBackupFile[];
}> {
  const archive = await JSZip.loadAsync(params.zipBytes);
  const { header } = await inspectEncryptedRoohZipPackage(params.zipBytes);

  let manifest: RoohEncryptedBackupManifest;
  try {
    const plainManifestBytes = xchacha20poly1305(
      params.masterKey,
      fromBase64(header.encryptedManifestNonceB64)
    ).decrypt(fromBase64(header.encryptedManifestB64));
    manifest = JSON.parse(new TextDecoder().decode(plainManifestBytes)) as RoohEncryptedBackupManifest;
  } catch {
    throw new Error('Unable to decrypt backup manifest. Verify you entered the correct ROOH Encryption Key.');
  }

  const files: RestoredBackupFile[] = [];
  for (const entry of manifest.entries) {
    const safeRel = validateArchiveEntryPath(entry.relativePath);
    const blobEntry = archive.file(`objects/${entry.opaqueObjectId}.roohbin`);
    if (!blobEntry) {
      throw new Error(`Missing encrypted payload object/${entry.opaqueObjectId}.roohbin inside archive.`);
    }
    const packedBytes = await blobEntry.async('uint8array');
    const plain = decryptVaultPayload({
      masterKey: params.masterKey,
      wrappedDek: entry.wrappedDek,
      wrappedDekNonce: entry.wrappedDekNonce,
      ciphertextB64: toBase64(packedBytes),
      expectedSha256: entry.sha256,
    });

    files.push({
      relativePath: safeRel,
      mimeType: entry.mimeType,
      originalSize: entry.originalSize,
      sha256: entry.sha256,
      integrityVerified: sha256Hex(plain) === entry.sha256,
      bytes: plain,
    });
  }

  return { manifest, files };
}

export async function buildDemoSafeZipBytes(): Promise<Uint8Array> {
  const zip = new JSZip();
  zip.file(
    'docs/rooh-mission.txt',
    'ROOH CLOUD V1.0 — Zero-Knowledge Encrypted Storage by ROOH EMPIRE (Founder: kaptirooh).\nYour digital world belongs to you.'
  );
  zip.file(
    'finance/ledger-summary.json',
    JSON.stringify({ vault: 'ROOH-V1', cipher: 'XChaCha20-Poly1305', kdf: 'Argon2id' }, null, 2)
  );
  return zip.generateAsync({ type: 'uint8array' });
}

export async function buildDemoMaliciousTraversalZipBytes(): Promise<Uint8Array> {
  const zip = new JSZip();
  zip.file('../../etc/shadow', 'simulated-traversal-test-payload');
  return zip.generateAsync({ type: 'uint8array' });
}
