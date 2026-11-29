import type { TransferRecord } from '../types/index.ts';

// Browser session gateway transfer ceiling (25 MB). Larger files go through ROOH CLOUD Vault streaming.
export const MAX_TRANSFER_BYTES = 25 * 1024 * 1024;

export const BLOCKED_EXECUTABLE_EXTENSIONS = new Set([
  '.exe',
  '.msi',
  '.msp',
  '.bat',
  '.cmd',
  '.ps1',
  '.psm1',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.wsf',
  '.wsh',
  '.scr',
  '.pif',
  '.com',
  '.cpl',
  '.hta',
  '.jar',
  '.sh',
  '.bash',
  '.zsh',
  '.apk',
  '.app',
  '.dmg',
  '.pkg',
  '.deb',
  '.rpm',
  '.elf',
  '.run',
  '.dll',
  '.so',
  '.dylib',
  '.docm',
  '.xlsm',
  '.pptm',
]);

export const BLOCKED_EXECUTABLE_MIMES = new Set([
  'application/x-msdownload',
  'application/x-dosexec',
  'application/x-executable',
  'application/x-mach-binary',
  'application/x-msi',
  'application/x-sh',
  'application/x-shellscript',
  'application/vnd.android.package-archive',
  'application/java-archive',
]);

export function sanitizeTransferFilename(rawName: string): string {
  const base = rawName.split(/[/\\]/).pop() || 'download.bin';
  const cleaned = base
    .replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_')
    .replace(/\.\.+/g, '.')
    .replace(/^\.+/, '');
  return cleaned.slice(0, 180) || 'file.bin';
}

export function getLowercaseExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  return idx >= 0 ? filename.slice(idx).toLowerCase() : '';
}

export function validateTransferPolicy(params: {
  sessionId: string;
  direction: 'download' | 'upload';
  filename: string;
  mimeType: string;
  sizeBytes: number;
}): Omit<TransferRecord, 'id' | 'createdAt'> {
  const cleanName = sanitizeTransferFilename(params.filename);
  const ext = getLowercaseExtension(cleanName);
  const normalizedMime = (params.mimeType || 'application/octet-stream').toLowerCase().trim();

  if (BLOCKED_EXECUTABLE_EXTENSIONS.has(ext) || BLOCKED_EXECUTABLE_MIMES.has(normalizedMime)) {
    return {
      sessionId: params.sessionId,
      direction: params.direction,
      filename: cleanName,
      mimeType: normalizedMime,
      sizeBytes: params.sizeBytes,
      status: 'blocked',
      reason: `Dangerous executable or macro-enabled file type (${ext || normalizedMime}) blocked by ROOH Download Vault policy.`,
    };
  }

  if (!Number.isFinite(params.sizeBytes) || params.sizeBytes <= 0 || params.sizeBytes > MAX_TRANSFER_BYTES) {
    return {
      sessionId: params.sessionId,
      direction: params.direction,
      filename: cleanName,
      mimeType: normalizedMime,
      sizeBytes: params.sizeBytes,
      status: 'blocked',
      reason: `File size (${params.sizeBytes} B) violates browser gateway bounds (1 B – ${MAX_TRANSFER_BYTES} B). Use ROOH Vault for larger encrypted streaming transfers.`,
    };
  }

  return {
    sessionId: params.sessionId,
    direction: params.direction,
    filename: cleanName,
    mimeType: normalizedMime,
    sizeBytes: params.sizeBytes,
    status: 'approved',
    expiresAt:
      params.direction === 'download'
        ? new Date(Date.now() + 10 * 60 * 1000).toISOString()
        : undefined,
  };
}
