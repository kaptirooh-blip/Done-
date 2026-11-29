import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { EncryptedMetadata, VaultFile } from '../types.ts';

const RECOVERY_WORDS = [
  'anchor', 'aurora', 'bastion', 'beacon', 'cipher', 'cobalt', 'compass', 'crimson',
  'delta', 'drift', 'echo', 'ember', 'falcon', 'fjord', 'flux', 'fortress',
  'glacier', 'granite', 'harbor', 'horizon', 'iron', 'jasper', 'kestrel', 'keystone',
  'lantern', 'lattice', 'lumen', 'meadow', 'meridian', 'monolith', 'nebula', 'nexus',
  'obsidian', 'onyx', 'orbit', 'origin', 'palisade', 'paradox', 'prism', 'pulse',
  'quartz', 'quiver', 'raven', 'redwood', 'relay', 'ridge', 'rooh', 'sable',
  'sanctum', 'sentinel', 'shadow', 'shield', 'signal', 'silver', 'solace', 'sovereign',
  'spectrum', 'spire', 'summit', 'timber', 'titan', 'tundra', 'vector', 'verge',
];

export const ROOH_ARGON2_PARAMS = {
  t: 2,
  m: 16384,
  p: 1,
  dkLen: 32,
} as const;

export const MAX_CRYPTO_RANDOM_CHUNK = 65_536;

export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0) {
    throw new Error(`Invalid randomBytes length: ${length}`);
  }
  const out = new Uint8Array(length);
  let offset = 0;
  while (offset < length) {
    const chunkLen = Math.min(MAX_CRYPTO_RANDOM_CHUNK, length - offset);
    globalThis.crypto.getRandomValues(out.subarray(offset, offset + chunkLen));
    offset += chunkLen;
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function sha256Hex(bytes: Uint8Array): string {
  return toHex(sha256(bytes));
}

export function generateOpaqueObjectId(): string {
  return `obj_${toHex(randomBytes(12))}`;
}

export function deriveKekFromPassphrase(passphrase: string, salt: Uint8Array): Uint8Array {
  const normalized = passphrase.trim();
  if (!normalized || normalized.length < 6) {
    throw new Error('Encryption passphrase must be at least 6 characters.');
  }
  return argon2id(new TextEncoder().encode(normalized), salt, ROOH_ARGON2_PARAMS);
}

export function generateRecoveryPhrase(): string {
  const entropy = randomBytes(12);
  const words: string[] = [];
  for (let i = 0; i < entropy.length; i += 1) {
    words.push(RECOVERY_WORDS[entropy[i] % RECOVERY_WORDS.length]);
  }
  return words.join(' ');
}

export function deriveRecoveryWrappingKey(recoveryPhrase: string, salt: Uint8Array): Uint8Array {
  const normalized = recoveryPhrase.trim().toLowerCase().replace(/\s+/g, ' ');
  return argon2id(new TextEncoder().encode(`rooh-recovery:${normalized}`), salt, ROOH_ARGON2_PARAMS);
}

export interface VaultKeySetupBundle {
  masterKey: Uint8Array;
  recoveryPhrase: string;
  configPayload: {
    kdfSalt: string;
    kdfParams: string;
    encryptedMasterKey: string;
    masterKeyNonce: string;
    encryptedRecoveryCheck: string;
    recoveryCheckNonce: string;
    keyVersion: number;
  };
}

export function createNewVaultIdentity(passphrase: string): VaultKeySetupBundle {
  const salt = randomBytes(16);
  const masterKey = randomBytes(32);
  const recoveryPhrase = generateRecoveryPhrase();

  const kek = deriveKekFromPassphrase(passphrase, salt);
  const mkNonce = randomBytes(24);
  const wrappedMk = xchacha20poly1305(kek, mkNonce).encrypt(masterKey);

  const recoveryKey = deriveRecoveryWrappingKey(recoveryPhrase, salt);
  const recNonce = randomBytes(24);
  const wrappedRecMk = xchacha20poly1305(recoveryKey, recNonce).encrypt(masterKey);

  return {
    masterKey,
    recoveryPhrase,
    configPayload: {
      kdfSalt: toBase64(salt),
      kdfParams: `argon2id-t${ROOH_ARGON2_PARAMS.t}-m${ROOH_ARGON2_PARAMS.m}-p${ROOH_ARGON2_PARAMS.p}`,
      encryptedMasterKey: toBase64(wrappedMk),
      masterKeyNonce: toBase64(mkNonce),
      encryptedRecoveryCheck: toBase64(wrappedRecMk),
      recoveryCheckNonce: toBase64(recNonce),
      keyVersion: 1,
    },
  };
}

export function unlockVaultWithPassphrase(
  passphrase: string,
  config: {
    kdfSalt: string;
    encryptedMasterKey: string;
    masterKeyNonce: string;
  }
): Uint8Array {
  const salt = fromBase64(config.kdfSalt);
  const kek = deriveKekFromPassphrase(passphrase, salt);
  try {
    return xchacha20poly1305(kek, fromBase64(config.masterKeyNonce)).decrypt(
      fromBase64(config.encryptedMasterKey)
    );
  } catch {
    throw new Error('Incorrect ROOH Encryption Passphrase. Server did not grant access.');
  }
}

export function unlockVaultWithRecoveryPhrase(
  recoveryPhrase: string,
  config: {
    kdfSalt: string;
    encryptedRecoveryCheck: string;
    recoveryCheckNonce: string;
  }
): Uint8Array {
  const salt = fromBase64(config.kdfSalt);
  const recKey = deriveRecoveryWrappingKey(recoveryPhrase, salt);
  try {
    return xchacha20poly1305(recKey, fromBase64(config.recoveryCheckNonce)).decrypt(
      fromBase64(config.encryptedRecoveryCheck)
    );
  } catch {
    throw new Error('Invalid ROOH Recovery Phrase for this encrypted vault.');
  }
}

export function padPlaintext(plain: Uint8Array, blockSize = 4096): Uint8Array {
  const safeBlock = Math.max(256, blockSize);
  const totalUnpadded = 4 + plain.length;
  const targetLen = Math.max(safeBlock, Math.ceil(totalUnpadded / safeBlock) * safeBlock);
  const out = randomBytes(targetLen);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(0, plain.length, false);
  out.set(plain, 4);
  return out;
}

export function unpadPlaintext(padded: Uint8Array): Uint8Array {
  if (padded.length < 4) {
    throw new Error('Corrupt padded payload container.');
  }
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const actualLength = view.getUint32(0, false);
  if (actualLength > padded.length - 4) {
    throw new Error('Invalid padded payload length header.');
  }
  return padded.slice(4, 4 + actualLength);
}

export interface EncryptedVaultUploadPayload {
  opaqueObjectId: string;
  isFolder: boolean;
  encryptedSize: number;
  paddedSize: number;
  chunkCount: number;
  keyVersion: number;
  containerVersion: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  wrappedDek: string;
  wrappedDekNonce: string;
  ciphertextB64: string;
}

export function encryptVaultEntry(params: {
  masterKey: Uint8Array;
  plainBytes: Uint8Array;
  originalName: string;
  mimeType?: string;
  folderPath?: string;
  isFolder?: boolean;
  keyVersion?: number;
  padBlockSize?: number;
  note?: string;
}): EncryptedVaultUploadPayload {
  const dek = randomBytes(32);
  const opaqueObjectId = generateOpaqueObjectId();
  const padded = padPlaintext(params.plainBytes, params.padBlockSize ?? 4096);
  const payloadNonce = randomBytes(24);
  const ciphertext = xchacha20poly1305(dek, payloadNonce).encrypt(padded);

  // Prefix ciphertext with 24-byte payloadNonce so payload is completely self-contained
  const packedPayload = new Uint8Array(24 + ciphertext.length);
  packedPayload.set(payloadNonce, 0);
  packedPayload.set(ciphertext, 24);

  const dotIdx = params.originalName.lastIndexOf('.');
  const extension =
    !params.isFolder && dotIdx > 0 ? params.originalName.slice(dotIdx + 1).toLowerCase() : '';

  const metadata: EncryptedMetadata = {
    originalName: params.originalName,
    extension,
    mimeType: params.isFolder ? 'inode/directory' : params.mimeType || 'application/octet-stream',
    folderPath: params.folderPath || '/',
    size: params.plainBytes.length,
    sha256: sha256Hex(params.plainBytes),
    createdAt: Date.now(),
    updatedAt: Date.now(),
    exifStripped: true,
    note: params.note,
  };

  const metaNonce = randomBytes(24);
  const metaCipher = xchacha20poly1305(dek, metaNonce).encrypt(
    new TextEncoder().encode(JSON.stringify(metadata))
  );

  const wrapNonce = randomBytes(24);
  const wrappedDek = xchacha20poly1305(params.masterKey, wrapNonce).encrypt(dek);

  return {
    opaqueObjectId,
    isFolder: Boolean(params.isFolder),
    encryptedSize: params.plainBytes.length,
    paddedSize: packedPayload.length,
    chunkCount: Math.max(1, Math.ceil(packedPayload.length / (1024 * 1024))),
    keyVersion: params.keyVersion ?? 1,
    containerVersion: 'ROOH-V1',
    encryptedMetadataBlob: toBase64(metaCipher),
    encryptedMetadataNonce: toBase64(metaNonce),
    wrappedDek: toBase64(wrappedDek),
    wrappedDekNonce: toBase64(wrapNonce),
    ciphertextB64: toBase64(packedPayload),
  };
}

export function unwrapDek(masterKey: Uint8Array, wrappedDekB64: string, wrappedDekNonceB64: string): Uint8Array {
  return xchacha20poly1305(masterKey, fromBase64(wrappedDekNonceB64)).decrypt(
    fromBase64(wrappedDekB64)
  );
}

export function decryptVaultMetadata(
  masterKey: Uint8Array,
  item: Pick<
    VaultFile,
    'wrappedDek' | 'wrappedDekNonce' | 'encryptedMetadataBlob' | 'encryptedMetadataNonce'
  >
): EncryptedMetadata {
  const dek = unwrapDek(masterKey, item.wrappedDek, item.wrappedDekNonce);
  const rawMeta = xchacha20poly1305(dek, fromBase64(item.encryptedMetadataNonce)).decrypt(
    fromBase64(item.encryptedMetadataBlob)
  );
  return JSON.parse(new TextDecoder().decode(rawMeta)) as EncryptedMetadata;
}

export function decryptVaultPayload(params: {
  masterKey: Uint8Array;
  wrappedDek: string;
  wrappedDekNonce: string;
  ciphertextB64: string;
  expectedSha256?: string;
}): Uint8Array {
  const dek = unwrapDek(params.masterKey, params.wrappedDek, params.wrappedDekNonce);
  const packed = fromBase64(params.ciphertextB64);
  if (packed.length < 28) {
    throw new Error('Encrypted object payload is truncated.');
  }
  const nonce = packed.subarray(0, 24);
  const ciphertext = packed.subarray(24);
  const padded = xchacha20poly1305(dek, nonce).decrypt(ciphertext);
  const plain = unpadPlaintext(padded);

  if (params.expectedSha256 && sha256Hex(plain) !== params.expectedSha256) {
    throw new Error('Cryptographic SHA-256 integrity mismatch after decryption.');
  }
  return plain;
}
