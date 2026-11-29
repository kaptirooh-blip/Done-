import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id } from '@noble/hashes/argon2.js';
import {
  ROOH_ARGON2_PARAMS,
  fromBase64,
  padPlaintext,
  randomBytes,
  sha256Hex,
  toBase64,
  unpadPlaintext,
} from './roohVaultCrypto.ts';

const MAGIC_BYTES = new TextEncoder().encode('ROOHMEDIA1'); // 10 bytes

export interface RoohSealedMediaInnerMeta {
  originalName: string;
  mimeType: string;
  size: number;
  sha256: string;
  createdAt: number;
}

export interface RoohSealedMediaHeader {
  format: 'ROOH-MEDIA-V1';
  cipher: 'XChaCha20-Poly1305';
  kdf: string;
  kdfSalt: string;
  keyFingerprint: string;
  wrappedDekByKey: string;
  wrappedDekByKeyNonce: string;
  wrappedDekByPass?: string;
  wrappedDekByPassNonce?: string;
  encryptedMeta: string;
  encryptedMetaNonce: string;
}

export interface RoohSealedMediaResult {
  encryptedBytes: Uint8Array;
  opaqueFilename: string;
  roohKeyString: string;
  roohKeyFileJson: string;
  keyFilename: string;
  keyFingerprint: string;
  sha256: string;
  originalSize: number;
}

export interface RoohOpenedMediaResult {
  bytes: Uint8Array;
  filename: string;
  mimeType: string;
  size: number;
  sha256: string;
  createdAt: number;
  integrityVerified: boolean;
  keyFingerprint: string;
  unlockMethod: 'rooh-key' | 'passphrase';
}

function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str: string): Uint8Array {
  let padded = str.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) padded += '=';
  return fromBase64(padded);
}

export function generateRoohKeyString(): string {
  const keyBytes = randomBytes(32); // 256-bit offline crypto key
  return `ROOH-KEY-V1-${toBase64Url(keyBytes)}`;
}

export function isRoohKeyFormat(rawInput: string): boolean {
  const trimmed = rawInput.trim();
  if (trimmed.startsWith('ROOH-KEY-V1-')) return true;
  if (/^[0-9a-f]{64}$/i.test(trimmed)) return true;
  if (trimmed.startsWith('{') && trimmed.includes('"ROOH-KEY-V1"')) return true;
  return false;
}

export function parseRoohKeyMaterial(rawInput: string): Uint8Array {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('ROOH Key is empty.');
  }

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as { format?: string; key?: string };
      if (parsed.format === 'ROOH-KEY-V1' && typeof parsed.key === 'string') {
        return parseRoohKeyMaterial(parsed.key);
      }
    } catch {
      throw new Error('Malformed .roohkey file JSON.');
    }
  }

  if (trimmed.startsWith('ROOH-KEY-V1-')) {
    const tokenPart = trimmed.slice('ROOH-KEY-V1-'.length).trim();
    const bytes = fromBase64Url(tokenPart);
    if (bytes.length !== 32) {
      throw new Error('Invalid ROOH Key length (must be 256-bit / 32 bytes).');
    }
    return bytes;
  }

  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      out[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  throw new Error('Unrecognized ROOH Key format. Expected ROOH-KEY-V1-... or .roohkey file.');
}

export function formatRoohKeyFileJson(params: {
  roohKeyString: string;
  keyFingerprint: string;
  opaqueFilename: string;
}): string {
  return JSON.stringify(
    {
      format: 'ROOH-KEY-V1',
      cipher: 'XChaCha20-Poly1305',
      keyFingerprint: params.keyFingerprint,
      opaquePackage: params.opaqueFilename,
      createdAt: new Date().toISOString(),
      key: params.roohKeyString,
      note: 'Keep this offline ROOH Crypto Key safe. Without it (or your optional passphrase), the encrypted .rooh.enc file cannot be opened.',
    },
    null,
    2
  );
}

export function sealMediaWithRoohKey(params: {
  bytes: Uint8Array;
  filename: string;
  mimeType?: string;
  roohKeyString?: string;
  passphrase?: string;
  padBlockSize?: number;
}): RoohSealedMediaResult {
  if (!params.bytes || params.bytes.length === 0) {
    throw new Error('Cannot encrypt an empty file.');
  }

  const roohKeyString = params.roohKeyString?.trim() || generateRoohKeyString();
  const roohKeyBytes = parseRoohKeyMaterial(roohKeyString);
  const keyFingerprint = sha256Hex(roohKeyBytes).slice(0, 12);

  const dek = randomBytes(32);
  const kdfSalt = randomBytes(16);
  const sha256 = sha256Hex(params.bytes);

  const innerMeta: RoohSealedMediaInnerMeta = {
    originalName: params.filename || 'rooh-media.bin',
    mimeType: params.mimeType || 'application/octet-stream',
    size: params.bytes.length,
    sha256,
    createdAt: Date.now(),
  };

  // Encrypt inner metadata with DEK (zero metadata leakage on outer file)
  const metaNonce = randomBytes(24);
  const encryptedMeta = xchacha20poly1305(dek, metaNonce).encrypt(
    new TextEncoder().encode(JSON.stringify(innerMeta))
  );

  // Wrap DEK with 256-bit ROOH Crypto Key
  const wrapKeyNonce = randomBytes(24);
  const wrappedDekByKey = xchacha20poly1305(roohKeyBytes, wrapKeyNonce).encrypt(dek);

  // Optional Argon2id passphrase wrapping so user can open offline via either ROOH Key OR passphrase
  let wrappedDekByPass: string | undefined;
  let wrappedDekByPassNonce: string | undefined;
  const cleanPass = params.passphrase?.trim();
  if (cleanPass) {
    if (cleanPass.length < 6) {
      throw new Error('Optional offline passphrase must be at least 6 characters.');
    }
    const kek = argon2id(new TextEncoder().encode(cleanPass), kdfSalt, ROOH_ARGON2_PARAMS);
    const passNonce = randomBytes(24);
    wrappedDekByPass = toBase64(xchacha20poly1305(kek, passNonce).encrypt(dek));
    wrappedDekByPassNonce = toBase64(passNonce);
  }

  // Pad payload (4KB default) and encrypt under DEK with 24-byte nonce
  const padded = padPlaintext(params.bytes, params.padBlockSize ?? 4096);
  const payloadNonce = randomBytes(24);
  const payloadCiphertext = xchacha20poly1305(dek, payloadNonce).encrypt(padded);

  const header: RoohSealedMediaHeader = {
    format: 'ROOH-MEDIA-V1',
    cipher: 'XChaCha20-Poly1305',
    kdf: `argon2id-t${ROOH_ARGON2_PARAMS.t}-m${ROOH_ARGON2_PARAMS.m}-p${ROOH_ARGON2_PARAMS.p}`,
    kdfSalt: toBase64(kdfSalt),
    keyFingerprint,
    wrappedDekByKey: toBase64(wrappedDekByKey),
    wrappedDekByKeyNonce: toBase64(wrapKeyNonce),
    ...(wrappedDekByPass && wrappedDekByPassNonce
      ? { wrappedDekByPass, wrappedDekByPassNonce }
      : {}),
    encryptedMeta: toBase64(encryptedMeta),
    encryptedMetaNonce: toBase64(metaNonce),
  };

  const headerBytes = new TextEncoder().encode(JSON.stringify(header));
  const totalLen = MAGIC_BYTES.length + 4 + headerBytes.length + payloadNonce.length + payloadCiphertext.length;
  const encryptedBytes = new Uint8Array(totalLen);

  let offset = 0;
  encryptedBytes.set(MAGIC_BYTES, offset);
  offset += MAGIC_BYTES.length;

  const dv = new DataView(encryptedBytes.buffer, offset, 4);
  dv.setUint32(0, headerBytes.length, false);
  offset += 4;

  encryptedBytes.set(headerBytes, offset);
  offset += headerBytes.length;

  encryptedBytes.set(payloadNonce, offset);
  offset += payloadNonce.length;

  encryptedBytes.set(payloadCiphertext, offset);

  const opaqueId = sha256.slice(0, 10);
  const opaqueFilename = `rooh_sealed_${opaqueId}.rooh.enc`;
  const keyFilename = `rooh_key_${opaqueId}.roohkey`;

  return {
    encryptedBytes,
    opaqueFilename,
    roohKeyString,
    roohKeyFileJson: formatRoohKeyFileJson({
      roohKeyString,
      keyFingerprint,
      opaqueFilename,
    }),
    keyFilename,
    keyFingerprint,
    sha256,
    originalSize: params.bytes.length,
  };
}

export function inspectSealedRoohEnvelope(encryptedBytes: Uint8Array): {
  header: RoohSealedMediaHeader;
  payloadNonce: Uint8Array;
  payloadCiphertext: Uint8Array;
} {
  if (!encryptedBytes || encryptedBytes.length < MAGIC_BYTES.length + 4 + 24 + 16) {
    throw new Error('File is too short to be a valid .rooh.enc encrypted container.');
  }

  for (let i = 0; i < MAGIC_BYTES.length; i += 1) {
    if (encryptedBytes[i] !== MAGIC_BYTES[i]) {
      throw new Error('Not a ROOH-MEDIA-V1 (.rooh.enc) offline encrypted file.');
    }
  }

  const dv = new DataView(encryptedBytes.buffer, encryptedBytes.byteOffset + MAGIC_BYTES.length, 4);
  const headerLen = dv.getUint32(0, false);
  const headerStart = MAGIC_BYTES.length + 4;
  const headerEnd = headerStart + headerLen;

  if (headerLen <= 0 || headerLen > 65_536 || headerEnd + 24 > encryptedBytes.length) {
    throw new Error('Corrupted .rooh.enc header length.');
  }

  let header: RoohSealedMediaHeader;
  try {
    header = JSON.parse(new TextDecoder().decode(encryptedBytes.subarray(headerStart, headerEnd))) as RoohSealedMediaHeader;
  } catch {
    throw new Error('Corrupted .rooh.enc JSON header.');
  }

  if (header.format !== 'ROOH-MEDIA-V1' || !header.wrappedDekByKey || !header.encryptedMeta) {
    throw new Error('Unsupported or malformed ROOH-MEDIA-V1 envelope.');
  }

  const payloadNonce = encryptedBytes.subarray(headerEnd, headerEnd + 24);
  const payloadCiphertext = encryptedBytes.subarray(headerEnd + 24);

  return { header, payloadNonce, payloadCiphertext };
}

export function openSealedMediaOffline(params: {
  encryptedBytes: Uint8Array;
  roohKeyOrPassphrase: string;
}): RoohOpenedMediaResult {
  const credential = params.roohKeyOrPassphrase.trim();
  if (!credential) {
    throw new Error('Enter your ROOH Key (ROOH-KEY-V1-...), select a .roohkey file, or enter your passphrase.');
  }

  const { header, payloadNonce, payloadCiphertext } = inspectSealedRoohEnvelope(params.encryptedBytes);

  let dek: Uint8Array | null = null;
  let unlockMethod: 'rooh-key' | 'passphrase' = 'rooh-key';

  if (isRoohKeyFormat(credential)) {
    const keyBytes = parseRoohKeyMaterial(credential);
    try {
      dek = xchacha20poly1305(keyBytes, fromBase64(header.wrappedDekByKeyNonce)).decrypt(
        fromBase64(header.wrappedDekByKey)
      );
      unlockMethod = 'rooh-key';
    } catch {
      throw new Error('Incorrect ROOH Crypto Key. Poly1305 authentication tag rejected decryption.');
    }
  } else {
    if (!header.wrappedDekByPass || !header.wrappedDekByPassNonce) {
      throw new Error(
        'This .rooh.enc file is locked exclusively with a 256-bit ROOH Key (ROOH-KEY-V1-...). Please paste your ROOH Key or upload your .roohkey file.'
      );
    }
    try {
      const salt = fromBase64(header.kdfSalt);
      const kek = argon2id(new TextEncoder().encode(credential), salt, ROOH_ARGON2_PARAMS);
      dek = xchacha20poly1305(kek, fromBase64(header.wrappedDekByPassNonce)).decrypt(
        fromBase64(header.wrappedDekByPass)
      );
      unlockMethod = 'passphrase';
    } catch {
      throw new Error('Incorrect passphrase. Argon2id + XChaCha20-Poly1305 authentication failed.');
    }
  }

  let innerMeta: RoohSealedMediaInnerMeta;
  try {
    const rawMeta = xchacha20poly1305(dek, fromBase64(header.encryptedMetaNonce)).decrypt(
      fromBase64(header.encryptedMeta)
    );
    innerMeta = JSON.parse(new TextDecoder().decode(rawMeta)) as RoohSealedMediaInnerMeta;
  } catch {
    throw new Error('Encrypted metadata could not be verified.');
  }

  let paddedPlain: Uint8Array;
  try {
    paddedPlain = xchacha20poly1305(dek, payloadNonce).decrypt(payloadCiphertext);
  } catch {
    throw new Error('File ciphertext tampered or corrupted (XChaCha20-Poly1305 tag mismatch).');
  }

  const plainBytes = unpadPlaintext(paddedPlain);
  const actualSha = sha256Hex(plainBytes);
  const integrityVerified = actualSha === innerMeta.sha256;
  if (!integrityVerified) {
    throw new Error('SHA-256 integrity verification failed after decryption.');
  }

  return {
    bytes: plainBytes,
    filename: innerMeta.originalName,
    mimeType: innerMeta.mimeType,
    size: innerMeta.size,
    sha256: innerMeta.sha256,
    createdAt: innerMeta.createdAt,
    integrityVerified,
    keyFingerprint: header.keyFingerprint,
    unlockMethod,
  };
}
