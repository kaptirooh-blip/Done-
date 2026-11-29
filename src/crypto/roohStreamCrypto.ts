import { sha256 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id } from '@noble/hashes/argon2.js';
import {
  ROOH_ARGON2_PARAMS,
  fromBase64,
  generateOpaqueObjectId,
  randomBytes,
  toBase64,
  toHex,
} from './roohVaultCrypto.ts';
import type { EncryptedMetadata } from '../types.ts';

export const DEFAULT_STREAM_CHUNK_SIZE = 1024 * 1024; // 1 MB default chunk
export const ROOH_STREAM_MAGIC = new Uint8Array([0x52, 0x4f, 0x4f, 0x48, 0x45, 0x4e, 0x43, 0x31]); // "ROOHENC1"
export const ROOH_STREAM_VERSION = 2;

export interface StreamProgressInfo {
  phase: 'encrypting' | 'uploading' | 'downloading' | 'decrypting';
  processedBytes: number;
  totalBytes: number;
  percent: number;
  chunkIndex: number;
  totalChunks: number;
  speedBps: number;
  etaSeconds: number;
}

export interface RoohStreamHeader {
  format: 'ROOH-STREAM-V2';
  version: number;
  cipher: 'AES-256-GCM';
  kdf: 'argon2id';
  kdfSaltB64: string;
  kdfParams: string;
  opaqueObjectId: string;
  chunkSize: number;
  totalChunks: number;
  originalSize: number;
  wrappedDekB64: string;
  wrappedDekNonceB64: string;
  encryptedMetadataB64: string;
  encryptedMetadataNonceB64: string;
}

export interface StreamChunkEnvelope {
  chunkIndex: number;
  plainLength: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  frameBytes: Uint8Array; // [4B plainLen][4B cipherLen][12B nonce][cipherBytes]
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto API is required for AES-256-GCM encryption.');
  }
  return subtle;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function deriveChunkNonce(prefix4: Uint8Array, chunkIndex: number): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce.set(prefix4.subarray(0, 4), 0);
  const view = new DataView(nonce.buffer);
  view.setUint32(4, Math.floor(chunkIndex / 0x100000000), false);
  view.setUint32(8, chunkIndex >>> 0, false);
  return nonce;
}

function buildChunkAad(
  opaqueObjectId: string,
  chunkIndex: number,
  totalChunks: number,
  plainLength: number
): Uint8Array {
  return new TextEncoder().encode(
    `ROOHENC1|chunk|${opaqueObjectId}|${chunkIndex}|${totalChunks}|${plainLength}`
  );
}

function buildMetadataAad(opaqueObjectId: string): Uint8Array {
  return new TextEncoder().encode(`ROOHENC1|meta|${opaqueObjectId}`);
}

export function packChunkFrame(
  plainLength: number,
  nonce: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  if (nonce.length !== 12) {
    throw new Error('AES-GCM chunk nonce must be 12 bytes.');
  }
  const frame = new Uint8Array(8 + 12 + ciphertext.length);
  const view = new DataView(frame.buffer);
  view.setUint32(0, plainLength >>> 0, false);
  view.setUint32(4, ciphertext.length >>> 0, false);
  frame.set(nonce, 8);
  frame.set(ciphertext, 20);
  return frame;
}

export function unpackChunkFrame(frame: Uint8Array): {
  plainLength: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
} {
  if (frame.length < 20 + 16) {
    throw new Error('Corrupted or truncated encrypted chunk frame.');
  }
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const plainLength = view.getUint32(0, false);
  const cipherLength = view.getUint32(4, false);
  if (frame.length !== 20 + cipherLength) {
    throw new Error(
      `Chunk frame length mismatch (expected ${20 + cipherLength} B, got ${frame.length} B).`
    );
  }
  return {
    plainLength,
    nonce: frame.subarray(8, 20),
    ciphertext: frame.subarray(20),
  };
}

export async function importAes256GcmKey(rawKey: Uint8Array): Promise<CryptoKey> {
  if (rawKey.length !== 32) {
    throw new Error('AES-256-GCM requires a 32-byte key.');
  }
  return getSubtle().importKey('raw', toArrayBuffer(rawKey), { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

export async function encryptMetadataWithDek(params: {
  dekBytes: Uint8Array;
  opaqueObjectId: string;
  metadata: EncryptedMetadata;
}): Promise<{ encryptedMetadataB64: string; encryptedMetadataNonceB64: string }> {
  const key = await importAes256GcmKey(params.dekBytes);
  const nonce = randomBytes(12);
  const aad = buildMetadataAad(params.opaqueObjectId);
  const plain = new TextEncoder().encode(JSON.stringify(params.metadata));
  const cipherBuf = await getSubtle().encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    key,
    toArrayBuffer(plain)
  );
  return {
    encryptedMetadataB64: toBase64(new Uint8Array(cipherBuf)),
    encryptedMetadataNonceB64: toBase64(nonce),
  };
}

export async function decryptMetadataWithDek(params: {
  dekBytes: Uint8Array;
  opaqueObjectId: string;
  encryptedMetadataB64: string;
  encryptedMetadataNonceB64: string;
}): Promise<EncryptedMetadata> {
  const key = await importAes256GcmKey(params.dekBytes);
  const nonce = fromBase64(params.encryptedMetadataNonceB64);
  const cipher = fromBase64(params.encryptedMetadataB64);
  const aad = buildMetadataAad(params.opaqueObjectId);
  try {
    const plainBuf = await getSubtle().decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      key,
      toArrayBuffer(cipher)
    );
    return JSON.parse(new TextDecoder().decode(new Uint8Array(plainBuf))) as EncryptedMetadata;
  } catch {
    throw new Error('Metadata authentication failed (corrupted container or invalid key).');
  }
}

/**
 * Supports decrypting BOTH ROOH-V1 (XChaCha20-Poly1305) and ROOH-STREAM-V2 (AES-256-GCM) metadata.
 */
export async function decryptAnyVaultMetadata(params: {
  masterKey: Uint8Array;
  opaqueObjectId: string;
  containerVersion: string;
  wrappedDek: string;
  wrappedDekNonce: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
}): Promise<EncryptedMetadata> {
  const dek = xchacha20poly1305(params.masterKey, fromBase64(params.wrappedDekNonce)).decrypt(
    fromBase64(params.wrappedDek)
  );
  if (params.containerVersion === 'ROOH-STREAM-V2') {
    return decryptMetadataWithDek({
      dekBytes: dek,
      opaqueObjectId: params.opaqueObjectId,
      encryptedMetadataB64: params.encryptedMetadataBlob,
      encryptedMetadataNonceB64: params.encryptedMetadataNonce,
    });
  }
  const rawMeta = xchacha20poly1305(dek, fromBase64(params.encryptedMetadataNonce)).decrypt(
    fromBase64(params.encryptedMetadataBlob)
  );
  return JSON.parse(new TextDecoder().decode(rawMeta)) as EncryptedMetadata;
}

export function extractFileExtension(filename: string): string {
  const clean = filename.split(/[/\\]/).pop() || '';
  const dotIdx = clean.lastIndexOf('.');
  return dotIdx > 0 ? clean.slice(dotIdx + 1).toLowerCase() : '';
}

function getSpeedAndEta(
  startedAt: number,
  processedBytes: number,
  totalBytes: number
): { speedBps: number; etaSeconds: number } {
  const elapsedSec = Math.max(0.05, (Date.now() - startedAt) / 1000);
  const speedBps = processedBytes / elapsedSec;
  const remaining = Math.max(0, totalBytes - processedBytes);
  const etaSeconds = speedBps > 0 ? remaining / speedBps : 0;
  return { speedBps, etaSeconds };
}

/**
 * Streams a Blob/File chunk-by-chunk, encrypting each chunk independently with AES-256-GCM
 * without loading the full file into memory.
 */
export async function streamEncryptBlobChunks(params: {
  file: Blob;
  originalName: string;
  mimeType: string;
  folderPath?: string;
  masterKey: Uint8Array;
  chunkSize?: number;
  opaqueObjectId?: string;
  signal?: AbortSignal;
  onChunkEncrypted: (chunk: StreamChunkEnvelope) => Promise<void>;
  onProgress?: (info: StreamProgressInfo) => void;
}): Promise<{
  opaqueObjectId: string;
  encryptedSize: number;
  paddedSize: number;
  chunkSize: number;
  totalChunks: number;
  sha256Hex: string;
  wrappedDek: string;
  wrappedDekNonce: string;
  encryptedMetadataBlob: string;
  encryptedMetadataNonce: string;
  metadata: EncryptedMetadata;
}> {
  const chunkSize = Math.max(64 * 1024, Math.min(params.chunkSize ?? DEFAULT_STREAM_CHUNK_SIZE, 16 * 1024 * 1024));
  const opaqueObjectId = params.opaqueObjectId || generateOpaqueObjectId();
  const totalBytes = params.file.size;
  const totalChunks = Math.max(1, Math.ceil(totalBytes / chunkSize));

  const dekBytes = randomBytes(32);
  const aesKey = await importAes256GcmKey(dekBytes);
  const noncePrefix4 = randomBytes(4);
  const wrapNonce = randomBytes(24);
  const wrappedDek = xchacha20poly1305(params.masterKey, wrapNonce).encrypt(dekBytes);

  const hasher = sha256.create();
  const startedAt = Date.now();
  let processedBytes = 0;
  let paddedSize = 0;

  for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex += 1) {
    if (params.signal?.aborted) {
      throw new Error('Encryption cancelled by user.');
    }

    const start = chunkIndex * chunkSize;
    const end = Math.min(totalBytes, start + chunkSize);
    const slice = params.file.slice(start, end);
    const plainBytes = new Uint8Array(await slice.arrayBuffer());

    hasher.update(plainBytes);

    const nonce = deriveChunkNonce(noncePrefix4, chunkIndex);
    const aad = buildChunkAad(opaqueObjectId, chunkIndex, totalChunks, plainBytes.length);
    const cipherBuf = await getSubtle().encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      aesKey,
      toArrayBuffer(plainBytes)
    );
    const ciphertext = new Uint8Array(cipherBuf);
    const frameBytes = packChunkFrame(plainBytes.length, nonce, ciphertext);
    paddedSize += frameBytes.length;

    await params.onChunkEncrypted({
      chunkIndex,
      plainLength: plainBytes.length,
      nonce,
      ciphertext,
      frameBytes,
    });

    processedBytes = end;
    const { speedBps, etaSeconds } = getSpeedAndEta(startedAt, processedBytes, totalBytes);
    params.onProgress?.({
      phase: 'encrypting',
      processedBytes,
      totalBytes,
      percent: totalBytes === 0 ? 100 : Math.min(100, (processedBytes / totalBytes) * 100),
      chunkIndex,
      totalChunks,
      speedBps,
      etaSeconds,
    });
  }

  const fileHash = toHex(hasher.digest());
  const now = Date.now();
  const metadata: EncryptedMetadata = {
    originalName: params.originalName,
    extension: extractFileExtension(params.originalName),
    mimeType: params.mimeType || 'application/octet-stream',
    folderPath: params.folderPath || '/',
    size: totalBytes,
    sha256: fileHash,
    createdAt: now,
    updatedAt: now,
    exifStripped: false,
    chunkSize,
    totalChunks,
  };

  const { encryptedMetadataB64, encryptedMetadataNonceB64 } = await encryptMetadataWithDek({
    dekBytes,
    opaqueObjectId,
    metadata,
  });

  // Zero sensitive DEK bytes from memory once wrapped
  dekBytes.fill(0);

  return {
    opaqueObjectId,
    encryptedSize: totalBytes,
    paddedSize,
    chunkSize,
    totalChunks,
    sha256Hex: fileHash,
    wrappedDek: toBase64(wrappedDek),
    wrappedDekNonce: toBase64(wrapNonce),
    encryptedMetadataBlob: encryptedMetadataB64,
    encryptedMetadataNonce: encryptedMetadataNonceB64,
    metadata,
  };
}

/**
 * Decrypts a single AES-256-GCM chunk frame, authenticating its position, objectId, and length.
 */
export async function decryptStreamChunkFrame(params: {
  aesKey: CryptoKey;
  opaqueObjectId: string;
  chunkIndex: number;
  totalChunks: number;
  frameBytes: Uint8Array;
}): Promise<Uint8Array> {
  const { plainLength, nonce, ciphertext } = unpackChunkFrame(params.frameBytes);
  const aad = buildChunkAad(
    params.opaqueObjectId,
    params.chunkIndex,
    params.totalChunks,
    plainLength
  );
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await getSubtle().decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      params.aesKey,
      toArrayBuffer(ciphertext)
    );
  } catch {
    throw new Error(
      `Chunk #${params.chunkIndex} failed AES-256-GCM authentication (corrupted file, tampered chunk, or wrong key).`
    );
  }

  const plainBytes = new Uint8Array(plainBuf);
  if (plainBytes.length !== plainLength) {
    throw new Error(`Decrypted chunk #${params.chunkIndex} size mismatch.`);
  }
  return plainBytes;
}

/**
 * Encrypts any local File/Blob directly into a standalone downloadable `.rooh` binary file
 * using a passphrase (Argon2id) or unlocked master key, chunk-by-chunk without loading full file into RAM.
 */
export async function encryptFileToRoohContainer(params: {
  file: Blob;
  originalName: string;
  mimeType: string;
  passphrase?: string;
  masterKey?: Uint8Array;
  chunkSize?: number;
  signal?: AbortSignal;
  onProgress?: (info: StreamProgressInfo) => void;
}): Promise<{
  roohBlob: Blob;
  roohFilename: string;
  opaqueObjectId: string;
  sha256: string;
  totalChunks: number;
}> {
  let wrappingKey: Uint8Array;
  let kdfSaltB64 = '';
  let kdfParams = '';
  if (params.passphrase) {
    const salt = randomBytes(16);
    wrappingKey = argon2id(new TextEncoder().encode(params.passphrase.trim()), salt, ROOH_ARGON2_PARAMS);
    kdfSaltB64 = toBase64(salt);
    kdfParams = `argon2id-t${ROOH_ARGON2_PARAMS.t}-m${ROOH_ARGON2_PARAMS.m}-p${ROOH_ARGON2_PARAMS.p}`;
  } else if (params.masterKey) {
    wrappingKey = params.masterKey;
    kdfParams = 'vault-master-key';
  } else {
    throw new Error('Either passphrase or unlocked vault masterKey is required.');
  }

  const frameParts: BlobPart[] = [];
  const result = await streamEncryptBlobChunks({
    file: params.file,
    originalName: params.originalName,
    mimeType: params.mimeType,
    masterKey: wrappingKey,
    chunkSize: params.chunkSize ?? DEFAULT_STREAM_CHUNK_SIZE,
    signal: params.signal,
    onProgress: params.onProgress,
    onChunkEncrypted: async (chunk) => {
      const copy = new Uint8Array(chunk.frameBytes.byteLength);
      copy.set(chunk.frameBytes);
      frameParts.push(copy);
    },
  });

  if (params.passphrase) {
    wrappingKey.fill(0);
  }

  const header: RoohStreamHeader = {
    format: 'ROOH-STREAM-V2',
    version: ROOH_STREAM_VERSION,
    cipher: 'AES-256-GCM',
    kdf: 'argon2id',
    kdfSaltB64,
    kdfParams,
    opaqueObjectId: result.opaqueObjectId,
    chunkSize: result.chunkSize,
    totalChunks: result.totalChunks,
    originalSize: result.encryptedSize,
    wrappedDekB64: result.wrappedDek,
    wrappedDekNonceB64: result.wrappedDekNonce,
    encryptedMetadataB64: result.encryptedMetadataBlob,
    encryptedMetadataNonceB64: result.encryptedMetadataNonce,
  };

  const headerBytes = new TextEncoder().encode(JSON.stringify(header));
  const prefix = new Uint8Array(8 + 4 + 4);
  prefix.set(ROOH_STREAM_MAGIC, 0);
  const pView = new DataView(prefix.buffer);
  pView.setUint32(8, ROOH_STREAM_VERSION, false);
  pView.setUint32(12, headerBytes.length, false);

  const roohBlob = new Blob([prefix, headerBytes, ...frameParts], {
    type: 'application/octet-stream',
  });

  return {
    roohBlob,
    roohFilename: `${params.originalName}.rooh`,
    opaqueObjectId: result.opaqueObjectId,
    sha256: result.sha256Hex,
    totalChunks: result.totalChunks,
  };
}

/**
 * Inspects a `.rooh` container header without decrypting the payload.
 */
export async function parseRoohContainerHeader(roohFile: Blob): Promise<{
  header: RoohStreamHeader;
  dataOffset: number;
}> {
  if (roohFile.size < 16) {
    throw new Error('Invalid .rooh file: file is too small or empty.');
  }
  const prefix = new Uint8Array(await roohFile.slice(0, 16).arrayBuffer());
  for (let i = 0; i < ROOH_STREAM_MAGIC.length; i += 1) {
    if (prefix[i] !== ROOH_STREAM_MAGIC[i]) {
      throw new Error('Invalid .rooh file: missing ROOHENC1 cryptographic container header.');
    }
  }
  const view = new DataView(prefix.buffer);
  const version = view.getUint32(8, false);
  const headerLen = view.getUint32(12, false);
  if (version !== ROOH_STREAM_VERSION || headerLen <= 0 || headerLen > 1024 * 1024) {
    throw new Error('Unsupported or corrupted .rooh container header length.');
  }
  if (roohFile.size < 16 + headerLen) {
    throw new Error('Truncated .rooh file header.');
  }

  const headerBytes = new Uint8Array(await roohFile.slice(16, 16 + headerLen).arrayBuffer());
  let header: RoohStreamHeader;
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes)) as RoohStreamHeader;
  } catch {
    throw new Error('Corrupted .rooh JSON header.');
  }
  if (header.format !== 'ROOH-STREAM-V2' || !header.wrappedDekB64 || !header.encryptedMetadataB64) {
    throw new Error('Malformed .rooh stream header fields.');
  }

  return { header, dataOffset: 16 + headerLen };
}

/**
 * Streams and decrypts a `.rooh` file chunk-by-chunk, verifies every AES-256-GCM chunk tag
 * and final SHA-256 hash, and returns a Blob matching the original binary bytes + MIME type.
 */
export async function decryptRoohContainerToBlob(params: {
  roohFile: Blob;
  passphrase?: string;
  masterKey?: Uint8Array;
  signal?: AbortSignal;
  onProgress?: (info: StreamProgressInfo) => void;
}): Promise<{
  blob: Blob;
  metadata: EncryptedMetadata;
  sha256Verified: boolean;
}> {
  const { header, dataOffset } = await parseRoohContainerHeader(params.roohFile);

  let wrappingKey: Uint8Array;
  if (header.kdfSaltB64) {
    if (!params.passphrase) {
      throw new Error('This .rooh archive requires a decryption passphrase.');
    }
    wrappingKey = argon2id(
      new TextEncoder().encode(params.passphrase.trim()),
      fromBase64(header.kdfSaltB64),
      ROOH_ARGON2_PARAMS
    );
  } else if (params.masterKey) {
    wrappingKey = params.masterKey;
  } else {
    throw new Error('Unlock your Vault Master Key or provide the encryption key to decrypt.');
  }

  let dekBytes: Uint8Array;
  try {
    dekBytes = xchacha20poly1305(wrappingKey, fromBase64(header.wrappedDekNonceB64)).decrypt(
      fromBase64(header.wrappedDekB64)
    );
  } catch {
    if (header.kdfSaltB64) wrappingKey.fill(0);
    throw new Error('Incorrect decryption password or invalid key for this .rooh file.');
  }
  if (header.kdfSaltB64) wrappingKey.fill(0);

  const metadata = await decryptMetadataWithDek({
    dekBytes,
    opaqueObjectId: header.opaqueObjectId,
    encryptedMetadataB64: header.encryptedMetadataB64,
    encryptedMetadataNonceB64: header.encryptedMetadataNonceB64,
  });

  const aesKey = await importAes256GcmKey(dekBytes);
  dekBytes.fill(0);

  const hasher = sha256.create();
  const plainParts: BlobPart[] = [];
  const startedAt = Date.now();
  let cursor = dataOffset;
  let processedPlainBytes = 0;

  for (let chunkIndex = 0; chunkIndex < header.totalChunks; chunkIndex += 1) {
    if (params.signal?.aborted) {
      throw new Error('Decryption cancelled by user.');
    }
    if (cursor + 20 > params.roohFile.size) {
      throw new Error(`Truncated .rooh file: missing chunk #${chunkIndex} header.`);
    }

    const prefixBuf = new Uint8Array(await params.roohFile.slice(cursor, cursor + 8).arrayBuffer());
    const pView = new DataView(prefixBuf.buffer);
    const cipherLen = pView.getUint32(4, false);
    const frameTotalLen = 20 + cipherLen;
    if (cursor + frameTotalLen > params.roohFile.size) {
      throw new Error(`Truncated .rooh file: incomplete chunk #${chunkIndex} payload.`);
    }

    const frameBytes = new Uint8Array(
      await params.roohFile.slice(cursor, cursor + frameTotalLen).arrayBuffer()
    );
    cursor += frameTotalLen;

    const plainBytes = await decryptStreamChunkFrame({
      aesKey,
      opaqueObjectId: header.opaqueObjectId,
      chunkIndex,
      totalChunks: header.totalChunks,
      frameBytes,
    });

    hasher.update(plainBytes);
    const outCopy = new Uint8Array(plainBytes.byteLength);
    outCopy.set(plainBytes);
    plainParts.push(outCopy);
    processedPlainBytes += plainBytes.length;

    const { speedBps, etaSeconds } = getSpeedAndEta(startedAt, processedPlainBytes, header.originalSize);
    params.onProgress?.({
      phase: 'decrypting',
      processedBytes: processedPlainBytes,
      totalBytes: header.originalSize,
      percent:
        header.originalSize === 0
          ? 100
          : Math.min(100, (processedPlainBytes / header.originalSize) * 100),
      chunkIndex,
      totalChunks: header.totalChunks,
      speedBps,
      etaSeconds,
    });
  }

  if (cursor !== params.roohFile.size) {
    throw new Error('Encrypted .rooh container contains unexpected trailing bytes or corruption.');
  }

  const computedHash = toHex(hasher.digest());
  if (metadata.sha256 && computedHash !== metadata.sha256) {
    throw new Error('Final SHA-256 integrity verification failed after decryption.');
  }

  const restoredBlob = new Blob(plainParts, {
    type: metadata.mimeType || 'application/octet-stream',
  });

  return {
    blob: restoredBlob,
    metadata,
    sha256Verified: computedHash === metadata.sha256,
  };
}
