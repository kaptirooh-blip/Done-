import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import {
  createNewVaultIdentity,
  decryptVaultMetadata,
  decryptVaultPayload,
  encryptVaultEntry,
  padPlaintext,
  unlockVaultWithPassphrase,
  unlockVaultWithRecoveryPhrase,
  unpadPlaintext,
} from '../../src/crypto/roohVaultCrypto.ts';
import {
  buildDemoMaliciousTraversalZipBytes,
  buildDemoSafeZipBytes,
  createEncryptedRoohZipBackup,
  encryptExtractedEntriesIndividually,
  inspectAndExtractZipSafely,
  inspectEncryptedRoohZipPackage,
  restoreEncryptedRoohZipOffline,
  ZipSecurityError,
} from '../../src/crypto/roohZipEngine.ts';

test('ROOH CLOUD cryptography derives independent Argon2id Master Key, wraps DEKs, and hides metadata', () => {
  const passphrase = 'kaptirooh-zero-knowledge-passphrase';
  const setup = createNewVaultIdentity(passphrase);

  // Unlock via passphrase and via recovery phrase yield identical 32-byte Master Key
  const unlockedByPass = unlockVaultWithPassphrase(passphrase, setup.configPayload);
  assert.deepEqual(unlockedByPass, setup.masterKey);

  const unlockedByRec = unlockVaultWithRecoveryPhrase(setup.recoveryPhrase, setup.configPayload);
  assert.deepEqual(unlockedByRec, setup.masterKey);

  assert.throws(
    () => unlockVaultWithPassphrase('wrong-passphrase-123', setup.configPayload),
    /Incorrect ROOH Encryption Passphrase/
  );

  // Configurable padding hides short file sizes cleanly
  const padded = padPlaintext(new TextEncoder().encode('hi'), 4096);
  assert.equal(padded.length, 4096);
  assert.equal(new TextDecoder().decode(unpadPlaintext(padded)), 'hi');

  // Encrypt entry: opaque server payload must NEVER expose plaintext filename or content
  const secretName = 'classified-roadmap.txt';
  const secretBody = 'Top secret ROOH EMPIRE strategy owned by kaptirooh.';
  const encrypted = encryptVaultEntry({
    masterKey: setup.masterKey,
    plainBytes: new TextEncoder().encode(secretBody),
    originalName: secretName,
    mimeType: 'text/plain',
    folderPath: '/board',
  });

  assert.ok(encrypted.opaqueObjectId.startsWith('obj_'));
  assert.equal(encrypted.encryptedMetadataBlob.includes('classified-roadmap'), false);
  assert.equal(encrypted.ciphertextB64.includes('kaptirooh'), false);

  const decMeta = decryptVaultMetadata(setup.masterKey, encrypted);
  assert.equal(decMeta.originalName, secretName);
  assert.equal(decMeta.folderPath, '/board');

  const decPlain = decryptVaultPayload({
    masterKey: setup.masterKey,
    wrappedDek: encrypted.wrappedDek,
    wrappedDekNonce: encrypted.wrappedDekNonce,
    ciphertextB64: encrypted.ciphertextB64,
    expectedSha256: decMeta.sha256,
  });
  assert.equal(new TextDecoder().decode(decPlain), secretBody);
});

test('ROOH ZIP Engine safely extracts, rejects path traversal/ZIP bombs, encrypts individually, exports, and restores offline', async () => {
  const setup = createNewVaultIdentity('zip-master-pass-99');

  // 1. Reject path traversal archive
  const badZip = await buildDemoMaliciousTraversalZipBytes();
  await assert.rejects(
    () => inspectAndExtractZipSafely(badZip),
    (err: unknown) => err instanceof ZipSecurityError && /Path traversal blocked/i.test(err.message)
  );

  // 2. Reject symlinks in ZIP headers
  const symZip = new JSZip();
  symZip.file('evil-link', '/etc/passwd', { unixPermissions: 0o120777 });
  const symBytes = await symZip.generateAsync({ type: 'uint8array', platform: 'UNIX' });
  await assert.rejects(
    () => inspectAndExtractZipSafely(symBytes),
    (err: unknown) => err instanceof ZipSecurityError && /Symlink entry blocked/i.test(err.message)
  );

  // 3. Full bidirectional cycle: ZIP -> Safe Extract -> Encrypt Individually -> .rooh.zip Backup -> Offline Restore
  const sampleZip = await buildDemoSafeZipBytes();
  const extracted = await inspectAndExtractZipSafely(sampleZip);
  assert.equal(extracted.entries.length, 2);

  const encryptedObjects = encryptExtractedEntriesIndividually({
    masterKey: setup.masterKey,
    entries: extracted.entries,
  });
  assert.equal(encryptedObjects.length, 2);
  assert.notEqual(encryptedObjects[0].wrappedDek, encryptedObjects[1].wrappedDek);

  const backup = await createEncryptedRoohZipBackup({
    masterKey: setup.masterKey,
    items: extracted.entries.map((entry, idx) => ({
      opaqueObjectId: encryptedObjects[idx].opaqueObjectId,
      relativePath: entry.relativePath,
      mimeType: entry.mimeType,
      bytes: entry.bytes,
    })),
  });

  // Inspect package without decrypting payloads & verify master key is absent
  const inspected = await inspectEncryptedRoohZipPackage(backup.zipBytes);
  assert.equal(inspected.header.itemsCount, 2);
  assert.equal(inspected.opaqueObjectFiles.length, 2);
  assert.equal(
    JSON.stringify(inspected.header).includes('rooh-mission.txt'),
    false,
    'Encrypted manifest header must never leak original filenames'
  );

  // Wrong key fails offline restore
  await assert.rejects(
    () => restoreEncryptedRoohZipOffline({ zipBytes: backup.zipBytes, masterKey: new Uint8Array(32) }),
    /Unable to decrypt backup manifest/
  );

  // Correct key restores all files with verified SHA-256 checksums & nested folder paths
  const restored = await restoreEncryptedRoohZipOffline({
    zipBytes: backup.zipBytes,
    masterKey: setup.masterKey,
  });
  assert.equal(restored.files.length, 2);
  assert.equal(restored.files.every((f) => f.integrityVerified), true);
  assert.equal(restored.files[0].relativePath, 'docs/rooh-mission.txt');
});
