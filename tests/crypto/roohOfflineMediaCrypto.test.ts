import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateRoohKeyString,
  inspectSealedRoohEnvelope,
  openSealedMediaOffline,
  sealMediaWithRoohKey,
} from '../../src/crypto/roohOfflineMediaCrypto.ts';

test('seals downloaded media with 256-bit ROOH Key, hides metadata, and decrypts offline cleanly', () => {
  const rawImage = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 1, 2, 3, 4, 5, 6, 7, 8]);
  const sealed = sealMediaWithRoohKey({
    bytes: rawImage,
    filename: 'secret-vacation-photo.png',
    mimeType: 'image/png',
    passphrase: 'rooh-offline-pass-99',
  });

  assert.ok(sealed.roohKeyString.startsWith('ROOH-KEY-V1-'));
  assert.ok(sealed.opaqueFilename.endsWith('.rooh.enc'));

  // Verify outer envelope has zero plaintext filename/mime leakage
  const rawString = Buffer.from(sealed.encryptedBytes).toString('utf8');
  assert.equal(rawString.includes('secret-vacation-photo.png'), false);
  assert.equal(rawString.includes('image/png'), false);

  const inspected = inspectSealedRoohEnvelope(sealed.encryptedBytes);
  assert.equal(inspected.header.format, 'ROOH-MEDIA-V1');
  assert.equal(inspected.header.cipher, 'XChaCha20-Poly1305');

  // Decrypt offline using ROOH Key string
  const openedByKey = openSealedMediaOffline({
    encryptedBytes: sealed.encryptedBytes,
    roohKeyOrPassphrase: sealed.roohKeyString,
  });
  assert.equal(openedByKey.filename, 'secret-vacation-photo.png');
  assert.equal(openedByKey.mimeType, 'image/png');
  assert.equal(openedByKey.integrityVerified, true);
  assert.equal(openedByKey.unlockMethod, 'rooh-key');
  assert.deepEqual(openedByKey.bytes, rawImage);

  // Decrypt offline using .roohkey JSON file contents
  const openedByKeyFile = openSealedMediaOffline({
    encryptedBytes: sealed.encryptedBytes,
    roohKeyOrPassphrase: sealed.roohKeyFileJson,
  });
  assert.deepEqual(openedByKeyFile.bytes, rawImage);

  // Decrypt offline using optional Argon2id passphrase
  const openedByPass = openSealedMediaOffline({
    encryptedBytes: sealed.encryptedBytes,
    roohKeyOrPassphrase: 'rooh-offline-pass-99',
  });
  assert.equal(openedByPass.unlockMethod, 'passphrase');
  assert.deepEqual(openedByPass.bytes, rawImage);

  // Reject wrong key or wrong passphrase
  const wrongKey = generateRoohKeyString();
  assert.throws(() =>
    openSealedMediaOffline({
      encryptedBytes: sealed.encryptedBytes,
      roohKeyOrPassphrase: wrongKey,
    })
  );
  assert.throws(() =>
    openSealedMediaOffline({
      encryptedBytes: sealed.encryptedBytes,
      roohKeyOrPassphrase: 'wrong-passphrase-123',
    })
  );
});
