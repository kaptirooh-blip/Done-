import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createDatabase } from '../../services/database/db.ts';
import { AuditService } from '../../services/audit/auditService.ts';
import { IdentityService } from '../../services/identity/identityService.ts';

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

test('registers ROOH ID, enforces password verification, supports ECDSA passkeys, and revokes devices', () => {
  const db = createDatabase(':memory:');
  const audit = new AuditService(db.raw);
  const identity = new IdentityService(db.raw, audit, 'test-secret-key');

  const reg = identity.registerUser({
    username: 'alice.rooh',
    password: 'StrongPassword#2026',
    displayName: 'Alice',
    deviceLabel: 'Linux Laptop',
    platform: 'Linux',
  });

  assert.ok(reg.user.roohId.startsWith('rooh-id-alice.rooh'));
  assert.ok(identity.verifyAccessToken(reg.accessToken));

  // Reject wrong password
  assert.throws(() => {
    identity.loginWithPassword({
      username: 'alice.rooh',
      password: 'WrongPassword123',
    });
  }, /Invalid ROOH ID credentials/);

  // Enroll ECDSA P-256 passkey (public key only on server)
  const regOpts = identity.createPasskeyRegisterOptions(reg.user);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  const credId = toBase64Url(crypto.randomBytes(16));

  const enrolled = identity.verifyPasskeyRegister({
    userId: reg.user.id,
    challengeId: regOpts.challengeId,
    credentialId: credId,
    publicKeySpkiBase64: toBase64Url(spkiDer),
    label: 'Hardware Key',
  });
  assert.equal(enrolled.credentialId, credId);

  // Verify WebAuthn login challenge
  const loginOpts = identity.createPasskeyLoginOptions('alice.rooh');
  const clientDataBuf = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge: loginOpts.challenge }),
    'utf8'
  );
  const authDataBuf = crypto.randomBytes(37);
  const clientHash = crypto.createHash('sha256').update(clientDataBuf).digest();
  const sig = crypto.sign('sha256', Buffer.concat([authDataBuf, clientHash]), privateKey);

  const passkeyAuth = identity.verifyPasskeyLogin({
    challengeId: loginOpts.challengeId,
    credentialId: credId,
    signatureBase64Url: toBase64Url(sig),
    authenticatorDataBase64Url: toBase64Url(authDataBuf),
    clientDataJsonBase64Url: toBase64Url(clientDataBuf),
    signCount: 1,
  });
  assert.equal(passkeyAuth.user.id, reg.user.id);

  // SignCount regression must be rejected
  const replayOpts = identity.createPasskeyLoginOptions('alice.rooh');
  const replayClient = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge: replayOpts.challenge }),
    'utf8'
  );
  const replayHash = crypto.createHash('sha256').update(replayClient).digest();
  const replaySig = crypto.sign('sha256', Buffer.concat([authDataBuf, replayHash]), privateKey);
  assert.throws(() => {
    identity.verifyPasskeyLogin({
      challengeId: replayOpts.challengeId,
      credentialId: credId,
      signatureBase64Url: toBase64Url(replaySig),
      authenticatorDataBase64Url: toBase64Url(authDataBuf),
      clientDataJsonBase64Url: toBase64Url(replayClient),
      signCount: 1,
    });
  }, /signCount regression/);

  // Revoking device invalidates its access token immediately
  identity.revokeDevice(reg.user.id, reg.device.id);
  assert.equal(identity.verifyAccessToken(reg.accessToken), null);

  db.close();
});
