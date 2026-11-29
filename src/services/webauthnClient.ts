import { apiClient, type AuthResponse } from './apiClient.ts';

interface StoredLocalPasskey {
  credentialId: string;
  username: string;
  privateKey: CryptoKey;
  signCount: number;
}

// Held strictly in client memory; private key never touches ROOH backend servers
const localPasskeys = new Map<string, StoredLocalPasskey>();

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function hasLocalEnrolledPasskey(username: string): boolean {
  const clean = username.trim().toLowerCase();
  for (const item of localPasskeys.values()) {
    if (item.username === clean) return true;
  }
  return false;
}

export async function enrollDevicePasskey(
  token: string,
  username: string,
  label = 'ECDSA P-256 Hardware/Browser Key'
) {
  const options = await apiClient.passkeyRegisterOptions(token);

  // Generate local non-exportable-to-server P-256 signing keypair via Web Crypto API
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const spkiBuffer = await crypto.subtle.exportKey('spki', keyPair.publicKey);
  const publicKeySpkiBase64 = toBase64Url(new Uint8Array(spkiBuffer));

  const idBytes = new Uint8Array(24);
  crypto.getRandomValues(idBytes);
  const credentialId = toBase64Url(idBytes);

  const verified = await apiClient.passkeyRegisterVerify(token, {
    challengeId: options.challengeId,
    credentialId,
    publicKeySpkiBase64,
    label,
    transports: ['internal'],
  });

  localPasskeys.set(credentialId, {
    credentialId,
    username: username.trim().toLowerCase(),
    privateKey: keyPair.privateKey,
    signCount: 0,
  });

  return verified.authenticator;
}

export async function signInWithDevicePasskey(
  username: string,
  deviceLabel: string,
  platform: string
): Promise<AuthResponse> {
  const opts = await apiClient.passkeyLoginOptions(username);
  const matchedCred = opts.allowCredentials.find((c) => localPasskeys.has(c.id));
  if (!matchedCred) {
    throw new Error(
      'No local passkey private key matches this browser tab. Enroll a passkey after signing in first.'
    );
  }

  const keyRecord = localPasskeys.get(matchedCred.id)!;
  keyRecord.signCount += 1;

  const clientDataObj = {
    type: 'webauthn.get',
    challenge: opts.challenge,
    origin: window.location.origin,
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));

  // Minimal 37-byte authenticatorData (rpIdHash[32] + flags[1] + signCount[4])
  const authData = new Uint8Array(37);
  crypto.getRandomValues(authData.subarray(0, 32));
  authData[32] = 0x05; // UP + UV flags
  new DataView(authData.buffer).setUint32(33, keyRecord.signCount, false);

  const signedPayload = new Uint8Array(authData.length + clientDataHash.length);
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.length);

  const sigBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyRecord.privateKey,
    signedPayload
  );

  return apiClient.passkeyLoginVerify({
    challengeId: opts.challengeId,
    credentialId: keyRecord.credentialId,
    signatureBase64Url: toBase64Url(new Uint8Array(sigBuffer)),
    authenticatorDataBase64Url: toBase64Url(authData),
    clientDataJsonBase64Url: toBase64Url(clientDataBytes),
    signCount: keyRecord.signCount,
    deviceLabel,
    platform,
  });
}
