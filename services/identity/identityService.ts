import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AuthenticatorRecord,
  DeviceRecord,
  UserAccount,
} from '../../shared/types/index.ts';
import type { AuditService } from '../audit/auditService.ts';

interface AccessTokenPayload {
  sub: string;
  roohId: string;
  deviceId: string;
  jti: string;
  iat: number;
  exp: number;
}

interface PendingChallenge {
  challenge: string;
  userId?: string;
  username?: string;
  purpose: 'register' | 'login';
  expiresAt: number;
}

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value: string): Buffer {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  const mod = padded.length % 4;
  return Buffer.from(mod ? padded + '='.repeat(4 - mod) : padded, 'base64');
}

function hashSecret(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecretHash(secret: string, stored: string): boolean {
  const [salt, hashHex] = stored.split(':');
  if (!salt || !hashHex) return false;
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(secret, salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function generateAccountRecoveryCode(): string {
  const raw = crypto.randomBytes(12).toString('hex').toUpperCase();
  return `ROOH-REC-${raw.slice(0, 6)}-${raw.slice(6, 12)}-${raw.slice(12, 18)}-${raw.slice(18, 24)}`;
}

export class IdentityService {
  private readonly signingKey: Buffer;
  private readonly pendingChallenges = new Map<string, PendingChallenge>();
  private readonly revokedTokenIds = new Set<string>();
  private readonly revokedUserTokensBefore = new Map<string, number>();
  private readonly loginAttempts = new Map<string, { count: number; resetAt: number }>();
  private onDeviceRevokedCallback?: (userId: string, deviceId: string) => void;

  constructor(
    private readonly db: DatabaseSync,
    private readonly audit: AuditService,
    secretOverride?: string
  ) {
    const rawSecret = secretOverride || process.env.SESSION_SECRET || '';
    this.signingKey = rawSecret
      ? crypto.createHash('sha256').update(rawSecret).digest()
      : crypto.randomBytes(32);
  }

  setOnDeviceRevoked(cb: (userId: string, deviceId: string) => void): void {
    this.onDeviceRevokedCallback = cb;
  }

  private checkLoginRateLimit(key: string): void {
    const now = Date.now();
    const record = this.loginAttempts.get(key);
    if (!record || record.resetAt < now) {
      this.loginAttempts.set(key, { count: 1, resetAt: now + 60_000 });
      return;
    }
    record.count += 1;
    if (record.count > 12) {
      throw new Error('RATE_LIMITED: Too many authentication attempts. Wait 60 seconds.');
    }
  }

  private signAccessToken(payload: Omit<AccessTokenPayload, 'jti' | 'iat' | 'exp'>): {
    token: string;
    expiresAt: string;
  } {
    const iat = Date.now();
    const exp = iat + 30 * 60 * 1000; // Short-lived 30 minute access token
    const fullPayload: AccessTokenPayload = {
      ...payload,
      jti: crypto.randomUUID(),
      iat,
      exp,
    };
    const encoded = toBase64Url(Buffer.from(JSON.stringify(fullPayload), 'utf8'));
    const sig = toBase64Url(
      crypto.createHmac('sha256', this.signingKey).update(encoded).digest()
    );
    return {
      token: `${encoded}.${sig}`,
      expiresAt: new Date(exp).toISOString(),
    };
  }

  verifyAccessToken(token: string): { user: UserAccount; device: DeviceRecord; jti: string } | null {
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = toBase64Url(
      crypto.createHmac('sha256', this.signingKey).update(encoded).digest()
    );
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    let payload: AccessTokenPayload;
    try {
      payload = JSON.parse(fromBase64Url(encoded).toString('utf8')) as AccessTokenPayload;
    } catch {
      return null;
    }

    if (!payload.sub || !payload.deviceId || !payload.jti || payload.exp < Date.now()) {
      return null;
    }
    if (this.revokedTokenIds.has(payload.jti)) {
      return null;
    }
    const revokedBefore = this.revokedUserTokensBefore.get(payload.sub);
    if (revokedBefore !== undefined && (payload.iat || 0) <= revokedBefore) {
      return null;
    }

    const userRow = this.db
      .prepare(
        'SELECT id, rooh_id, username, display_name, account_status, created_at FROM users WHERE id = ?'
      )
      .get(payload.sub) as
      | {
          id: string;
          rooh_id: string;
          username: string;
          display_name: string;
          account_status: 'active' | 'suspended';
          created_at: string;
        }
      | undefined;

    if (!userRow || userRow.account_status !== 'active') return null;

    const devRow = this.db
      .prepare(
        'SELECT id, user_id, device_label, platform, approved_at, revoked_at FROM devices WHERE id = ? AND user_id = ?'
      )
      .get(payload.deviceId, userRow.id) as
      | {
          id: string;
          user_id: string;
          device_label: string;
          platform: string;
          approved_at: string | null;
          revoked_at: string | null;
        }
      | undefined;

    if (!devRow || devRow.revoked_at || !devRow.approved_at) {
      return null;
    }

    return {
      jti: payload.jti,
      user: {
        id: userRow.id,
        roohId: userRow.rooh_id,
        username: userRow.username,
        displayName: userRow.display_name,
        accountStatus: userRow.account_status,
        createdAt: userRow.created_at,
      },
      device: {
        id: devRow.id,
        userId: devRow.user_id,
        deviceLabel: devRow.device_label,
        platform: devRow.platform,
        approvedAt: devRow.approved_at,
        revokedAt: devRow.revoked_at,
      },
    };
  }

  registerUser(params: {
    username: string;
    password: string;
    displayName?: string;
    deviceLabel?: string;
    platform?: string;
  }): {
    user: UserAccount;
    device: DeviceRecord;
    accessToken: string;
    expiresAt: string;
    recoveryCode: string;
  } {
    const username = params.username.trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
      throw new Error('Username must be 3-32 characters (letters, digits, dot, underscore, hyphen).');
    }
    if (!params.password || params.password.length < 8) {
      throw new Error('Password must be at least 8 characters long.');
    }

    const exists = this.db
      .prepare('SELECT id FROM users WHERE username = ?')
      .get(username) as { id: string } | undefined;
    if (exists) {
      throw new Error('Username is already registered.');
    }

    const userId = `usr_${crypto.randomUUID()}`;
    const roohId = `rooh-id-${username}-${crypto.randomBytes(3).toString('hex')}`;
    const displayName = (params.displayName || username).trim().slice(0, 64);
    const now = new Date().toISOString();
    const recoveryCode = generateAccountRecoveryCode();

    this.db
      .prepare(
        `INSERT INTO users (id, rooh_id, username, display_name, password_hash, password_recovery_hash, account_status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`
      )
      .run(
        userId,
        roohId,
        username,
        displayName,
        hashSecret(params.password),
        hashSecret(recoveryCode),
        now
      );

    const device = this.registerApprovedDevice({
      userId,
      deviceLabel: params.deviceLabel || 'Primary Web Device',
      platform: params.platform || 'Modern Browser',
    });

    const user: UserAccount = {
      id: userId,
      roohId,
      username,
      displayName,
      accountStatus: 'active',
      createdAt: now,
    };

    this.audit.recordEvent({
      userId,
      eventType: 'auth.register',
      outcome: 'success',
      detail: `ROOH ID ${roohId} registered with device ${device.deviceLabel}.`,
    });

    const { token, expiresAt } = this.signAccessToken({
      sub: user.id,
      roohId: user.roohId,
      deviceId: device.id,
    });

    return { user, device, accessToken: token, expiresAt, recoveryCode };
  }

  issueGuestSession(params?: {
    deviceLabel?: string;
    platform?: string;
  }): {
    user: UserAccount;
    device: DeviceRecord;
    accessToken: string;
    expiresAt: string;
  } {
    const suffix = crypto.randomBytes(4).toString('hex');
    const username = `guest_${suffix}`;
    const userId = `usr_${crypto.randomUUID()}`;
    const roohId = `rooh-guest-${suffix}`;
    const now = new Date().toISOString();
    const randomPassword = crypto.randomBytes(24).toString('hex');

    this.db
      .prepare(
        `INSERT INTO users (id, rooh_id, username, display_name, password_hash, password_recovery_hash, account_status, created_at)
         VALUES (?, ?, ?, ?, ?, NULL, 'active', ?)`
      )
      .run(userId, roohId, username, 'Guest Session', hashSecret(randomPassword), now);

    const device = this.registerApprovedDevice({
      userId,
      deviceLabel: params?.deviceLabel || 'Guest Web Session',
      platform: params?.platform || 'Web',
    });

    const user: UserAccount = {
      id: userId,
      roohId,
      username,
      displayName: 'Guest Session',
      accountStatus: 'active',
      createdAt: now,
    };

    this.audit.recordEvent({
      userId,
      eventType: 'auth.login',
      outcome: 'success',
      detail: `Ephemeral guest session "${username}" opened on device "${device.deviceLabel}".`,
    });

    const { token, expiresAt } = this.signAccessToken({
      sub: user.id,
      roohId: user.roohId,
      deviceId: device.id,
    });

    return { user, device, accessToken: token, expiresAt };
  }

  loginWithPassword(params: {
    username: string;
    password: string;
    deviceLabel?: string;
    platform?: string;
  }): { user: UserAccount; device: DeviceRecord; accessToken: string; expiresAt: string } {
    const username = params.username.trim().toLowerCase();
    this.checkLoginRateLimit(username);

    const row = this.db
      .prepare(
        'SELECT id, rooh_id, username, display_name, password_hash, account_status, created_at FROM users WHERE username = ? OR rooh_id = ?'
      )
      .get(username, username) as
      | {
          id: string;
          rooh_id: string;
          username: string;
          display_name: string;
          password_hash: string;
          account_status: 'active' | 'suspended';
          created_at: string;
        }
      | undefined;

    if (!row || !verifySecretHash(params.password, row.password_hash)) {
      if (row) {
        this.audit.recordEvent({
          userId: row.id,
          eventType: 'auth.login_failed',
          outcome: 'denied',
          detail: 'Invalid password submitted during ROOH ID verification.',
        });
      }
      throw new Error('Invalid ROOH ID credentials.');
    }

    if (row.account_status !== 'active') {
      throw new Error('Account is suspended.');
    }

    const device = this.registerApprovedDevice({
      userId: row.id,
      deviceLabel: params.deviceLabel || 'Authorized Web Client',
      platform: params.platform || 'Modern Browser',
    });

    const user: UserAccount = {
      id: row.id,
      roohId: row.rooh_id,
      username: row.username,
      displayName: row.display_name,
      accountStatus: row.account_status,
      createdAt: row.created_at,
    };

    this.audit.recordEvent({
      userId: user.id,
      eventType: 'auth.login',
      outcome: 'success',
      detail: `Authenticated via password on device "${device.deviceLabel}".`,
    });

    const { token, expiresAt } = this.signAccessToken({
      sub: user.id,
      roohId: user.roohId,
      deviceId: device.id,
    });

    return { user, device, accessToken: token, expiresAt };
  }

  resetPasswordWithRecoveryCode(params: {
    username: string;
    recoveryCode: string;
    newPassword: string;
    deviceLabel?: string;
    platform?: string;
  }): {
    user: UserAccount;
    device: DeviceRecord;
    accessToken: string;
    expiresAt: string;
    newRecoveryCode: string;
  } {
    const cleanUser = params.username.trim().toLowerCase();
    const cleanCode = params.recoveryCode.trim().toUpperCase();
    this.checkLoginRateLimit(`recover:${cleanUser}`);

    if (!params.newPassword || params.newPassword.length < 8) {
      throw new Error('New password must be at least 8 characters long.');
    }

    const row = this.db
      .prepare(
        'SELECT id, rooh_id, username, display_name, password_recovery_hash, account_status, created_at FROM users WHERE username = ? OR rooh_id = ?'
      )
      .get(cleanUser, cleanUser) as
      | {
          id: string;
          rooh_id: string;
          username: string;
          display_name: string;
          password_recovery_hash: string | null;
          account_status: 'active' | 'suspended';
          created_at: string;
        }
      | undefined;

    if (!row || !row.password_recovery_hash || !verifySecretHash(cleanCode, row.password_recovery_hash)) {
      if (row) {
        this.audit.recordEvent({
          userId: row.id,
          eventType: 'auth.login_failed',
          outcome: 'denied',
          detail: 'Invalid password recovery code submitted.',
        });
      }
      throw new Error('Invalid username or account recovery code.');
    }

    if (row.account_status !== 'active') {
      throw new Error('Account is suspended.');
    }

    const newRecoveryCode = generateAccountRecoveryCode();
    this.db
      .prepare('UPDATE users SET password_hash = ?, password_recovery_hash = ? WHERE id = ?')
      .run(hashSecret(params.newPassword), hashSecret(newRecoveryCode), row.id);

    const device = this.registerApprovedDevice({
      userId: row.id,
      deviceLabel: params.deviceLabel || 'Recovered Web Client',
      platform: params.platform || 'Modern Browser',
    });

    const user: UserAccount = {
      id: row.id,
      roohId: row.rooh_id,
      username: row.username,
      displayName: row.display_name,
      accountStatus: row.account_status,
      createdAt: row.created_at,
    };

    this.audit.recordEvent({
      userId: user.id,
      eventType: 'auth.password_reset',
      outcome: 'success',
      detail: 'Account password reset and recovery credential rotated.',
    });

    const { token, expiresAt } = this.signAccessToken({
      sub: user.id,
      roohId: user.roohId,
      deviceId: device.id,
    });

    return { user, device, accessToken: token, expiresAt, newRecoveryCode };
  }

  private registerApprovedDevice(params: {
    userId: string;
    deviceLabel: string;
    platform: string;
  }): DeviceRecord {
    const label = params.deviceLabel.trim().slice(0, 64) || 'Web Device';
    const platform = params.platform.trim().slice(0, 40) || 'Browser';
    const fpHash = crypto
      .createHash('sha256')
      .update(`${params.userId}:${label}:${platform}`)
      .digest('hex');

    const existing = this.db
      .prepare(
        'SELECT id, user_id, device_label, platform, approved_at, revoked_at FROM devices WHERE user_id = ? AND fingerprint_hash = ? AND revoked_at IS NULL'
      )
      .get(params.userId, fpHash) as
      | {
          id: string;
          user_id: string;
          device_label: string;
          platform: string;
          approved_at: string | null;
          revoked_at: string | null;
        }
      | undefined;

    if (existing) {
      return {
        id: existing.id,
        userId: existing.user_id,
        deviceLabel: existing.device_label,
        platform: existing.platform,
        approvedAt: existing.approved_at,
        revokedAt: existing.revoked_at,
      };
    }

    const id = `dev_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO devices (id, user_id, device_label, platform, fingerprint_hash, approved_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)`
      )
      .run(id, params.userId, label, platform, fpHash, now);

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'device.approved',
      outcome: 'success',
      detail: `Device "${label}" (${platform}) enrolled and approved.`,
    });

    return {
      id,
      userId: params.userId,
      deviceLabel: label,
      platform,
      approvedAt: now,
      revokedAt: null,
    };
  }

  createPasskeyRegisterOptions(user: UserAccount): {
    challengeId: string;
    challenge: string;
    rp: { name: string; id: string };
    user: { id: string; name: string; displayName: string };
    pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>;
    timeout: number;
  } {
    const challenge = toBase64Url(crypto.randomBytes(32));
    const challengeId = `ch_${crypto.randomUUID()}`;
    this.pendingChallenges.set(challengeId, {
      challenge,
      userId: user.id,
      purpose: 'register',
      expiresAt: Date.now() + 5 * 60 * 1000,
    });

    return {
      challengeId,
      challenge,
      rp: { name: 'ROOH BROWSER', id: 'localhost' },
      user: {
        id: toBase64Url(Buffer.from(user.id, 'utf8')),
        name: user.username,
        displayName: user.displayName,
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // ES256 (ECDSA P-256)
      timeout: 60_000,
    };
  }

  verifyPasskeyRegister(params: {
    userId: string;
    challengeId: string;
    credentialId: string;
    publicKeySpkiBase64: string;
    label?: string;
    transports?: string[];
  }): AuthenticatorRecord {
    const pending = this.pendingChallenges.get(params.challengeId);
    this.pendingChallenges.delete(params.challengeId);

    if (!pending || pending.purpose !== 'register' || pending.userId !== params.userId || pending.expiresAt < Date.now()) {
      throw new Error('Passkey registration challenge expired or invalid.');
    }

    if (!params.credentialId || !params.publicKeySpkiBase64) {
      throw new Error('Missing WebAuthn credentialId or SPKI public key.');
    }

    const keyDer = fromBase64Url(params.publicKeySpkiBase64);
    crypto.createPublicKey({ key: keyDer, format: 'der', type: 'spki' });

    const id = `auth_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const label = (params.label || 'Passkey Authenticator').slice(0, 64);
    const transports = Array.isArray(params.transports) ? params.transports : ['internal'];

    this.db
      .prepare(
        `INSERT INTO authenticators (id, user_id, credential_id, public_key, sign_count, label, transports, created_at, last_used_at, revoked_at)
         VALUES (?, ?, ?, ?, 0, ?, ?, ?, NULL, NULL)`
      )
      .run(
        id,
        params.userId,
        params.credentialId,
        params.publicKeySpkiBase64,
        label,
        JSON.stringify(transports),
        now
      );

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'auth.passkey_registered',
      outcome: 'success',
      detail: `Public-key authenticator "${label}" enrolled (private key stays on device).`,
    });

    return {
      id,
      userId: params.userId,
      credentialId: params.credentialId,
      label,
      transports,
      signCount: 0,
      createdAt: now,
      lastUsedAt: null,
      revokedAt: null,
    };
  }

  createPasskeyLoginOptions(username: string): {
    challengeId: string;
    challenge: string;
    allowCredentials: Array<{ id: string; type: 'public-key' }>;
  } {
    const clean = username.trim().toLowerCase();
    const userRow = this.db
      .prepare('SELECT id FROM users WHERE username = ? OR rooh_id = ?')
      .get(clean, clean) as { id: string } | undefined;

    if (!userRow) {
      throw new Error('Account not found for passkey login.');
    }

    const authRows = this.db
      .prepare('SELECT credential_id FROM authenticators WHERE user_id = ? AND revoked_at IS NULL')
      .all(userRow.id) as Array<{ credential_id: string }>;

    if (authRows.length === 0) {
      throw new Error('No active passkeys enrolled for this ROOH ID.');
    }

    const challenge = toBase64Url(crypto.randomBytes(32));
    const challengeId = `ch_${crypto.randomUUID()}`;
    this.pendingChallenges.set(challengeId, {
      challenge,
      userId: userRow.id,
      username: clean,
      purpose: 'login',
      expiresAt: Date.now() + 5 * 60 * 1000,
    });

    return {
      challengeId,
      challenge,
      allowCredentials: authRows.map((r) => ({ id: r.credential_id, type: 'public-key' as const })),
    };
  }

  verifyPasskeyLogin(params: {
    challengeId: string;
    credentialId: string;
    signatureBase64Url: string;
    authenticatorDataBase64Url: string;
    clientDataJsonBase64Url: string;
    signCount?: number;
    deviceLabel?: string;
    platform?: string;
  }): { user: UserAccount; device: DeviceRecord; accessToken: string; expiresAt: string } {
    const pending = this.pendingChallenges.get(params.challengeId);
    this.pendingChallenges.delete(params.challengeId);

    if (!pending || pending.purpose !== 'login' || pending.expiresAt < Date.now() || !pending.userId) {
      throw new Error('Passkey login challenge expired or already consumed.');
    }

    const authRow = this.db
      .prepare(
        `SELECT a.id, a.user_id, a.credential_id, a.public_key, a.sign_count,
                u.rooh_id, u.username, u.display_name, u.account_status, u.created_at
         FROM authenticators a
         JOIN users u ON u.id = a.user_id
         WHERE a.credential_id = ? AND a.user_id = ? AND a.revoked_at IS NULL`
      )
      .get(params.credentialId, pending.userId) as
      | {
          id: string;
          user_id: string;
          credential_id: string;
          public_key: string;
          sign_count: number;
          rooh_id: string;
          username: string;
          display_name: string;
          account_status: 'active' | 'suspended';
          created_at: string;
        }
      | undefined;

    if (!authRow || authRow.account_status !== 'active') {
      throw new Error('Passkey authenticator not found or revoked.');
    }

    let clientData: { challenge?: string; type?: string };
    try {
      clientData = JSON.parse(fromBase64Url(params.clientDataJsonBase64Url).toString('utf8')) as {
        challenge?: string;
        type?: string;
      };
    } catch {
      throw new Error('Malformed clientDataJSON.');
    }

    if (clientData.challenge !== pending.challenge || clientData.type !== 'webauthn.get') {
      throw new Error('WebAuthn challenge mismatch.');
    }

    const authDataBuf = fromBase64Url(params.authenticatorDataBase64Url);
    const clientHash = crypto
      .createHash('sha256')
      .update(fromBase64Url(params.clientDataJsonBase64Url))
      .digest();
    const signedBytes = Buffer.concat([authDataBuf, clientHash]);
    const sigBytes = fromBase64Url(params.signatureBase64Url);

    const publicKey = crypto.createPublicKey({
      key: fromBase64Url(authRow.public_key),
      format: 'der',
      type: 'spki',
    });

    let verified = false;
    try {
      verified = crypto.verify(
        'sha256',
        signedBytes,
        { key: publicKey, dsaEncoding: sigBytes.length === 64 ? 'ieee-p1363' : 'der' },
        sigBytes
      );
    } catch {
      verified = false;
    }

    if (!verified) {
      this.audit.recordEvent({
        userId: authRow.user_id,
        eventType: 'auth.login_failed',
        outcome: 'denied',
        detail: 'WebAuthn signature verification failed.',
      });
      throw new Error('WebAuthn passkey signature verification failed.');
    }

    const nextSignCount = typeof params.signCount === 'number' ? params.signCount : authRow.sign_count + 1;
    if (authRow.sign_count > 0 && nextSignCount <= authRow.sign_count) {
      this.audit.recordEvent({
        userId: authRow.user_id,
        eventType: 'auth.login_failed',
        outcome: 'denied',
        detail: 'Passkey signCount regression detected (possible cloned credential).',
      });
      throw new Error('Authenticator signCount regression rejected.');
    }

    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE authenticators SET sign_count = ?, last_used_at = ? WHERE id = ?')
      .run(nextSignCount, now, authRow.id);

    const device = this.registerApprovedDevice({
      userId: authRow.user_id,
      deviceLabel: params.deviceLabel || 'Passkey Verified Device',
      platform: params.platform || 'WebAuthn Client',
    });

    const user: UserAccount = {
      id: authRow.user_id,
      roohId: authRow.rooh_id,
      username: authRow.username,
      displayName: authRow.display_name,
      accountStatus: authRow.account_status,
      createdAt: authRow.created_at,
    };

    this.audit.recordEvent({
      userId: user.id,
      eventType: 'auth.passkey_verified',
      outcome: 'success',
      detail: `Passkey assertion verified (signCount=${nextSignCount}).`,
    });

    const { token, expiresAt } = this.signAccessToken({
      sub: user.id,
      roohId: user.roohId,
      deviceId: device.id,
    });

    return { user, device, accessToken: token, expiresAt };
  }

  logout(jti: string, userId: string): void {
    this.revokedTokenIds.add(jti);
    this.audit.recordEvent({
      userId,
      eventType: 'auth.logout',
      outcome: 'success',
      detail: 'Access session signed out and token revoked.',
    });
  }

  getDevices(userId: string): DeviceRecord[] {
    const rows = this.db
      .prepare(
        'SELECT id, user_id, device_label, platform, approved_at, revoked_at FROM devices WHERE user_id = ? ORDER BY approved_at DESC'
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      device_label: string;
      platform: string;
      approved_at: string | null;
      revoked_at: string | null;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      deviceLabel: r.device_label,
      platform: r.platform,
      approvedAt: r.approved_at,
      revokedAt: r.revoked_at,
    }));
  }

  getAuthenticators(userId: string): AuthenticatorRecord[] {
    const rows = this.db
      .prepare(
        'SELECT id, user_id, credential_id, label, transports, sign_count, created_at, last_used_at, revoked_at FROM authenticators WHERE user_id = ? ORDER BY created_at DESC'
      )
      .all(userId) as Array<{
      id: string;
      user_id: string;
      credential_id: string;
      label: string;
      transports: string;
      sign_count: number;
      created_at: string;
      last_used_at: string | null;
      revoked_at: string | null;
    }>;

    return rows.map((r) => ({
      id: r.id,
      userId: r.user_id,
      credentialId: r.credential_id,
      label: r.label,
      transports: JSON.parse(r.transports || '[]') as string[],
      signCount: r.sign_count,
      createdAt: r.created_at,
      lastUsedAt: r.last_used_at,
      revokedAt: r.revoked_at,
    }));
  }

  revokeDevice(userId: string, deviceId: string): DeviceRecord | null {
    const row = this.db
      .prepare('SELECT id, user_id, device_label, platform, approved_at, revoked_at FROM devices WHERE id = ? AND user_id = ?')
      .get(deviceId, userId) as
      | {
          id: string;
          user_id: string;
          device_label: string;
          platform: string;
          approved_at: string | null;
          revoked_at: string | null;
        }
      | undefined;

    if (!row) return null;
    const now = row.revoked_at || new Date().toISOString();
    if (!row.revoked_at) {
      this.db.prepare('UPDATE devices SET revoked_at = ? WHERE id = ? AND user_id = ?').run(now, deviceId, userId);
      this.audit.recordEvent({
        userId,
        eventType: 'device.revoked',
        outcome: 'terminated',
        detail: `Device "${row.device_label}" revoked; bound sessions terminated.`,
      });
      this.onDeviceRevokedCallback?.(userId, deviceId);
    }

    return {
      id: row.id,
      userId: row.user_id,
      deviceLabel: row.device_label,
      platform: row.platform,
      approvedAt: row.approved_at,
      revokedAt: now,
    };
  }

  revokeAllForPanic(
    userId: string,
    opts?: { currentDeviceId?: string; includeCurrentToken?: boolean; revokeAllDevices?: boolean }
  ): { revokedDevicesCount: number; tokensRevoked: boolean } {
    const now = new Date().toISOString();
    const includeCurrentToken = opts?.includeCurrentToken !== false;
    const revokeAllDevices = opts?.revokeAllDevices !== false;

    if (includeCurrentToken) {
      this.revokedUserTokensBefore.set(userId, Date.now());
    }

    let revokedDevicesCount = 0;
    if (revokeAllDevices) {
      const res = this.db
        .prepare('UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
        .run(now, userId);
      revokedDevicesCount = Number(res.changes || 0);
    } else if (opts?.currentDeviceId) {
      const res = this.db
        .prepare('UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL')
        .run(now, userId, opts.currentDeviceId);
      revokedDevicesCount = Number(res.changes || 0);
    }

    this.audit.recordEvent({
      userId,
      eventType: 'security.panic_executed',
      outcome: 'terminated',
      detail: `ROOH PANIC executed: revoked ${revokedDevicesCount} device(s), tokensInvalidated=${includeCurrentToken}.`,
    });

    return { revokedDevicesCount, tokensRevoked: includeCurrentToken };
  }
}
