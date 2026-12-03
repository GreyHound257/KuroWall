import crypto from 'node:crypto';
import type { SignedPolicyBundle } from '@kurowall/shared';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function generateBase32Secret(bytes = 20): string {
  const buf = crypto.randomBytes(bytes);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function decodeBase32(secret: string): Buffer {
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/**
 * RFC 6238 TOTP (SHA-1, 6 digits, 30s period) compatible with Google/Microsoft Authenticator & Authy.
 */
export function generateTotp(
  base32Secret: string,
  timestampMs = Date.now(),
  periodSec = 30,
): string {
  const counter = Math.floor(timestampMs / 1000 / periodSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const key = decodeBase32(base32Secret);
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1_000_000;

  return code.toString().padStart(6, '0');
}

export function verifyTotp(
  base32Secret: string,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1,
  periodSec = 30,
): boolean {
  const normalized = code.trim();
  if (!/^\d{6}$/.test(normalized)) return false;

  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = generateTotp(
      base32Secret,
      timestampMs + delta * periodSec * 1000,
      periodSec,
    );
    if (crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(normalized))) {
      return true;
    }
  }
  return false;
}

export function buildOtpAuthUri(
  email: string,
  base32Secret: string,
  issuer = 'KuroWall',
): string {
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${base32Secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

/**
 * Generates an 8-digit rotating Offline Unlock Code bound to a deviceId and 5-minute window.
 * Admin app and offline KuroGuard device compute the identical code using the enrollment secret.
 */
export function generateOfflineUnlockCode(
  deviceOfflineSecretHex: string,
  deviceId: string,
  timestampMs = Date.now(),
  periodSec = 300,
): string {
  const step = Math.floor(timestampMs / 1000 / periodSec);
  const key = Buffer.from(deviceOfflineSecretHex, 'hex');
  const digest = crypto
    .createHmac('sha256', key)
    .update(`${deviceId}:${step}`, 'utf8')
    .digest();
  const numeric = digest.readUInt32BE(0) % 100_000_000;
  return numeric.toString().padStart(8, '0');
}

export function verifyOfflineUnlockCode(
  deviceOfflineSecretHex: string,
  deviceId: string,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1,
  periodSec = 300,
): boolean {
  const normalized = code.trim();
  if (!/^\d{8}$/.test(normalized)) return false;

  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = generateOfflineUnlockCode(
      deviceOfflineSecretHex,
      deviceId,
      timestampMs + delta * periodSec * 1000,
      periodSec,
    );
    if (crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(normalized))) {
      return true;
    }
  }
  return false;
}

export interface Ed25519KeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
}

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

function canonicalBundlePayload(bundle: Omit<SignedPolicyBundle, 'signature'>): string {
  return JSON.stringify({
    bundleVersion: bundle.bundleVersion,
    deviceId: bundle.deviceId,
    memberId: bundle.memberId ?? null,
    groupId: bundle.groupId,
    activeMode: bundle.activeMode,
    superdevHardLocked: bundle.superdevHardLocked,
    zeroTrustAllowlistOnly: bundle.zeroTrustAllowlistOnly,
    lockdownActive: bundle.lockdownActive,
    blockedAppIds: [...bundle.blockedAppIds].sort(),
    allowedAppIds: [...bundle.allowedAppIds].sort(),
    blockedDomains: [...bundle.blockedDomains].sort(),
    allowedDomains: [...bundle.allowedDomains].sort(),
    cnameOverrides: Object.fromEntries(
      Object.entries(bundle.cnameOverrides).sort(([a], [b]) => a.localeCompare(b)),
    ),
    dailyQuotaMinutesByTarget: Object.fromEntries(
      Object.entries(bundle.dailyQuotaMinutesByTarget).sort(([a], [b]) => a.localeCompare(b)),
    ),
    quotaUsedMinutesByTarget: Object.fromEntries(
      Object.entries(bundle.quotaUsedMinutesByTarget).sort(([a], [b]) => a.localeCompare(b)),
    ),
    issuedAtIso: bundle.issuedAtIso,
    expiresAtIso: bundle.expiresAtIso,
  });
}

export function signPolicyBundle(
  bundle: Omit<SignedPolicyBundle, 'signature'>,
  privateKeyPem: string,
): SignedPolicyBundle {
  const payload = canonicalBundlePayload(bundle);
  const sig = crypto
    .sign(null, Buffer.from(payload, 'utf8'), privateKeyPem)
    .toString('base64url');
  return { ...bundle, signature: sig };
}

export function verifyPolicyBundleSignature(
  bundle: SignedPolicyBundle,
  publicKeyPem: string,
): boolean {
  const { signature, ...unsigned } = bundle;
  if (!signature) return false;
  const payload = canonicalBundlePayload(unsigned);
  return crypto.verify(
    null,
    Buffer.from(payload, 'utf8'),
    publicKeyPem,
    Buffer.from(signature, 'base64url'),
  );
}

export interface AuthTokenClaims {
  sub: string;
  role: 'superdev' | 'group_admin';
  email: string;
  totpVerified: boolean;
  exp: number;
}

export function signJwt(claims: Omit<AuthTokenClaims, 'exp'>, secret: string, ttlSec = 86400): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const fullClaims: AuthTokenClaims = {
    ...claims,
    exp: Math.floor(Date.now() / 1000) + ttlSec,
  };
  const body = Buffer.from(JSON.stringify(fullClaims)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

export function verifyJwt(token: string, secret: string): AuthTokenClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest('base64url');
  if (sig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as AuthTokenClaims;
    if (typeof parsed.exp !== 'number' || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
