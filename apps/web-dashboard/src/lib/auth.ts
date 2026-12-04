import crypto from 'node:crypto';
import { cookies } from 'next/headers';
import { getSql } from './db';

export const SESSION_COOKIE_NAME = 'kurowall_session';

export interface SessionClaims {
  sub: string;
  email: string;
  role: 'superdev' | 'group_admin';
  totpVerified: boolean;
  exp: number;
}

export interface SessionAccount {
  id: string;
  email: string;
  role: 'superdev' | 'group_admin';
  totpSecretEnc: string;
  totpEnabled: boolean;
  totpVerified: boolean;
}

function getSessionSecret(): string {
  return (
    process.env.JWT_SECRET ||
    process.env.SESSION_SECRET ||
    process.env.DATABASE_PGPASSWORD ||
    'kurowall-dev-session-secret'
  );
}

export function signSessionToken(claims: Omit<SessionClaims, 'exp'>, ttlSec = 86400): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({ ...claims, exp: Math.floor(Date.now() / 1000) + ttlSec }),
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${sig}`;
}

export function verifySessionToken(token: string): SessionClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = crypto
    .createHmac('sha256', getSessionSecret())
    .update(`${header}.${payload}`)
    .digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as SessionClaims;
    if (typeof parsed.exp !== 'number' || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function getSessionAccount(): Promise<SessionAccount | null> {
  const cookieStore = await cookies();
  const raw = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (!raw) return null;
  const claims = verifySessionToken(raw);
  if (!claims) return null;

  try {
    const sql = getSql();
    const rows = await sql`
      SELECT id, email, role, totp_secret_enc, totp_enabled
      FROM accounts
      WHERE id = ${claims.sub}
      LIMIT 1
    `;
    const row = rows[0];
    if (!row) return null;
    return {
      id: String(row.id),
      email: String(row.email),
      role: row.role === 'superdev' ? 'superdev' : 'group_admin',
      totpSecretEnc: String(row.totp_secret_enc),
      totpEnabled: Boolean(row.totp_enabled),
      totpVerified: Boolean(claims.totpVerified),
    };
  } catch {
    return null;
  }
}
