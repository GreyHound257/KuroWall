import { NextResponse } from 'next/server';
import { SESSION_COOKIE_NAME, signSessionToken, type SessionAccount } from './auth';
import { verifyTotp } from './crypto';
import { getSql } from './db';

export function attachSessionCookie(
  res: NextResponse,
  account: { id: string; email: string; role: 'superdev' | 'group_admin'; totpVerified: boolean },
): NextResponse {
  const token = signSessionToken({
    sub: account.id,
    email: account.email,
    role: account.role,
    totpVerified: account.totpVerified,
  });
  res.cookies.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: 60 * 60 * 24,
  });
  return res;
}

export async function assertGroupAccess(account: SessionAccount, groupId: string) {
  const sql = getSql();
  const rows = await sql`SELECT * FROM groups WHERE id = ${groupId} LIMIT 1`;
  const group = rows[0];
  if (!group) {
    return { error: NextResponse.json({ error: 'Group not found' }, { status: 404 }) };
  }
  if (account.role !== 'superdev') {
    const admins = await sql`
      SELECT 1 FROM group_admins
      WHERE group_id = ${groupId} AND account_id = ${account.id}
      LIMIT 1
    `;
    if (admins.length === 0) {
      return { error: NextResponse.json({ error: 'Forbidden' }, { status: 403 }) };
    }
  }
  return { group };
}

export function verifyStepUpTotp(
  account: SessionAccount,
  totpCode: string | undefined,
): NextResponse | null {
  if (!account.totpEnabled) {
    return NextResponse.json(
      {
        error: '2FA_SETUP_REQUIRED',
        message: 'Enable your TOTP Authenticator before performing unlock or weaken actions.',
      },
      { status: 403 },
    );
  }
  if (!totpCode || !verifyTotp(account.totpSecretEnc, totpCode)) {
    return NextResponse.json(
      {
        error: 'STEP_UP_TOTP_REQUIRED',
        message: 'Valid 6-digit TOTP Authenticator code required (biometrics alone cannot unlock).',
      },
      { status: 403 },
    );
  }
  return null;
}
