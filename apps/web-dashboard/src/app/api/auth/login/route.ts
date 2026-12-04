import { NextResponse } from 'next/server';
import { verifyPassword, verifyTotp } from '@/lib/crypto';
import { getSql } from '@/lib/db';
import { attachSessionCookie } from '@/lib/route-helpers';

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      email?: string;
      password?: string;
      totpCode?: string;
    };
    const email = body.email?.trim().toLowerCase() ?? '';
    const password = body.password ?? '';
    const totpCode = body.totpCode?.trim();

    const sql = getSql();
    const rows = await sql`
      SELECT id, email, password_hash, role, totp_secret_enc, totp_enabled
      FROM accounts
      WHERE email = ${email}
      LIMIT 1
    `;
    const account = rows[0];
    if (!account || !verifyPassword(password, String(account.password_hash))) {
      return NextResponse.json({ error: 'Invalid credentials' }, { status: 401 });
    }

    let totpVerified = false;
    if (totpCode) {
      if (!verifyTotp(String(account.totp_secret_enc), totpCode)) {
        return NextResponse.json({ error: 'Invalid 6-digit TOTP code' }, { status: 401 });
      }
      await sql`UPDATE accounts SET totp_enabled = TRUE WHERE id = ${account.id}`;
      totpVerified = true;
    } else if (account.totp_enabled) {
      return NextResponse.json(
        { error: 'TOTP_REQUIRED', message: 'Enter your 6-digit Authenticator code.' },
        { status: 401 },
      );
    }

    const role = account.role === 'superdev' ? 'superdev' : 'group_admin';
    const res = NextResponse.json({
      accountId: account.id,
      email: account.email,
      role,
      totpEnabled: Boolean(account.totp_enabled) || totpVerified,
      totpVerified,
    });
    return attachSessionCookie(res, {
      id: String(account.id),
      email: String(account.email),
      role,
      totpVerified,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Login failed' },
      { status: 500 },
    );
  }
}
