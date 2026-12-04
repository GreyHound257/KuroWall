import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { buildOtpAuthUri, generateBase32Secret, hashPassword } from '@/lib/crypto';
import { getSql } from '@/lib/db';

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as { email?: string; password?: string };
    const email = body.email?.trim().toLowerCase() ?? '';
    const password = body.password ?? '';
    if (!email.includes('@') || password.length < 8) {
      return NextResponse.json(
        { error: 'Valid email and password (8+ chars) required' },
        { status: 400 },
      );
    }

    const sql = getSql();
    const existing = await sql`SELECT 1 FROM accounts WHERE email = ${email} LIMIT 1`;
    if (existing.length > 0) {
      return NextResponse.json({ error: 'Email already registered' }, { status: 409 });
    }

    const id = crypto.randomUUID();
    const secret = generateBase32Secret();
    const pwHash = hashPassword(password);

    await sql`
      INSERT INTO accounts (id, email, password_hash, role, totp_secret_enc, totp_enabled)
      VALUES (${id}, ${email}, ${pwHash}, 'group_admin', ${secret}, FALSE)
    `;

    return NextResponse.json(
      {
        accountId: id,
        role: 'group_admin',
        totpSecretBase32: secret,
        otpAuthUri: buildOtpAuthUri(email, secret),
      },
      { status: 201 },
    );
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Registration failed' },
      { status: 500 },
    );
  }
}
