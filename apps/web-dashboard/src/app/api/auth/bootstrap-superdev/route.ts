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
    const existing = await sql`SELECT 1 FROM accounts WHERE role = 'superdev' LIMIT 1`;
    if (existing.length > 0) {
      return NextResponse.json({ error: 'Superdev already bootstrapped' }, { status: 409 });
    }

    const id = crypto.randomUUID();
    const secret = generateBase32Secret();
    const pwHash = hashPassword(password);

    await sql`
      INSERT INTO accounts (id, email, password_hash, role, totp_secret_enc, totp_enabled)
      VALUES (${id}, ${email}, ${pwHash}, 'superdev', ${secret}, FALSE)
    `;
    await sql`
      INSERT INTO audit_logs (actor_account_id, action, details_json)
      VALUES (${id}, 'superdev.bootstrapped', ${JSON.stringify({ email })}::jsonb)
    `;

    return NextResponse.json(
      {
        accountId: id,
        role: 'superdev',
        totpSecretBase32: secret,
        otpAuthUri: buildOtpAuthUri(email, secret),
      },
      { status: 201 },
    );
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Bootstrap failed' },
      { status: 500 },
    );
  }
}
