import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getSessionAccount } from '@/lib/auth';
import { randomToken } from '@/lib/crypto';
import { getSql } from '@/lib/db';

export async function GET() {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const sql = getSql();
  const groups =
    account.role === 'superdev'
      ? await sql`SELECT * FROM groups ORDER BY created_at DESC`
      : await sql`
          SELECT g.* FROM groups g
          JOIN group_admins ga ON ga.group_id = g.id
          WHERE ga.account_id = ${account.id}
          ORDER BY g.created_at DESC
        `;

  const kuroPacks = await sql`SELECT * FROM service_packs ORDER BY slug ASC`;
  return NextResponse.json({ account, groups, kuroPacks });
}

export async function POST(req: Request) {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const body = (await req.json()) as { name?: string; groupType?: string };
  const name = body.name?.trim() ?? '';
  const groupType = body.groupType === 'workgroup' ? 'workgroup' : 'family';
  if (!name) {
    return NextResponse.json({ error: 'Group name required' }, { status: 400 });
  }

  const sql = getSql();
  const groupId = crypto.randomUUID();
  const dohToken = randomToken(16);

  const rows = await sql`
    INSERT INTO groups (id, name, group_type, active_mode, superdev_hard_locked, doh_token, created_by)
    VALUES (${groupId}, ${name}, ${groupType}, 'normal', FALSE, ${dohToken}, ${account.id})
    RETURNING *
  `;
  await sql`
    INSERT INTO group_admins (group_id, account_id)
    VALUES (${groupId}, ${account.id})
    ON CONFLICT DO NOTHING
  `;
  await sql`
    INSERT INTO audit_logs (actor_account_id, group_id, action, details_json)
    VALUES (${account.id}, ${groupId}, 'group.created', ${JSON.stringify({ name, groupType })}::jsonb)
  `;

  return NextResponse.json({ group: rows[0] }, { status: 201 });
}
