import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getSessionAccount } from '@/lib/auth';
import { getSql } from '@/lib/db';
import { verifyStepUpTotp } from '@/lib/route-helpers';

export async function GET() {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (account.role !== 'superdev') {
    return NextResponse.json({ error: 'Superdev role required' }, { status: 403 });
  }

  const sql = getSql();
  const [groups, kuroPacks, auditLogs] = await Promise.all([
    sql`
      SELECT g.*,
        (SELECT COUNT(*)::int FROM members m WHERE m.group_id = g.id) AS member_count,
        (SELECT COUNT(*)::int FROM devices d WHERE d.group_id = g.id) AS device_count,
        (SELECT COUNT(*)::int FROM routers r WHERE r.group_id = g.id) AS router_count
      FROM groups g
      ORDER BY g.created_at DESC
    `,
    sql`SELECT * FROM service_packs ORDER BY slug ASC`,
    sql`SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50`,
  ]);

  return NextResponse.json({ groups, kuroPacks, auditLogs });
}

export async function POST(req: Request) {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (account.role !== 'superdev') {
    return NextResponse.json({ error: 'Superdev role required' }, { status: 403 });
  }

  const body = (await req.json()) as {
    action?: string;
    groupId?: string;
    locked?: boolean;
    totpCode?: string;
    slug?: string;
    displayName?: string;
    domains?: string[];
  };
  const sql = getSql();

  if (body.action === 'hard_lock') {
    const groupId = body.groupId ?? '';
    const locked = Boolean(body.locked);
    if (!locked) {
      const errRes = verifyStepUpTotp(account, body.totpCode);
      if (errRes) return errRes;
    }

    await sql`UPDATE groups SET superdev_hard_locked = ${locked} WHERE id = ${groupId}`;
    await sql`
      INSERT INTO audit_logs (actor_account_id, group_id, action, details_json)
      VALUES (
        ${account.id},
        ${groupId},
        ${locked ? 'superdev.hard_lock_enabled' : 'superdev.hard_lock_disabled'},
        '{}'::jsonb
      )
    `;
    return NextResponse.json({ groupId, superdevHardLocked: locked });
  }

  if (body.action === 'upsert_kuropack') {
    const slug = (body.slug ?? '').trim().toLowerCase();
    const displayName = (body.displayName ?? '').trim();
    const domains = (body.domains ?? [])
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);

    if (!slug || !displayName) {
      return NextResponse.json({ error: 'Slug and displayName required' }, { status: 400 });
    }

    const id = crypto.randomUUID();
    const rows = await sql`
      INSERT INTO service_packs (id, slug, display_name, domains, updated_by, updated_at)
      VALUES (${id}, ${slug}, ${displayName}, ${domains}, ${account.id}, NOW())
      ON CONFLICT (slug) DO UPDATE SET
        display_name = EXCLUDED.display_name,
        domains = EXCLUDED.domains,
        updated_by = EXCLUDED.updated_by,
        updated_at = NOW()
      RETURNING *
    `;
    await sql`
      INSERT INTO audit_logs (actor_account_id, action, details_json)
      VALUES (
        ${account.id},
        'superdev.kuropack_upserted',
        ${JSON.stringify({ slug, domainCount: domains.length })}::jsonb
      )
    `;
    return NextResponse.json({ kuroPack: rows[0] });
  }

  return NextResponse.json({ error: 'Unknown action' }, { status: 400 });
}
