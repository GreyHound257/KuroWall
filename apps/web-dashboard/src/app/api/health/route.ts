import { neon } from '@neondatabase/serverless';
import { NextResponse } from 'next/server';
import { resolveDatabaseUrl } from '@/lib/db';

export const dynamic = 'force-dynamic';

export async function GET() {
  const databaseUrl = resolveDatabaseUrl();
  if (!databaseUrl) {
    return NextResponse.json({
      status: 'ok',
      service: 'kurowall-cloud',
      database: 'not_configured',
    });
  }

  try {
    const sql = neon(databaseUrl);
    const result = await sql`SELECT NOW() AS server_time`;
    return NextResponse.json({
      status: 'ok',
      service: 'kurowall-cloud',
      database: 'connected',
      serverTime: result[0]?.server_time ?? null,
    });
  } catch (err) {
    return NextResponse.json(
      {
        status: 'degraded',
        service: 'kurowall-cloud',
        database: 'error',
        message: err instanceof Error ? err.message : 'Database connection failed',
      },
      { status: 500 },
    );
  }
}
