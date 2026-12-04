import { POLICY_LAYER_PRECEDENCE } from '@kurowall/shared';
import { neon } from '@neondatabase/serverless';
import { resolveDatabaseUrl } from '@/lib/db';

export const dynamic = 'force-dynamic';

async function checkDatabaseStatus(): Promise<'connected' | 'not_configured' | 'error'> {
  const url = resolveDatabaseUrl();
  if (!url) return 'not_configured';
  try {
    const sql = neon(url);
    await sql`SELECT 1`;
    return 'connected';
  } catch {
    return 'error';
  }
}

export default async function HomePage() {
  const dbStatus = await checkDatabaseStatus();
  const coreApiUrl = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:4000';

  return (
    <main>
      <span className="badge">KuroWall Cloud · v0.1</span>
      <h1>KuroWall Control Plane</h1>
      <p className="subtitle">
        Central Superdev and Group Admin portal for managing families, workgroups,{' '}
        <strong>KuroPacks</strong>, <strong>KuroDNS</strong> routers, and{' '}
        <strong>KuroGuard</strong> devices.
      </p>

      <section className="grid">
        <div className="card">
          <h2>Web Portal (Vercel)</h2>
          <p>
            Status: <span className="status-ok">Online</span>
          </p>
          <p>Next.js App Router ready for Superdev &amp; Group Admin consoles.</p>
        </div>

        <div className="card">
          <h2>Neon Postgres</h2>
          <p>
            Status:{' '}
            <span className={dbStatus === 'connected' ? 'status-ok' : 'status-warn'}>
              {dbStatus === 'connected'
                ? 'Connected'
                : dbStatus === 'not_configured'
                  ? 'Awaiting DATABASE_URL'
                  : 'Connection Error'}
            </span>
          </p>
          <p>
            Health endpoint: <code>/api/health</code>
          </p>
        </div>

        <div className="card">
          <h2>KuroWall Core API</h2>
          <p>
            Endpoint: <code>{coreApiUrl}</code>
          </p>
          <p>WebSocket policy sync, TOTP 2FA, and 5-tier policy compiler.</p>
        </div>
      </section>

      <div className="card">
        <h2>5-Tier Policy Precedence</h2>
        <p>
          Evaluated from highest to lowest:{' '}
          <code>{POLICY_LAYER_PRECEDENCE.join(' → ')}</code>
        </p>
      </div>
    </main>
  );
}
