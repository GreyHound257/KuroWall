import { getSessionAccount } from '@/lib/auth';
import { getSql, resolveDatabaseUrl } from '@/lib/db';
import CloudShell from '@/components/CloudShell';

export const dynamic = 'force-dynamic';

async function getInitialState(): Promise<{ dbConnected: boolean; hasSuperdev: boolean }> {
  if (!resolveDatabaseUrl()) {
    return { dbConnected: false, hasSuperdev: false };
  }
  try {
    const sql = getSql();
    const rows = await sql`SELECT 1 FROM accounts WHERE role = 'superdev' LIMIT 1`;
    return { dbConnected: true, hasSuperdev: rows.length > 0 };
  } catch {
    return { dbConnected: false, hasSuperdev: false };
  }
}

export default async function HomePage() {
  const [account, state] = await Promise.all([getSessionAccount(), getInitialState()]);

  return (
    <CloudShell
      initialAccount={
        account
          ? {
              id: account.id,
              email: account.email,
              role: account.role,
              totpEnabled: account.totpEnabled,
              totpVerified: account.totpVerified,
            }
          : null
      }
      hasSuperdev={state.hasSuperdev}
      dbConnected={state.dbConnected}
    />
  );
}
