import { neon } from '@neondatabase/serverless';

export function resolveDatabaseUrl(): string | undefined {
  return (
    process.env.DATABASE_URL ||
    process.env.DATABASE_POSTGRES_URL ||
    process.env.DATABASE_DATABASE_URL ||
    process.env.DATABASE_URL_UNPOOLED ||
    process.env.DATABASE_POSTGRES_URL_NON_POOLING ||
    process.env.POSTGRES_URL
  );
}

export function getSql() {
  const url = resolveDatabaseUrl();
  if (!url) {
    throw new Error('Neon DATABASE_URL is not configured');
  }
  return neon(url);
}
