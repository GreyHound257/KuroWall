import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Pool } from 'pg';
import { resolveDatabaseUrl } from './db-env.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function runMigration(): Promise<void> {
  const databaseUrl = resolveDatabaseUrl();
  if (!databaseUrl) {
    console.error(
      'No database URL found (checked DATABASE_URL, DATABASE_POSTGRES_URL, DATABASE_URL_UNPOOLED).',
    );
    process.exit(1);
  }

  const sqlPath = path.resolve(__dirname, '../../../../infra/postgres/init.sql');
  const schemaSql = fs.readFileSync(sqlPath, 'utf8');

  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: databaseUrl.includes('sslmode=require') || databaseUrl.includes('neon.tech')
      ? { rejectUnauthorized: false }
      : undefined,
  });

  try {
    await pool.query(schemaSql);
    await pool.query(`
      INSERT INTO service_packs (slug, display_name, domains) VALUES
        ('roblox-embedded', 'Roblox In-Game & Asset Endpoints', ARRAY['roblox.com', 'rbxcdn.com', 'apis.roblox.com', 'gamejoin.roblox.com']),
        ('youtube-embeds', 'YouTube Video & Shorts Streaming Endpoints', ARRAY['youtube.com', 'googlevideo.com', 'ytimg.com', 'youtu.be']),
        ('tiktok-feeds', 'TikTok Feed & CDN Endpoints', ARRAY['tiktok.com', 'tiktokcdn.com', 'tiktokv.com', 'musical.ly'])
      ON CONFLICT (slug) DO NOTHING;
    `);
    console.log('KuroWall schema and default KuroPacks applied successfully.');
  } finally {
    await pool.end();
  }
}

runMigration().catch((err) => {
  console.error('Migration failed:', err);
  process.exit(1);
});
