import { Redis } from 'ioredis';
import { buildKuroWallServer } from './server.ts';
import { resolveDatabaseUrl } from './storage/db-env.ts';
import { PostgresStore } from './storage/postgres-store.ts';
import { RedisDnsCachePublisher } from './storage/redis-cache.ts';
import { InMemoryStore, NoopDnsCachePublisher } from './storage/store.ts';

async function start(): Promise<void> {
  const port = Number(process.env.PORT ?? 4000);
  const redisUrl = process.env.REDIS_URL;
  const databaseUrl = resolveDatabaseUrl();

  const store = databaseUrl ? new PostgresStore(databaseUrl) : new InMemoryStore();
  if (!databaseUrl) {
    console.warn('DATABASE_URL not set; running KuroWall Core with InMemoryStore.');
  }

  const dnsPublisher = redisUrl
    ? new RedisDnsCachePublisher(new Redis(redisUrl))
    : new NoopDnsCachePublisher();

  const { app } = buildKuroWallServer({
    jwtSecret: process.env.JWT_SECRET,
    signingPrivateKeyPem: process.env.POLICY_SIGNING_PRIVATE_KEY,
    signingPublicKeyPem: process.env.POLICY_SIGNING_PUBLIC_KEY,
    store,
    dnsPublisher,
  });

  await app.listen({ port, host: '0.0.0.0' });
  console.log(`KuroWall Core API listening on 0.0.0.0:${port}`);
}

start().catch((err) => {
  console.error('Failed to start KuroWall Core API:', err);
  process.exit(1);
});
