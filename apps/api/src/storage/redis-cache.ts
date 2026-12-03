import type { CompiledGroupDnsRules } from '@kurowall/shared';
import type { Redis } from 'ioredis';
import type { DnsCachePublisher } from './store.ts';

export class RedisDnsCachePublisher implements DnsCachePublisher {
  constructor(private readonly redis: Redis) {}

  async publishGroupRules(rules: CompiledGroupDnsRules, boundIpv4s: string[]): Promise<void> {
    const serialized = JSON.stringify(rules);
    const pipeline = this.redis.pipeline();
    pipeline.set(`kurowall:dns:group:${rules.groupId}`, serialized);
    pipeline.set(`kurowall:dns:doh:${rules.dohToken}`, rules.groupId);
    for (const ip of boundIpv4s) {
      if (ip) {
        pipeline.set(`kurowall:dns:ip:${ip}`, rules.groupId);
      }
    }
    await pipeline.exec();
  }
}
