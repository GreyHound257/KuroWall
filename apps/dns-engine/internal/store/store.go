package store

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/kurowall/kurodns/internal/policy"
	"github.com/redis/go-redis/v9"
)

type BlockEvent struct {
	GroupID   string `json:"groupId"`
	Domain    string `json:"domain"`
	ClientIP  string `json:"clientIp"`
	Protocol  string `json:"protocol"`
	Reason    string `json:"reason"`
	Timestamp string `json:"timestamp"`
}

type RuleStore interface {
	GetGroupByDohToken(ctx context.Context, dohToken string) (string, error)
	GetGroupByClientIP(ctx context.Context, clientIP string) (string, error)
	GetGroupRules(ctx context.Context, groupID string) (*policy.CompiledGroupDnsRules, error)
	RecordBlockEvent(ctx context.Context, event BlockEvent)
}

type cacheEntry[T any] struct {
	value     T
	expiresAt time.Time
}

type RedisRuleStore struct {
	client   *redis.Client
	cacheTTL time.Duration

	mu         sync.RWMutex
	dohCache   map[string]cacheEntry[string]
	ipCache    map[string]cacheEntry[string]
	rulesCache map[string]cacheEntry[*policy.CompiledGroupDnsRules]

	eventCh chan BlockEvent
}

func NewRedisRuleStore(client *redis.Client, cacheTTL time.Duration) *RedisRuleStore {
	s := &RedisRuleStore{
		client:     client,
		cacheTTL:   cacheTTL,
		dohCache:   make(map[string]cacheEntry[string]),
		ipCache:    make(map[string]cacheEntry[string]),
		rulesCache: make(map[string]cacheEntry[*policy.CompiledGroupDnsRules]),
		eventCh:    make(chan BlockEvent, 1024),
	}
	go s.drainEvents()
	return s
}

func (s *RedisRuleStore) drainEvents() {
	for ev := range s.eventCh {
		payload, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.client.LPush(ctx, "kurowall:dns:events", payload).Err()
		_ = s.client.LTrim(ctx, "kurowall:dns:events", 0, 9999).Err()
		cancel()
	}
}

func (s *RedisRuleStore) RecordBlockEvent(_ context.Context, event BlockEvent) {
	select {
	case s.eventCh <- event:
	default:
		// Drop rather than stalling DNS resolution under burst load.
	}
}

func (s *RedisRuleStore) GetGroupByDohToken(ctx context.Context, dohToken string) (string, error) {
	now := time.Now()
	s.mu.RLock()
	if cached, ok := s.dohCache[dohToken]; ok && now.Before(cached.expiresAt) {
		s.mu.RUnlock()
		return cached.value, nil
	}
	s.mu.RUnlock()

	val, err := s.client.Get(ctx, "kurowall:dns:doh:"+dohToken).Result()
	if err == redis.Nil {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	s.dohCache[dohToken] = cacheEntry[string]{value: val, expiresAt: now.Add(s.cacheTTL)}
	s.mu.Unlock()
	return val, nil
}

func (s *RedisRuleStore) GetGroupByClientIP(ctx context.Context, clientIP string) (string, error) {
	now := time.Now()
	s.mu.RLock()
	if cached, ok := s.ipCache[clientIP]; ok && now.Before(cached.expiresAt) {
		s.mu.RUnlock()
		return cached.value, nil
	}
	s.mu.RUnlock()

	val, err := s.client.Get(ctx, "kurowall:dns:ip:"+clientIP).Result()
	if err == redis.Nil {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	s.ipCache[clientIP] = cacheEntry[string]{value: val, expiresAt: now.Add(s.cacheTTL)}
	s.mu.Unlock()
	return val, nil
}

func (s *RedisRuleStore) GetGroupRules(ctx context.Context, groupID string) (*policy.CompiledGroupDnsRules, error) {
	if groupID == "" {
		return nil, nil
	}
	now := time.Now()
	s.mu.RLock()
	if cached, ok := s.rulesCache[groupID]; ok && now.Before(cached.expiresAt) {
		s.mu.RUnlock()
		return cached.value, nil
	}
	s.mu.RUnlock()

	raw, err := s.client.Get(ctx, "kurowall:dns:group:"+groupID).Result()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var parsed policy.CompiledGroupDnsRules
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.rulesCache[groupID] = cacheEntry[*policy.CompiledGroupDnsRules]{
		value:     &parsed,
		expiresAt: now.Add(s.cacheTTL),
	}
	s.mu.Unlock()
	return &parsed, nil
}
