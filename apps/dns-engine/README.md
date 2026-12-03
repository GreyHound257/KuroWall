# KuroDNS (`apps/dns-engine`)

Lightweight Go DNS / DoH / DoT filtering server backed by Redis.
Kept small, modular, and isolated so DNS lookups stay sub-millisecond while rule compilation lives in **KuroWall Core** (`apps/api`).

Responsibilities:
* UDP/TCP port 53, DoT (853), and internal DoH (8053 behind reverse proxy)
* Group resolution via DoH/DoT `group_token` or Source-IP binding
* Exact domain, wildcard, **KuroPacks** (behind-the-scenes service/CDN blocklists), and CNAME SafeSearch enforcement
* Aggregated block event streaming to Redis / KuroWall Core
