# Response caching

Caching is opt-in per rule with `rule.cache_ttl`. The top-level `cache` block
selects where those responses are stored; it is optional and defaults to the
in-process backend. Every caching rule shares the same backend.

```yaml
cache:
  backend: inmem        # inmem (default) | redis | pebble (alias: rocks)
```

| Backend | Best for | Configuration |
|---|---|---|
| `inmem` | Single instance, the default | none — entries live in process memory and are pruned as they expire |
| `redis` | Sharing cached responses across sidecar instances | `redis:` block (see below) |
| `pebble` | A durable on-disk cache with no extra infrastructure | `pebble.path` — pure Go (no cgo), RocksDB-compatible, survives restarts |

```yaml
cache:
  backend: redis
  redis:
    addr: redis:6379
    username: lightrail        # optional
    password_env: REDIS_PASSWORD # name of an env var, never the value
    db: 0
    prefix: "lightrail:"       # namespace keys when Redis is shared
    tls: true                  # optional, defaults to false

# or, on disk:
cache:
  backend: pebble
  pebble:
    path: /var/lib/lightrail/cache
```

## Semantics

- Only `GET`/`HEAD` requests that return `2xx` are stored.
- Streaming responses (SSE and NDJSON media types) are never cached, over
  HTTP/1.1 or HTTP/2.
- The cache key is `method|host|path|query|sha256(body)`.
- `response_schema` is validated on the complete upstream body **before** a
  response is masked, cached, or delivered.
- Responses are masked **before** they are stored, so cached entries are
  already redacted.
- `cache_ttl: 0` (the default) disables caching for that rule.

## Failure behaviour

- **Startup:** an unknown backend, a missing `redis`/`pebble` block, an unset
  `password_env`, or an unopenable database path fails at startup rather than
  on the first request.
- **Runtime:** cache failures fail open — a failed read is logged and treated
  as a miss, a failed write is logged and dropped. Rules, masking, and schema
  validation always run, so a broken cache never blocks egress and never serves
  unmasked data.

## See also

- [Configuration](configuration.md)
- [Masking](masking.md)
