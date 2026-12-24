# Masking

`rule.masking` is a list of independent mask rules applied to traffic matched
by that endpoint. Masking runs on requests **before** secret injection (so
brokered secrets are never redacted) and on responses **before** they are
cached and written to the client.

```yaml
masking:
  - name: redact-pii            # optional, for logs/errors
    direction: both             # both (default) | request | response
    headers: ["X-Api-Key"]      # HTTP header names (case-insensitive)
    query: ["api_key"]          # URL query params (requests only)
    json_paths:                 # dotted paths; '*' matches any object key
      - "params.credentials"    # a non-string subtree is masked leaf by leaf
      - "result.items.*.ssn"
    patterns: ['\bEMP-\d{6}\b'] # custom RE2 regular expressions
    pii: [email, credit_card, ssn, phone, ipv4, jwt, api_key]
    strategy: partial           # partial (default) | hash
    keep_prefix: 0              # leading chars kept in partial mode
    keep_suffix: 4              # trailing chars kept (default 4)
    mask_char: "*"              # single replacement char (default "*")
    hash_prefix: "sha256:"      # hash mode prefix (default "sha256:")
    hash_length: 16             # hex chars kept, 8..64 (default 16)
```

## Strategies

| Strategy | Output for `123-45-6789` |
|---|---|
| `partial` (default) | `****6789` — keeps `keep_prefix` leading and `keep_suffix` trailing characters. Values no longer than `keep_prefix + keep_suffix` are fully replaced. |
| `hash` | `sha256:` + first `hash_length` hex chars of SHA-256 — deterministic, so the same input masks to the same output in both directions. |

## Targets

- `headers` and `query` mask whole values. `query` is rejected when
  `direction: response`.
- `json_paths` traverses structured JSON. On requests, a non-empty body that
  is not valid JSON fails closed with `invalid_request`. On responses, paths
  that cannot be traversed are skipped so plain-text error pages still get
  regex/PII masking.
- `patterns` and `pii` run over every string in a JSON body, or over the raw
  bytes when the payload is not JSON. `api_key` preserves a leading `Bearer `
  prefix.

## Fail-closed behaviour

- Masking a TLS connection that is not in `mitm_hosts` is rejected — the
  encrypted payload cannot be inspected. See
  [TLS interception](configuration.md#tls-interception-mitm_hosts).
- Masking non-HTTP (raw) traffic is rejected.
- A request body with `Content-Encoding` other than `identity` is rejected
  when body masking applies, rather than being corrupted in place.
- A response body with an unsupported `Content-Encoding` (anything other than
  `gzip`/`identity`) is rejected with `upstream`. `gzip` responses are
  decompressed, masked, and forwarded uncompressed with `Content-Encoding`
  removed.
- **Streaming responses with body masking:** SSE (`text/event-stream`) `data:`
  payloads are masked event-by-event and NDJSON/JSONL responses line-by-line,
  preserving framing. Because a complete event/line must be inspected before
  it leaves, body masking on a streaming rule buffers the full stream (still
  bounded by `max_response_bytes`) instead of forwarding chunks incrementally;
  header-only masking leaves the stream incremental. See
  [Streaming responses](configuration.md#streaming-responses).

## See also

- [Configuration](configuration.md)
- [Response caching](caching.md)
