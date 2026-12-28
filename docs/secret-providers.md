# Secret providers

Secrets are **references**, never values. A binding maps a reference to one
injection target on a specific endpoint:

```yaml
secrets_provider:
  - provider:
      vault:
        address: "https://vault.example.com"
        auth:
          method: kubernetes
          role: lightrail
    bindings:
      - name: api-token
        endpoint: { type: exact, value: api.example.com }
        ref: "vault://secret/data/lightrail/api-token#value"
        inject:
          header: Authorization
          prefix: "Bearer "
```

Injection is fail-closed: a missing or empty secret blocks the request instead
of forwarding it unauthenticated.

## Reference schemes

| Scheme | Backend | Example ref |
|---|---|---|
| `vault://` | HashiCorp Vault | `vault://secret/data/lightrail/api-token#value` |
| `aws-sm://` | AWS Secrets Manager | `aws-sm://production/api-token` |
| `gcp-sm://` | GCP Secret Manager | `gcp-sm://projects/corp-prod/secrets/api-token/versions/latest` |
| `azure-kv://` | Azure Key Vault | `azure-kv://corp.vault.azure.net/secrets/api-token` |
| `k8s://` | Kubernetes Secrets | `k8s://api-token#token` |
| `file://` | Encrypted local file | `file://api-token` |
| `env://` | Environment variable | `env://API_TOKEN` |

`env://` needs no configured provider. All other schemes require a matching
backend entry, initialized lazily only when a binding actually references it.

## Injection targets

`inject` selects exactly one target:

- `header: Authorization` — sets an HTTP header (with optional `prefix: "Bearer "`).
- `query: token` — adds a query parameter.
- `body: params.api_key` — sets a dotted JSON path to the secret as a JSON string (injected before schema validation).

Request masking runs before injection, so brokered secrets are never redacted.

`inject.env` and `inject.metadata` are rejected at config validation for outbound HTTP.

A binding may carry a `match` block (methods, paths, wildcard headers, query
values) so a credential is only injected into matching requests. Non-matching
requests do not trigger a provider fetch and do not receive the secret.

## Caching, refresh, and dynamic leases

A binding may set `ttl`, `refresh_before`, and `stale_ttl`:

```yaml
bindings:
  - name: tenant-token
    endpoint: { type: exact, value: api.example.com }
    match:
      methods: [POST]
      paths: ["/v1/*"]
      headers: { X-Tenant: acme }
    ref: "vault://database/creds/readonly#password"
    inject: { header: Authorization, prefix: "Bearer " }
    ttl: 10m
    refresh_before: 2m
    stale_ttl: 30s
```

- `ttl` caches resolved values in process memory. `refresh_before` starts a
  background refresh ahead of expiry; `stale_ttl` allows serving the last value
  if a refresh fails within that grace window. Outside the grace window a failed
  refresh blocks the request (fail-closed).
- Concurrent refreshes for the same reference are collapsed into a single
  provider call (single-flight), avoiding a thundering herd across requests.
- Providers that expose dynamic leases (Vault database/cloud credential engines)
  return lease metadata via `GetWithLease`. Renewable leases are renewed in
  place before expiry (`RenewLease`) without re-reading or changing the secret
  value; a failed renewal triggers a fresh fetch, and expiration drops the
  cached value. Non-Vault providers use the binding TTL rotation above.
- `audit.enabled: true` records each secret injection with the binding name,
  host, and trace/span IDs — never the secret value.
- `env://` references are always read directly.

HTTPS requests require TLS interception: a binding (or schema/masking rule) on
an HTTPS host is enforced only when the host is listed in the matched rule's
`mitm_hosts` and the CA is configured. Otherwise TLS passes through untouched
and the matched rule rejects the connection rather than forwarding it without
the credential or inspection.

## Providers

The runnable LangChain demos include Vault token-auth configuration in
[`examples/agent-docker/lightrail/config.yaml`](../examples/agent-docker/lightrail/config.yaml)
and [`examples/agent-k8s/lightrail/config.yaml`](../examples/agent-k8s/lightrail/config.yaml).
Other providers use the same `secrets_provider` block shape with the
provider-specific fields described below.

### Vault

Vault auth methods: `token` (`token_env`, `token_file`, `VAULT_TOKEN`),
`kubernetes` (service-account JWT + role), `jwt` (`jwt_env`), `approle`
(`VAULT_ROLE_ID` / `VAULT_SECRET_ID`).

**Token renewal:** for Kubernetes, JWT, and AppRole auth methods, the Vault
token is renewed in the background at half the lease duration so it does not
expire mid-session. Static tokens (token auth) are used as-is and are not
renewed.

**AppRole:** the AppRole login payload sends only `role_id` and `secret_id`
— no stray `role` field, which some Vault versions reject.

### AWS Secrets Manager

Supports an optional `endpoint` field (e.g. for LocalStack or VPC endpoints).
When set, all Secrets Manager API calls go to that endpoint instead of the AWS
default.

### GCP Secret Manager

Requires a `project`. Binding refs must target the configured project
(`projects/<project>/secrets/<name>/versions/<version>`); refs targeting a
different project are rejected.

### Kubernetes Secrets

Scoped to the `namespace` configured in
`secrets_provider[].provider.kubernetes.namespace`. A binding's ref is
`k8s://secret-name#key` — the namespace comes from the provider config, not
the ref. If a ref includes a namespace prefix (`ns/secret-name#key`), it must
match the configured namespace or the request is rejected.

### Encrypted file

Format: `{"name": "base64(nonce || AES-256-GCM ciphertext)"}`. The key comes
from `key_env` or `key_file`; base64 keys are decoded, other key material is
SHA-256-derived to 32 bytes. The secret name is used as GCM associated data.

Create one with the sidecar's --seal flag:

```bash
echo '{"api-token":"super-secret-value","db-password":"db-secret"}' \
  | go run ./cmd/lightrail-sidecar --seal --key-env LIGHTRAIL_FILE_KEY \
    > secrets.enc.json
```

The key is read from `--key-env` or `--key-file`.

## See also

- [Configuration](configuration.md)
- [Kubernetes deployment](kubernetes.md)
