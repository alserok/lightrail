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

A binding may set an optional `ttl` (duration); resolved values are cached in
process memory for that long and re-fetched after expiry. `env://` references
are always read directly.

HTTPS requests require TLS interception: a binding (or schema/masking rule) on
an HTTPS host is enforced only when the host is listed in the matched rule's
`mitm_hosts` and the CA is configured. Otherwise TLS passes through untouched
and the matched rule rejects the connection rather than forwarding it without
the credential or inspection.

## Providers

See [`examples/providers/`](../examples/providers/) for ready-to-validate
examples:

- `aws.yaml` — AWS Secrets Manager
- `gcp.yaml` — GCP Secret Manager
- `azure.yaml` — Azure Key Vault
- `hashicorp-vault.yaml` — Vault (token, Kubernetes SA, JWT, AppRole auth)
- `kubernetes.yaml` — Kubernetes Secrets
- `encrypted-file.yaml` — AES-256-GCM encrypted local file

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
    > examples/providers/secrets.enc.json
```

The key is read from `--key-env` or `--key-file`.

## See also

- [Configuration](configuration.md)
- [Kubernetes deployment](kubernetes.md)
