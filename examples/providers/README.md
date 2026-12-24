# Provider examples

Each YAML file is a configuration example for one provider. Validate an
individual file with:

```sh
go run ./cmd/lightrail-sidecar --validate --config examples/providers/aws.yaml
```

Replace demonstration endpoints, regions, projects, namespaces, and secret
names with values from your environment. The examples contain secret
**references**, never secret values. Configure cloud workload identity,
Kubernetes RBAC, or Vault authentication for the sidecar separately.

The secret-provider configuration shape currently accepted by the config
loader is:

```yaml
secrets_provider:
  - provider:
      aws:
        region: us-east-1
    bindings:
      - name: api-token
        endpoint: { type: exact, value: api.example.com }
        ref: "aws-sm://production/api-token"
        inject:
          header: Authorization
          prefix: "Bearer "
```

The provider clients live in `internal/providers/secrets/`. At runtime,
bindings are resolved only when their endpoint matches the outbound HTTP host.
Request masking runs before secret injection, so brokered values are never
redacted; the resolved value is then added to the configured header, query
parameter, or dotted JSON body path, and request-schema validation runs after
injection. The tracing example configures the OTel exporter.

Current limitations: `inject.env` and `inject.metadata` are rejected for
outbound HTTP. Provider credentials must be available through each provider's
standard runtime identity mechanism. HTTPS requests can be inspected and have
secrets injected only for hosts listed in a rule's `mitm_hosts` with a
configured CA (`mitm_ca_cert` / `mitm_ca_key`); other TLS traffic passes
through untouched, so a matched binding or schema/masking rule rejects it.
See [Secret providers](../../docs/secret-providers.md).

Each binding also accepts an optional `ttl` (duration) to cache the resolved
value in process memory; `env://` references are always read directly.

The encrypted file provider expects a JSON object whose values are base64 of
`nonce || AES-256-GCM ciphertext`. The key is read from `key_env` or `key_file`;
base64-encoded keys are decoded, and other key material is SHA-256-derived to
32 bytes. Encryption uses the secret name as GCM associated data.
