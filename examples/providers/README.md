# Provider examples

Each YAML file is a configuration example for one provider. Validate an
individual file with:

```sh
go run ./cmd/lightrail/cli config validate --config examples/providers/aws.yaml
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
The resolved value is added to the configured header, query parameter, or
dotted JSON body path before request-schema validation. The tracing example
configures the OTel exporter.

Current limitations: TLS requests remain passthrough-only, so secrets cannot be
injected into encrypted HTTPS requests. `inject.env` and `inject.metadata` are
rejected for outbound HTTP. Provider credentials must be available through
each provider's standard runtime identity mechanism.

The encrypted file provider expects a JSON object whose values are base64 of
`nonce || AES-256-GCM ciphertext`. The key is read from `key_env` or `key_file`;
base64-encoded keys are decoded, and other key material is SHA-256-derived to
32 bytes. Encryption uses the secret name as GCM associated data.
