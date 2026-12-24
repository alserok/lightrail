# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| main    | ✅        |

## Reporting a Vulnerability

Please disclose security vulnerabilities responsibly. Do not create a public
GitHub issue for security problems. Instead, contact the maintainer through
GitHub Security Advisories or email the project maintainer.

We will acknowledge your report within 5 business days and keep you informed
of our progress toward a fix.

## Security Model

### Threat Boundaries

Lightrail is an **egress-only sidecar**. Its trust boundary is the pod or
local network namespace in which it runs. The following are within the trust
boundary:

- The sidecar process and its configuration file
- The network namespace where egress is redirected
- The upstream services it proxies to

The following are **outside** the trust boundary:

- The application container sharing the pod (it can observe local traffic)
- The node host and underlying infrastructure
- Any network path between Lightrail and upstream services

### Secrets

- Secret values **never appear in configuration files** — only references
  (e.g. `vault://...`, `aws-sm://...`) are configured.
- Secrets are resolved at egress time and injected into request headers,
  query parameters, or JSON body paths.
- Resolved secrets are held in memory only and are **redacted from logs**.
- Missing or empty secrets cause requests to be denied (fail-closed).
- The `env://` scheme reads environment variables directly and requires no
  backend; all other schemes require a configured provider.

### TLS Interception (MITM)

- TLS is passed through by default and is **intercepted only for hosts listed
  in `mitm_hosts`**.
- MITM requires a CA certificate/key pair (`mitm_ca_cert`, `mitm_ca_key`).
- Lightrail generates a leaf certificate per SNI host signed by the CA.
- Clients must trust the configured CA to avoid certificate warnings.
- Schema validation and secret injection are applied after TLS termination,
  before re-encrypting to the upstream.

### Configuration

- Configuration is strictly validated at startup (`lightrail-sidecar --validate --config …` runs the same checks pre-deploy).
- Zero rules means deny-all — no egress is permitted without a matching rule.
- `inject.env` and `inject.metadata` are rejected for outbound HTTP.
- Kubernetes provider is namespace-scoped: bindings can only read secrets in
  the configured namespace.

### Supply Chain

- `govulncheck` runs in CI against all dependencies.
- `go test -race` runs in CI on Linux.
- Dependencies are pinned in `go.mod`/`go.sum`.

## Secure Deployment

1. Run the sidecar as a non-root user.
2. Mount configuration via a read-only ConfigMap.
3. Provide provider credentials through workload identity (IRSA, workload
   identity, managed identity, etc.) — never hardcode tokens.
4. For MITM, distribute the CA certificate to client workloads that need to
   trust Lightrail's leaf certificates.
5. Restrict network access to the sidecar's listener port.

## Disclosure Policy

We aim to:

- Acknowledge reports within 5 business days
- Provide a status update every 7 days until resolution
- Credit reporters in release notes (unless they request anonymity)
