# Kubernetes sidecar injection (manual)

Lightrail is injected manually — there is no webhook or operator. A typical
pod spec:

```yaml
initContainers:
  - name: lightrail-redirect
    image: ghcr.io/alserok/lightrail:latest   # same image, one-shot install mode
    args: ["--install-redirect", "--config", "/etc/lightrail/config.yaml"]
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      capabilities:
        add: ["NET_ADMIN"]
        drop: ["ALL"]
    volumeMounts:
      - name: lightrail-config
        mountPath: /etc/lightrail
        readOnly: true
containers:
  - name: app
    image: my-app
  - name: lightrail
    image: ghcr.io/alserok/lightrail:latest   # or pin: :beta-0.0.2
    args: ["--config", "/etc/lightrail/config.yaml"]
    volumeMounts:
      - name: lightrail-config
        mountPath: /etc/lightrail
        readOnly: true
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
volumes:
  - name: lightrail-config
    configMap:
      name: lightrail-config
```

The init container uses Lightrail itself in `--install-redirect` mode: it reads
the listener port (and DNS proxy settings, if enabled) from the config, programs
the pod's network namespace with pure-Go nftables over netlink, and exits. It
is the only step that needs root and `NET_ADMIN`; the sidecar runs unprivileged
(`runAsNonRoot`, uid `65532`). Because the sidecar starts only after init
containers finish, an init container that also waits on other services should
run after those waits and install the redirect rules last.

Run the sidecar inside the target network namespace (`hostNetwork` or shared
pod netns) so redirected egress reaches its listener.

## Prerequisites

- Kubernetes v1.25+ (v1.30+ if you use the admission policy below).
- A Linux node/kernel with nftables support. The init container needs root
  (`runAsUser: 0`) and `NET_ADMIN` to install redirect rules; the sidecar does
  not.
- For `k8s://` secret references, the Lightrail service account needs `get`
  permission on Secrets in the configured namespace.

## Deploy

A complete working example lives in
[`examples/agent-k8s/`](../examples/agent-k8s/): a real LangChain +
LangGraph + MCP agent with a transparent Lightrail sidecar, Vault-brokered
secrets, Redis caching, TLS interception, and SSE/NDJSON streaming. It includes
the agent Deployment, the init containers that wait on dependencies and install
the redirect rules, and the backing Vault, Redis, MCP, and mock model Services.

```bash
# Build/load the images and deploy (see the example README for details)
kubectl apply -k examples/agent-k8s
```

If your config uses `k8s://` secret references, create a ServiceAccount with
`get` permission on Secrets in the configured namespace and set
`serviceAccountName` on the agent Pod. The example uses Vault for secrets and
therefore needs no Kubernetes RBAC.

## Helm library chart

[`deploy/helm/lightrail/`](../deploy/helm/lightrail/) is a Helm library chart
(`type: library`) with named templates for the redirect init container, the
sidecar container, the policy ConfigMap, and the pod volumes. Add it as a chart
dependency in your application chart and include the templates; see the chart
README for a complete example. The templates keep the container security
contexts aligned with the admission policy below.

## Admission guardrails

[`deploy/k8s/validating-admission-policy.yaml`](../deploy/k8s/validating-admission-policy.yaml)
ships a Kubernetes `ValidatingAdmissionPolicy` + `Deny` binding (v1.30+) that
rejects pods using a Lightrail image unless:

- there is exactly one Lightrail sidecar and one `--install-redirect` init
  container;
- the sidecar runs non-root, disallows privilege escalation, drops `ALL`
  capabilities, and adds none;
- the redirect init container runs as uid `0`, is not `privileged`, and adds
  only `NET_ADMIN`.

Apply it once per cluster:

```bash
kubectl apply -f deploy/k8s/validating-admission-policy.yaml
```

The policy does not parse `lightrail/config.yaml`. Gate policy changes in CI
with `--validate` and `--simulate`:

```bash
go run ./cmd/lightrail-sidecar --validate --config examples/agent-k8s/lightrail/config.yaml
go run ./cmd/lightrail-sidecar --config examples/agent-k8s/lightrail/config.yaml \
  --simulate < request.json    # exit 0 allowed, 2 denied, 1 invalid input
```

## Policy updates and hot reload

The sidecar watches its config file every 2 seconds and atomically swaps the
compiled validator, masking rules, MITM terminators, destination/TLS/MCP
policies, rate limiters, and cache when the content changes. An invalid reload
is logged and rejected; the previous generation keeps serving. Listener port,
throughput, DNS proxy, and secret-provider changes require a restart.

A ConfigMap mounted with a projected volume (the default for `configMap` and
`kustomize configMapGenerator` in recent Kubernetes) updates in place, so policy
edits propagate without a rollout. Certificate/image changes still require a
restart:

```bash
kubectl rollout restart deployment/agent
```

Note that `examples/agent-k8s` uses `configMapGenerator` with fixed names (no
hash suffix) so the Deployment's volume references stay stable; policy file
changes in that example require `kubectl apply -k` followed by a rollout
restart.

## Operations

- **Audit logs:** set `audit.enabled: true` to emit structured request,
  outcome, and secret-injection records (never secret values). See
  [Configuration](configuration.md#audit-and-metrics).
- **Metrics:** enable `metrics.prometheus_port` for scraping or OTLP push;
  outcomes include `destination_denied`, `rate_limited`, `tool_denied`,
  `response_schema_failed`, `schema_failed`, `secret_failed`, `mask_failed`,
  `unsupported`, and `upstream_failed`. See [Metrics](metrics.md).
- **DNS policy:** `dns` enforces domain allow/deny lists, internal-name and
  private-answer (rebinding) blocking, and can run an optional policy-aware DNS
  proxy on `dns.proxy.listen_port`; `--install-redirect` redirects client port 53
  traffic to it. See [Configuration](configuration.md#dns-policy-and-optional-dns-proxy).

## See also

- [Configuration](configuration.md)
- [Secret providers](secret-providers.md)
- [Architecture](architecture.md)
- [Kubernetes operational assets](../deploy/k8s/README.md)
