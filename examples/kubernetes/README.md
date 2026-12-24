# Lightrail Kubernetes example

This example deploys Lightrail as a manual sidecar injection in Kubernetes.
Traffic is transparently intercepted using netfilter redirect rules installed
by an init container.

For the full demo stack — an AI agent with a mock Ollama-compatible LLM, MCP
tools, Vault-brokered secrets, Redis caching, schema validation and masking
behind the sidecar — see [agent/](agent/). The files below are the minimal
"your app + sidecar" template.

## How it works

1. **Init container** (`lightrail-redirect`) installs iptables/nftables rules
   in the pod's network namespace to redirect outbound egress to Lightrail's
   listener port (`SO_ORIGINAL_DST`).
2. **Lightrail sidecar** listens on port `15001`, matches redirected
   connections against configured rules, brokers secrets, validates bodies,
   and forwards upstream.
3. **App container** sends egress normally — no code changes needed. The
   redirect rules transparently capture the traffic.

## Prerequisites

- Kubernetes v1.25+
- The pod's service account needs `NET_ADMIN` capability (or the init
  container runs as root) to install redirect rules.
- For `k8s://` secret references, the Lightrail service account needs `get`
  permission on Secrets in the configured namespace.

## Deploy

```bash
# Apply RBAC (if using k8s:// secret references)
kubectl apply -f examples/kubernetes/serviceaccount.yaml

# Apply the ConfigMap with Lightrail configuration
kubectl apply -f examples/kubernetes/configmap.yaml

# Apply the Deployment
kubectl apply -f examples/kubernetes/deployment.yaml
```

## Files

| File | Purpose |
|------|---------|
| `deployment.yaml` | Deployment with init container + Lightrail sidecar + app |
| `configmap.yaml` | Lightrail configuration (rules, providers, tracing) |
| `serviceaccount.yaml` | Service account + RBAC for k8s:// secret references |
| `README.md` | This file |

## Configuration

Edit `configmap.yaml` to:

- Add rules matching your egress endpoints
- Configure secret providers (Vault, AWS Secrets Manager, etc.)
- Enable tracing with an OTLP collector
- Configure `mitm_hosts` + CA cert/key for TLS interception

Mount the ConfigMap at `/etc/lightrail/config.yaml` (already done in the
Deployment template).

## Secrets

Secret references in bindings (e.g. `vault://...`, `aws-sm://...`) are
resolved at egress time. Never place secret values in the ConfigMap.

For `k8s://` references, the Lightrail service account needs:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
```

Bind this Role to the Lightrail service account in the target namespace.

## TLS MITM

To intercept TLS for specific hosts, add to a rule in `configmap.yaml`:

```yaml
rule:
  mitm_hosts:
    - api.example.com
  mitm_ca_cert: /etc/lightrail/certs/ca.crt
  mitm_ca_key: /etc/lightrail/certs/ca.key
```

Mount the CA certificate/key files into the Lightrail container and ensure
client workloads trust the CA.
