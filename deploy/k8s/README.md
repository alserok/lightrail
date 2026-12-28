# Kubernetes operational assets

This directory holds cluster-level operational assets that complement the
deployable example in [`examples/agent-k8s/`](../../examples/agent-k8s/).

## Validating admission policy

`validating-admission-policy.yaml` contains a cluster-scoped
`ValidatingAdmissionPolicy` plus its `Deny` binding for pods that use a
Lightrail image. It enforces the sidecar security model at admission time:

- exactly one Lightrail sidecar container and one `--install-redirect` init
  container;
- the sidecar runs as non-root, disallows privilege escalation, drops `ALL`
  capabilities, and adds none;
- the redirect init container runs as uid `0`, is not `privileged`, and adds
  only `NET_ADMIN`.

Prerequisites: Kubernetes v1.30+ (ValidatingAdmissionPolicy GA). The policy is
cluster-scoped and matches all namespaces except `kube-system`.

```bash
kubectl apply -f deploy/k8s/validating-admission-policy.yaml
```

The policy does not validate the contents of `lightrail/config.yaml`. Validate
policy changes in CI with the sidecar itself:

```bash
go run ./cmd/lightrail-sidecar --validate --config path/to/config.yaml
go run ./cmd/lightrail-sidecar --config path/to/config.yaml \
  --simulate < request.json
```

`--simulate` exits `0` when the hypothetical request is allowed, `2` when
denied, and `1` on invalid input, so it can gate a pull request or be used in a
policy-review step before `kubectl apply`. The `quality` CI workflow runs both
checks against the checked-in example configurations.

## Helm

[`../helm/lightrail`](../helm/lightrail/) is a library chart with named
templates for the redirect init container, sidecar container, ConfigMap, and
volumes. See its README for a usage example.

## Hot reload and rollouts

The sidecar watches its mounted config file every 2 seconds and atomically
swaps the compiled policy on change. With a projected ConfigMap volume
(`kustomize configMapGenerator` or a manually managed ConfigMap), policy edits
propagate without restarting the pod; invalid policies are rejected and the
previous generation keeps serving. Listener port, throughput, DNS proxy, and
secret-provider changes require a pod restart. Rotating certificates or
changing image tags also requires a restart (`kubectl rollout restart`).
