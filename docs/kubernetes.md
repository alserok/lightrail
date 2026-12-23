# Kubernetes sidecar injection (manual)

Lightrail is injected manually — there is no webhook or operator. A typical
pod spec:

```yaml
initContainers:
  - name: lightrail-redirect
    image: ...
    command: ["/install-redirect.sh"]   # installs netfilter rules in the pod netns
containers:
  - name: app
    image: my-app
  - name: lightrail
    image: ghcr.io/alserok/lightrail:latest   # or pin: :beta-0.0.1
    args: ["--config", "/etc/lightrail/config.yaml"]
    volumeMounts:
      - name: config
        mountPath: /etc/lightrail
    securityContext:
      runAsNonRoot: true
      capabilities:
        add: ["NET_ADMIN"]   # only needed if the sidecar installs its own redirect
volumes:
  - name: config
    configMap:
      name: lightrail-config
```

Run the sidecar inside the target network namespace (`hostNetwork` or shared
pod netns) so redirected egress reaches its listener.

## Prerequisites

- Kubernetes v1.25+
- The pod's service account needs `NET_ADMIN` capability (or the init
  container runs as root) to install redirect rules.
- For `k8s://` secret references, the Lightrail service account needs `get`
  permission on Secrets in the configured namespace.

## Deploy

```bash
# Apply RBAC (for k8s:// secret references)
kubectl apply -f examples/kubernetes/serviceaccount.yaml

kubectl apply -f examples/kubernetes/configmap.yaml
kubectl apply -f examples/kubernetes/deployment.yaml
```

A complete working example lives in
[`examples/kubernetes/`](../examples/kubernetes/) (Deployment, ServiceAccount,
and a ConfigMap holding the config).

## See also

- [Configuration](configuration.md)
- [Secret providers](secret-providers.md)
- [Architecture](architecture.md)
