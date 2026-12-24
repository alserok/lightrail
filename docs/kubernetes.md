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
      capabilities:
        add: ["NET_ADMIN"]
    volumeMounts:
      - name: config
        mountPath: /etc/lightrail
        readOnly: true
containers:
  - name: app
    image: my-app
  - name: lightrail
    image: ghcr.io/alserok/lightrail:latest   # or pin: :beta-0.0.1
    args: ["--config", "/etc/lightrail/config.yaml"]
    volumeMounts:
      - name: config
        mountPath: /etc/lightrail
        readOnly: true
    securityContext:
      runAsNonRoot: true
volumes:
  - name: config
    configMap:
      name: lightrail-config
```

The init container uses Lightrail itself in `--install-redirect` mode: it reads
the listener port from the config, programs the pod's network namespace with
pure-Go nftables over netlink, and exits. It is the only step that needs root
and `NET_ADMIN`; the sidecar runs unprivileged (`runAsNonRoot`, uid `65532`).
Because the sidecar starts only after init containers finish, an init container
that also waits on other services should run after those waits and install the
redirect rules last.

Run the sidecar inside the target network namespace (`hostNetwork` or shared
pod netns) so redirected egress reaches its listener.

## Prerequisites

- Kubernetes v1.25+
- A Linux node/kernel with nftables support. The init container needs root
  (`runAsUser: 0`) and `NET_ADMIN` to install redirect rules; the sidecar does
  not.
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
