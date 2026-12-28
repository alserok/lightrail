# Lightrail Helm library chart

`deploy/helm/lightrail` is a Helm **library chart** (`type: library`) with
named templates for injecting Lightrail into your own application chart. It
does not install resources on its own.

```yaml
# Chart.yaml of your application
dependencies:
  - name: lightrail
    version: "0.1.0"
    repository: "file://../../deploy/helm/lightrail"   # or an OCI/HTTP chart repo
```

```yaml
# templates/pod.yaml of your application
{{ include "lightrail.configMap" (dict
      "name" "lightrail-config"
      "config" (.Files.Get "lightrail/config.yaml")) }}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: agent
spec:
  selector:
    matchLabels: { app: agent }
  template:
    metadata:
      labels: { app: agent }
    spec:
      initContainers:
        {{- include "lightrail.redirectInitContainer" (dict
              "image" .Values.lightrail.image
              "pullPolicy" .Values.lightrail.imagePullPolicy) | nindent 8 }}
      containers:
        {{- include "lightrail.sidecarContainer" (dict
              "image" .Values.lightrail.image
              "pullPolicy" .Values.lightrail.imagePullPolicy
              "port" 15001
              "certsConfigMap" "lightrail-certs"
              "extraEnv" (list (dict "name" "VAULT_TOKEN" "valueFrom" (dict "secretKeyRef" (dict "name" "vault-token" "key" "token"))))) | nindent 8 }}
        - name: app
          image: my-agent:latest
          env:
            - name: SSL_CERT_FILE
              value: /etc/ssl/lightrail/ca.crt
          volumeMounts:
            - name: lightrail-ca
              mountPath: /etc/ssl/lightrail
              readOnly: true
      volumes:
        {{- include "lightrail.volumes" (dict
              "configMapName" "lightrail-config"
              "certsConfigMap" "lightrail-certs") | nindent 8 }}
        - name: lightrail-ca
          configMap:
            name: lightrail-ca
```

The templates assume these fixed names so the mounts stay consistent:

- ConfigMap `lightrail-config` (default; override with `configMapName`) with
  key `config.yaml`, mounted at `/etc/lightrail`.
- Optional ConfigMap `lightrail-certs` (`certsConfigMap`) mounted at
  `/etc/lightrail/certs`.

The redirect init container runs as uid `0` with only `NET_ADMIN` (no
`privileged`). The sidecar runs non-root with all capabilities dropped, so its
own upstream, Vault, Redis, and DNS traffic bypasses the redirect. The
admission policy in [`deploy/k8s/validating-admission-policy.yaml`](../../k8s/validating-admission-policy.yaml)
enforces those guardrails on pods that use the Lightrail image.

Validate the rendered manifests and the policy before applying:

```bash
helm template my-app . -f values.yaml
go run ./cmd/lightrail-sidecar --validate --config lightrail/config.yaml
```

See [docs/kubernetes.md](../../../docs/kubernetes.md) and the full working
example in [`examples/agent-k8s/`](../../../examples/agent-k8s/).
