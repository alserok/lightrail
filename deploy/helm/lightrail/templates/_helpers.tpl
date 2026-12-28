{{/*
Shared named templates for injecting Lightrail into an application chart.

The templates use standard names that match examples/agent-k8s:
  - ConfigMap "lightrail-config" (key config.yaml) mounted at /etc/lightrail
  - optional ConfigMap "lightrail-certs" mounted at /etc/lightrail/certs
*/}}

{{/* Default sidecar image. Override with .image or values.lightrail.image in a caller. */}}
{{- define "lightrail.image" -}}
{{- default "ghcr.io/alserok/lightrail:latest" .image -}}
{{- end -}}

{{/*
lightrail.configMap renders a ConfigMap holding config.yaml.
Call with (dict "name" "lightrail-config" "config" $configYaml "labels" $labels).
*/}}
{{- define "lightrail.configMap" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ default "lightrail-config" .name }}
  {{- with .labels }}
  labels:
    {{- toYaml . | nindent 4 }}
  {{- end }}
data:
  config.yaml: |
{{ required "lightrail.configMap requires a non-empty config string" .config | indent 4 }}
{{- end -}}

{{/*
lightrail.volumes renders the pod volumes that back the Lightrail mounts.
Call with (dict "configMapName" "lightrail-config" "certsConfigMap" "lightrail-certs").
*/}}
{{- define "lightrail.volumes" -}}
- name: lightrail-config
  configMap:
    name: {{ default "lightrail-config" .configMapName }}
{{- if .certsConfigMap }}
- name: lightrail-certs
  configMap:
    name: {{ .certsConfigMap }}
{{- end }}
{{- end -}}

{{/*
lightrail.redirectInitContainer renders the one-shot root init container that
installs nftables redirect rules (requires NET_ADMIN, no other privileges).
Call with (dict "image" $image "configPath" "/etc/lightrail/config.yaml" "pullPolicy" "IfNotPresent").
*/}}
{{- define "lightrail.redirectInitContainer" -}}
- name: lightrail-redirect
  image: {{ include "lightrail.image" . | quote }}
  imagePullPolicy: {{ default "IfNotPresent" .pullPolicy }}
  args:
    - --install-redirect
    - --config
    - {{ default "/etc/lightrail/config.yaml" .configPath | quote }}
  securityContext:
    runAsUser: 0
    allowPrivilegeEscalation: false
    capabilities:
      add:
        - NET_ADMIN
      drop:
        - ALL
  volumeMounts:
    - name: lightrail-config
      mountPath: /etc/lightrail
      readOnly: true
{{- end -}}

{{/*
lightrail.sidecarContainer renders the unprivileged Lightrail sidecar.
Call with (dict "image" $image "configPath" "/etc/lightrail/config.yaml"
  "pullPolicy" "IfNotPresent" "port" 15001 "certsConfigMap" "lightrail-certs"
  "extraEnv" (list (dict "name" "VAULT_TOKEN" "value" "root"))).
*/}}
{{- define "lightrail.sidecarContainer" -}}
- name: lightrail
  image: {{ include "lightrail.image" . | quote }}
  imagePullPolicy: {{ default "IfNotPresent" .pullPolicy }}
  args:
    - --config
    - {{ default "/etc/lightrail/config.yaml" .configPath | quote }}
  {{- with .extraEnv }}
  env:
    {{- range . }}
    - name: {{ .name }}
      {{- if hasKey . "valueFrom" }}
      valueFrom:
        {{- toYaml .valueFrom | nindent 8 }}
      {{- else }}
      value: {{ default "" .value | quote }}
      {{- end }}
    {{- end }}
  {{- end }}
  ports:
    - name: proxy
      containerPort: {{ default 15001 .port }}
  securityContext:
    runAsNonRoot: true
    allowPrivilegeEscalation: false
    capabilities:
      drop:
        - ALL
    seccompProfile:
      type: RuntimeDefault
  readinessProbe:
    tcpSocket:
      port: {{ default 15001 .port }}
    initialDelaySeconds: 1
    periodSeconds: 2
    failureThreshold: 30
  volumeMounts:
    - name: lightrail-config
      mountPath: /etc/lightrail
      readOnly: true
    {{- if .certsConfigMap }}
    - name: lightrail-certs
      mountPath: /etc/lightrail/certs
      readOnly: true
    {{- end }}
{{- end -}}
