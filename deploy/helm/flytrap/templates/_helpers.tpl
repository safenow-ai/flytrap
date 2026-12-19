{{- define "flytrap.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "flytrap.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "flytrap.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "flytrap.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: flytrap
{{- end -}}

{{- define "flytrap.trapSelector" -}}
app.kubernetes.io/name: {{ include "flytrap.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: trap
{{- end -}}

{{- define "flytrap.gatewaySelector" -}}
app.kubernetes.io/name: {{ include "flytrap.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
{{- end -}}

{{- define "flytrap.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{- define "flytrap.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "flytrap.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "flytrap.tokenSecret" -}}
{{- default (printf "%s-token" (include "flytrap.fullname" .)) .Values.adminToken.existingSecret -}}
{{- end -}}

{{/* The admin listener's in-cluster URL (gateways report there). */}}
{{- define "flytrap.adminURL" -}}
http://{{ include "flytrap.fullname" . }}-admin.{{ .Release.Namespace }}.svc:{{ .Values.trap.adminService.port }}
{{- end -}}

{{- define "flytrap.publicHost" -}}
{{- $u := urlParse .Values.trap.publicURL -}}
{{- (split ":" $u.host)._0 -}}
{{- end -}}

{{/* Trap server config: chart defaults merged with .Values.config.values. */}}
{{- define "flytrap.config" -}}
{{- $pg := dict "enabled" .Values.trap.postgres.enabled "listen" "0.0.0.0:5433" "public_host" (default (include "flytrap.publicHost" .) .Values.trap.postgres.publicHost) "public_port" (int .Values.trap.postgres.publicPort) -}}
{{- $base := dict
    "dashboard" (dict "listen" "0.0.0.0:7070")
    "trap" (dict "listen" "0.0.0.0:7071" "public_url" (required "trap.publicURL is required" .Values.trap.publicURL) "trust_proxy_headers" .Values.trap.trustProxyHeaders)
    "postgres" $pg
    "retention_days" (int .Values.trap.retentionDays) -}}
{{- toYaml (mergeOverwrite $base (deepCopy .Values.config.values)) -}}
{{- end -}}

{{/* Gateway config. */}}
{{- define "flytrap.gatewayConfig" -}}
{{- $g := dict
    "listen" (printf "0.0.0.0:%d" (int .Values.gateway.port))
    "admin_listen" (printf "0.0.0.0:%d" (int .Values.gateway.metricsPort))
    "server" (include "flytrap.adminURL" .)
    "trusted_proxies" .Values.gateway.trustedProxies -}}
{{- if .Values.gateway.upstream }}{{ $_ := set $g "upstream" .Values.gateway.upstream }}{{ end -}}
{{- if .Values.gateway.routes }}{{ $_ := set $g "routes" .Values.gateway.routes }}{{ end -}}
{{- $out := dict "gateway" (mergeOverwrite $g (deepCopy .Values.gateway.config)) -}}
{{- if .Values.gateway.rules }}{{ $_ := set $out "rules" .Values.gateway.rules }}{{ end -}}
{{- toYaml $out -}}
{{- end -}}

{{/* Container pieces shared by the gateway Deployment and the sidecar snippet. */}}
{{- define "flytrap.gatewayEnv" -}}
- name: FLYTRAP_HOME
  value: /data
- name: FLYTRAP_CONFIG
  value: /etc/flytrap/gateway.yaml
- name: FLYTRAP_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "flytrap.tokenSecret" . }}
      key: token
{{- end -}}
