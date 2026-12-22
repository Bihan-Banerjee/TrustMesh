{{/* Names and labels. */}}
{{- define "trustmesh.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "trustmesh.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "trustmesh.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "trustmesh.selectorLabels" -}}
app.kubernetes.io/name: {{ include "trustmesh.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "trustmesh.labels" -}}
helm.sh/chart: {{ include "trustmesh.chart" . }}
{{ include "trustmesh.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: trustmesh
{{- end }}

{{- define "trustmesh.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "trustmesh.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "trustmesh.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end }}

{{- define "trustmesh.redisImage" -}}
{{- $r := .Values.redis.image -}}
{{- if $r.digest -}}
{{ $r.repository }}:{{ $r.tag }}@{{ $r.digest }}
{{- else -}}
{{ $r.repository }}:{{ $r.tag }}
{{- end -}}
{{- end }}

{{/* Deployment shape. Each returns "true" or "". */}}
{{- define "trustmesh.externalDatabase" -}}
{{- if or .Values.database.url .Values.database.existingSecret }}true{{ end }}
{{- end }}

{{- define "trustmesh.redisAvailable" -}}
{{- if or .Values.redis.enabled .Values.queue.redisUrl .Values.queue.existingSecret }}true{{ end }}
{{- end }}

{{- define "trustmesh.workerEnabled" -}}
{{- if eq .Values.queue.backend "redis" }}true{{ end }}
{{- end }}

{{- define "trustmesh.sqliteVolume" -}}
{{- if and (not (include "trustmesh.externalDatabase" .)) .Values.persistence.enabled }}true{{ end }}
{{- end }}

{{/* True when the chart's own Secret has something to hold. */}}
{{- define "trustmesh.chartSecret" -}}
{{- if or (and .Values.auth.apiKeys (not .Values.auth.existingSecret)) .Values.database.url .Values.queue.redisUrl .Values.redis.enabled }}true{{ end }}
{{- end }}

{{- define "trustmesh.redisPassword" -}}
{{- if .Values.redis.password -}}
{{ .Values.redis.password }}
{{- else -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "trustmesh.fullname" .) -}}
{{- if and $existing $existing.data (hasKey $existing.data "redis-password") -}}
{{ index $existing.data "redis-password" | b64dec }}
{{- else -}}
{{ randAlphaNum 32 }}
{{- end -}}
{{- end -}}
{{- end }}

{{/* Fail early, with a fix, on values that cannot work. */}}
{{- define "trustmesh.validate" -}}
{{- if not (has .Values.queue.backend (list "inprocess" "redis")) }}
{{- fail "queue.backend must be inprocess or redis" }}
{{- end }}
{{- if not (include "trustmesh.externalDatabase" .) }}
{{- if or (gt (int .Values.api.replicaCount) 1) .Values.api.autoscaling.enabled }}
{{- fail "SQLite (no database.url or database.existingSecret) supports a single API replica; set database.url to a Postgres URL to scale out" }}
{{- end }}
{{- if include "trustmesh.workerEnabled" . }}
{{- fail "queue.backend=redis runs jobs in worker pods, which cannot share a SQLite file; set database.url to a Postgres URL" }}
{{- end }}
{{- end }}
{{- if and (include "trustmesh.workerEnabled" .) (not (include "trustmesh.redisAvailable" .)) }}
{{- fail "queue.backend=redis needs Redis; set redis.enabled=true, queue.redisUrl, or queue.existingSecret" }}
{{- end }}
{{- if and .Values.redis.enabled (or .Values.queue.redisUrl .Values.queue.existingSecret) }}
{{- fail "use either the bundled Redis (redis.enabled) or an external one (queue.redisUrl / queue.existingSecret), not both" }}
{{- end }}
{{- if and .Values.auth.requireAuth (not .Values.auth.apiKeys) (not .Values.auth.existingSecret) }}
{{- fail "auth.requireAuth is true but no API keys are configured; add hashed entries from 'trustmesh keys generate' to auth.apiKeys, or name a Secret in auth.existingSecret" }}
{{- end }}
{{- range .Values.auth.apiKeys }}
{{- if not (regexMatch "^sha256:[0-9a-fA-F]{64}:[^,]+$" .) }}
{{- fail "auth.apiKeys entries must be hashed (sha256:<64 hex>:<tenant>, from 'trustmesh keys generate'); plaintext keys do not belong in values files" }}
{{- end }}
{{- end }}
{{- if .Values.scheduler.enabled }}
{{- if not (include "trustmesh.externalDatabase" .) }}
{{- fail "scheduler.enabled needs an external database shared with the API; set database.url or database.existingSecret" }}
{{- end }}
{{- if not .Values.secrets.existingSecret }}
{{- fail "scheduler.enabled needs secrets.existingSecret (a Secret holding TRUSTMESH_SECRET_KEY) to decrypt integration secrets" }}
{{- end }}
{{- end }}
{{- if le (int .Values.jobs.staleAfter) (int .Values.jobs.timeout) }}
{{- fail "jobs.staleAfter must be greater than jobs.timeout" }}
{{- end }}
{{- if and (include "trustmesh.workerEnabled" .) (le (int .Values.worker.terminationGracePeriodSeconds) (int .Values.worker.shutdownGrace)) }}
{{- fail "worker.terminationGracePeriodSeconds must exceed worker.shutdownGrace, or Kubernetes kills running jobs before they finish" }}
{{- end }}
{{- end }}

{{/* Environment shared by every TrustMesh container. */}}
{{- define "trustmesh.env" -}}
envFrom:
  - configMapRef:
      name: {{ include "trustmesh.fullname" . }}
  {{- with .Values.extraEnvFrom }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
env:
  {{- if or .Values.auth.apiKeys .Values.auth.existingSecret }}
  - name: TRUSTMESH_API_KEYS
    valueFrom:
      secretKeyRef:
        name: {{ default (include "trustmesh.fullname" .) .Values.auth.existingSecret }}
        key: {{ ternary .Values.auth.existingSecretKey "TRUSTMESH_API_KEYS" (not (empty .Values.auth.existingSecret)) }}
  {{- end }}
  {{- if include "trustmesh.externalDatabase" . }}
  - name: TRUSTMESH_DATABASE_URL
    valueFrom:
      secretKeyRef:
        name: {{ default (include "trustmesh.fullname" .) .Values.database.existingSecret }}
        key: {{ ternary .Values.database.existingSecretKey "TRUSTMESH_DATABASE_URL" (not (empty .Values.database.existingSecret)) }}
  {{- end }}
  {{- if include "trustmesh.redisAvailable" . }}
  - name: TRUSTMESH_REDIS_URL
    valueFrom:
      secretKeyRef:
        name: {{ default (include "trustmesh.fullname" .) .Values.queue.existingSecret }}
        key: {{ ternary .Values.queue.existingSecretKey "TRUSTMESH_REDIS_URL" (not (empty .Values.queue.existingSecret)) }}
  {{- end }}
  {{- if .Values.secrets.existingSecret }}
  - name: TRUSTMESH_SECRET_KEY
    valueFrom:
      secretKeyRef:
        name: {{ .Values.secrets.existingSecret }}
        key: {{ .Values.secrets.existingSecretKey }}
  {{- end }}
  {{- with .Values.extraEnv }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- end }}

{{/* Volumes for TrustMesh pods: a writable /tmp and, with SQLite, /data. */}}
{{- define "trustmesh.volumes" -}}
- name: tmp
  emptyDir:
    sizeLimit: 64Mi
{{- if not (include "trustmesh.externalDatabase" .) }}
- name: data
  {{- if .Values.persistence.enabled }}
  persistentVolumeClaim:
    claimName: {{ default (printf "%s-data" (include "trustmesh.fullname" .)) .Values.persistence.existingClaim }}
  {{- else }}
  emptyDir: {}
  {{- end }}
{{- end }}
{{- end }}

{{- define "trustmesh.volumeMounts" -}}
- name: tmp
  mountPath: /tmp
{{- if not (include "trustmesh.externalDatabase" .) }}
- name: data
  mountPath: /data
{{- end }}
{{- end }}

{{- define "trustmesh.migrateInit" -}}
{{- if .Values.migrations.enabled }}
initContainers:
  - name: migrate
    image: {{ include "trustmesh.image" . }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    command: ["trustmesh", "db", "upgrade"]
    {{- include "trustmesh.env" . | nindent 4 }}
    securityContext:
      {{- toYaml .Values.securityContext | nindent 6 }}
    resources:
      {{- toYaml .Values.migrations.resources | nindent 6 }}
    volumeMounts:
      {{- include "trustmesh.volumeMounts" . | nindent 6 }}
{{- end }}
{{- end }}

{{/* Scheduling settings shared by every pod. */}}
{{- define "trustmesh.scheduling" -}}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
Values from the 1.2 chart, still accepted in 1.x (removed in 2.0):
  replicaCount -> api.replicaCount, service -> api.service,
  resources -> api.resources, env.TRUSTMESH_DATABASE_URL -> database.url.
A SQLite URL from the old chart is ignored: the chart now keeps SQLite on its own
volume. Included at the top of every template; setting the same values again is
harmless.
*/}}
{{- define "trustmesh.legacyValues" -}}
{{- if hasKey .Values "replicaCount" }}
{{- $_ := set .Values.api "replicaCount" .Values.replicaCount }}
{{- end }}
{{- if .Values.service }}
{{- $_ := set .Values.api "service" (merge (deepCopy .Values.service) .Values.api.service) }}
{{- end }}
{{- if .Values.resources }}
{{- $_ := set .Values.api "resources" .Values.resources }}
{{- end }}
{{- with .Values.env }}
{{- $url := default "" .TRUSTMESH_DATABASE_URL }}
{{- if and $url (not (hasPrefix "sqlite" $url)) (not $.Values.database.url) (not $.Values.database.existingSecret) }}
{{- $_ := set $.Values.database "url" $url }}
{{- end }}
{{- end }}
{{- end }}

{{- define "trustmesh.legacyKeysInUse" -}}
{{- $used := list }}
{{- range $key := list "replicaCount" "service" "resources" "env" }}
{{- if hasKey $.Values $key }}{{ $used = append $used $key }}{{ end }}
{{- end }}
{{- join ", " $used }}
{{- end }}
