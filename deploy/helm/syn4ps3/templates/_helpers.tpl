{{/*
Chart name.
*/}}
{{- define "syn4ps3.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified app name.
*/}}
{{- define "syn4ps3.fullname" -}}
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

{{/*
Name of the sys DaemonSet / component resources (kept stable as "syn4ps3-sys" when released as "syn4ps3").
*/}}
{{- define "syn4ps3.sysName" -}}
{{- printf "%s-sys" (include "syn4ps3.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Service account name.
*/}}
{{- define "syn4ps3.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "syn4ps3.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "syn4ps3.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "syn4ps3.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: syn4ps3
{{- end -}}

{{- define "syn4ps3.selectorLabels" -}}
app.kubernetes.io/name: {{ include "syn4ps3.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
sys component selector labels.
*/}}
{{- define "syn4ps3.sysSelectorLabels" -}}
app.kubernetes.io/name: {{ include "syn4ps3.sysName" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Model ConfigMap name: explicit existing ConfigMap > deprecated
sys.modelConfigMap fallback > chart-managed default "<sysName>-model".
*/}}
{{- define "syn4ps3.modelConfigMapName" -}}
{{- if .Values.sys.model.existingConfigMap -}}
{{- .Values.sys.model.existingConfigMap -}}
{{- else if .Values.sys.modelConfigMap -}}
{{- .Values.sys.modelConfigMap -}}
{{- else -}}
{{- printf "%s-model" (include "syn4ps3.sysName" .) -}}
{{- end -}}
{{- end -}}

{{- define "syn4ps3.xdpName" -}}
{{- printf "%s-xdp" (include "syn4ps3.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "syn4ps3.xdpSelectorLabels" -}}
app.kubernetes.io/name: {{ include "syn4ps3.xdpName" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "syn4ps3.xdpModelConfigMapName" -}}
{{- if .Values.xdp.model.existingConfigMap -}}
{{- .Values.xdp.model.existingConfigMap -}}
{{- else -}}
{{- printf "%s-model" (include "syn4ps3.xdpName" .) -}}
{{- end -}}
{{- end -}}
