{{- define "vulntracker.fullname" -}}
{{- printf "%s-api" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "vulntracker.labels" -}}
app.kubernetes.io/name: vulntracker-api
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "vulntracker.selectorLabels" -}}
app.kubernetes.io/name: vulntracker-api
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
