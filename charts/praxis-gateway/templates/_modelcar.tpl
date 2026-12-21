{{/*
Validate the named-BYO preview profile. Verify provenance and the contents of
the referenced ConfigMaps outside Helm.
*/}}
{{- define "praxis-gateway.validateModelCar" -}}
{{- $root := index . 0 -}}
{{- $env := index . 1 -}}
{{- $v := $root.Values -}}
{{- range $env -}}
  {{- if has .name (list "PRAXIS_MODELCAR_DIGEST" "PRAXIS_MODELCAR_MANIFEST_SHA256") -}}
    {{- fail (printf "semanticClassifier reserves env %s" .name) -}}
  {{- end -}}
{{- end -}}
{{- if $v.semanticClassifier.enabled -}}
{{- $model := $v.semanticClassifier.modelCar -}}
{{- if or (ne $v.image.flavor "ai") (not $v.image.digest) -}}
{{- fail "semanticClassifier.enabled needs image.flavor ai and a pinned image.digest" -}}
{{- end -}}
{{- $repo := "^[a-z0-9][a-z0-9.-]*(:[0-9]+)?(/[a-z0-9]+(([.]|_|__|-+)[a-z0-9]+)*)+$" -}}
{{- if or (not (regexMatch $repo $model.repository)) (not (regexMatch $repo $v.image.repository)) -}}
{{- fail "semanticClassifier needs registry/repository image references without tags or digests" -}}
{{- end -}}
{{- $digest := "^sha256:[0-9a-f]{64}$" -}}
{{- if not (and (regexMatch $digest $model.digest) (regexMatch $digest $model.manifestSha256)) -}}
{{- fail "semanticClassifier.modelCar needs both digest and manifestSha256 as lowercase sha256 digests" -}}
{{- end -}}
{{- if or (ne (include "praxis-gateway.configSource" $root) "byoConfigMap") $v.praxisConfig.render.gridServing.enabled $v.praxisConfig.operator.gridServing.enabled $v.mountReconciliation.enabled -}}
{{- fail "semanticClassifier needs a named BYO ConfigMap with Grid serving and operator mount reconciliation disabled" -}}
{{- end -}}
{{- if or (not $v.overlay.configMapName) $v.overlay.sidecar.enabled -}}
{{- fail "semanticClassifier needs a named publication overlay and overlay.sidecar.enabled=false" -}}
{{- end -}}
{{- if $v.fips.required -}}
{{- fail "semanticClassifier has no FIPS-qualified image profile" -}}
{{- end -}}
{{- $releaseKey := "praxis-proxy.io/semantic-release" -}}
{{- $release := get $v.podAnnotations $releaseKey -}}
{{- if or (not (regexMatch $digest $release)) (ne (get $v.podLabels $releaseKey) (trunc 32 (trimPrefix "sha256:" $release))) -}}
{{- fail "semanticClassifier needs the verified release hash in the praxis-proxy.io/semantic-release annotation and its first 32 hex digits in the label" -}}
{{- end -}}
{{- $requests := $v.resources.requests | default dict -}}
{{- $limits := $v.resources.limits | default dict -}}
{{- if not (and $requests.cpu $requests.memory $limits.cpu $limits.memory) -}}
{{- fail "semanticClassifier requires explicit gateway CPU and memory requests and limits" -}}
{{- end -}}
{{- $mounts := list $v.overlay.mountPath -}}
{{- if $v.gridIdentity.tlsSecretName }}{{ $mounts = append $mounts $v.gridIdentity.mountPath }}{{ end -}}
{{- range $item := list $v.upstreamCA $v.listenerTls -}}
  {{- if $item.secretName }}{{ $mounts = append $mounts $item.mountPath }}{{ end -}}
{{- end -}}
{{- if $v.metricsListener.enabled }}{{ $mounts = append $mounts $v.metricsListener.mountPath }}{{ end -}}
{{- range $v.providerCredentials -}}
  {{- $mounts = append $mounts (include "praxis-gateway.providerCredentialPath" .) -}}
{{- end -}}
{{- range $mounts -}}
  {{- $path := clean . -}}
  {{- range $reserved := list "/models/complexity" "/etc/praxis/delivery.json" -}}
    {{- if or (eq $path "/") (eq $path $reserved) (hasPrefix (printf "%s/" $path) $reserved) (hasPrefix (printf "%s/" $reserved) $path) -}}
      {{- fail (printf "semanticClassifier reserves the %s mount" $reserved) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $adminPort := 9901 -}}
{{- $storeAddr := "" -}}
{{- range $env -}}
  {{- if has .name (list "RAYON_NUM_THREADS" "PRAXIS_REQUIRE_FIPS") -}}
    {{- fail (printf "semanticClassifier reserves env %s" .name) -}}
  {{- end -}}
  {{- if eq .name "PRAXIS_STORE_READINESS_ADDR" -}}
    {{- if or $storeAddr (hasKey . "valueFrom") (not (regexMatch "^127\\.0\\.0\\.1:[0-9]{1,5}$" (.value | default ""))) -}}
      {{- fail "semanticClassifier requires a single literal loopback PRAXIS_STORE_READINESS_ADDR" -}}
    {{- end -}}
    {{- $storePort := atoi (trimPrefix "127.0.0.1:" .value) -}}
    {{- if or (lt $storePort 1) (gt $storePort 65535) -}}
      {{- fail "semanticClassifier PRAXIS_STORE_READINESS_ADDR port must be between 1 and 65535" -}}
    {{- end -}}
    {{- if or (eq $storePort $adminPort) (eq $storePort (int $v.port.containerPort)) -}}
      {{- fail "semanticClassifier PRAXIS_STORE_READINESS_ADDR must use a port distinct from the admin and gateway listener ports" -}}
    {{- end -}}
    {{- $storeAddr = .value -}}
  {{- end -}}
{{- end -}}
{{- $adminURL := printf "http://127.0.0.1:%d" $adminPort -}}
{{- $healthy := list "wget" "-q" "-T" "2" "-O" "/dev/null" (printf "%s/healthy" $adminURL) -}}
{{- $ready := list "wget" "-q" "-T" "2" "-O" "/dev/null" (printf "%s/ready" $adminURL) -}}
{{- if $storeAddr -}}
  {{- $ready = list "/bin/sh" "-ec" (printf "%s && wget -q -T 2 -O /dev/null http://%s/ready" (join " " $ready) $storeAddr) -}}
{{- end -}}
{{- range $name, $command := dict "startup" $healthy "liveness" $healthy "readiness" $ready -}}
  {{- $probe := get $v.health $name | default dict -}}
  {{- if or $probe.httpGet $probe.grpc (not (deepEqual (($probe.exec).command | default list) $command)) -}}
    {{- fail (printf "semanticClassifier requires health.%s.exec.command: %s" $name (toJson $command)) -}}
  {{- end -}}
{{- end -}}
{{- $startup := $v.health.startup -}}
{{- $delay := int $startup.initialDelaySeconds -}}
{{- $period := int $startup.periodSeconds -}}
{{- $failures := int $startup.failureThreshold -}}
{{- /* The first failure can count as soon as the initial delay ends. */ -}}
{{- if or (lt $delay 0) (lt $period 1) (lt $failures 1) (lt (add $delay (mul $period (sub $failures 1))) 180) -}}
  {{- fail "semanticClassifier needs a startup probe budget of at least 180 seconds" -}}
{{- end -}}
{{- end -}}
{{- end -}}
