# Helm values

The [Seriesgate 0.5.2 values file](https://github.com/convexio/seriesgate/blob/v0.5.2/charts/seriesgate/values.yaml) defines the chart defaults.
Use nested YAML in your overrides. For example, `service.metricsPort` means
the `metricsPort` key under `service`.

## Configuration

To keep your TOML out of a plain ConfigMap, create a Secret with the key
`config.toml` in the release namespace. If your local file is named
`seriesgate.toml`, map it to that key when creating the Secret.

```sh
kubectl -n monitoring create secret generic seriesgate-config \
  --from-file=config.toml=seriesgate.toml
```

Set `existingConfigSecret: seriesgate-config` in your values and omit inline
`config`. The pod mounts the file at `/etc/seriesgate/config.toml` using
`subPath`. Restart the pods after updating the Secret to pick up the new file.

| Value | Default | Description |
| --- | --- | --- |
| `mode` | `proxy` | Pass `proxy` or `store-filter` to [serve](cli.md#serve). |
| `config` | [Inline TOML](https://github.com/convexio/seriesgate/blob/v0.5.2/charts/seriesgate/values.yaml#L58) | TOML for the ConfigMap. Routes to the operational pool by default. |
| `existingConfigSecret` | `""` | Use this Secret and skip the ConfigMap. The chart ignores `config` when set. |
| `env` | `[{name: RUST_LOG, value: info}]` | Container environment variables. Use `valueFrom` to reference Secret keys. |
| `extraCaSecret` | `""` | Mount CA files from this Secret at `/etc/seriesgate/ca`. Takes precedence over `extraCaConfigMap`. |
| `extraCaConfigMap` | `""` | Mount CA files from this ConfigMap at the same path. |
| `tls.existingSecret` | `""` | Mount the proxy certificate and key at `/etc/seriesgate/tls`. |
| `tls.clientCaSecret` | `""` | Mount the client CA bundle at `/etc/seriesgate/client-ca`. |

The chart provides ports and volumes. Configure listeners, certificate paths,
`[store_filter]` and [remote configuration](remote-config.md) in the TOML.

## StoreAPI

| Value | Default | Description |
| --- | --- | --- |
| `storeFilter.enabled` | `false` | Expose the gRPC port and enable the two StoreAPI Secret mounts. Also set `enabled = true` under `[store_filter]` in TOML. |
| `storeFilter.port` | `10901` | Service and container gRPC port. Dedicated `store-filter` mode always exposes this port. |
| `storeFilter.tls.existingSecret` | `""` | Inbound TLS files at `/etc/seriesgate/store-tls` when `storeFilter.enabled` is true. |
| `storeFilter.upstreamTls.existingSecret` | `""` | Upstream TLS files at `/etc/seriesgate/store-upstream-tls` when `storeFilter.enabled` is true. |

## Remote configuration

| Value | Default | Description |
| --- | --- | --- |
| `remoteConfig.enabled` | `false` | Mount a writable cache and, if supplied, a token Secret. |
| `remoteConfig.existingTokenSecret` | `""` | Secret mounted at `/etc/seriesgate/remote` when enabled. |
| `remoteConfig.tokenSecretKey` | `token` | Key in the token Secret exposed as `SERIESGATE_REMOTE_TOKEN`. |
| `remoteConfig.cacheDir` | `/var/cache/seriesgate` | Writable `emptyDir` mount. Match `remote.cache_dir` to this path. |
| `remoteConfig.cacheSizeLimit` | `32Mi` | Size limit for the cache volume. |

## Scaling and scheduling

| Value | Default | Description |
| --- | --- | --- |
| `replicaCount` | `2` | Deployment replicas when autoscaling is off. |
| `autoscaling.enabled` | `false` | Create a CPU-based HorizontalPodAutoscaler and omit the fixed replica count. |
| `autoscaling.minReplicas` | `2` | Lower replica limit. |
| `autoscaling.maxReplicas` | `10` | Upper replica limit. |
| `autoscaling.targetCPUUtilizationPercentage` | `75` | Target average CPU use as a percentage of requested CPU. |
| `podDisruptionBudget.enabled` | `true` | Create a PodDisruptionBudget for voluntary disruptions. |
| `podDisruptionBudget.minAvailable` | `1` | Minimum pods to keep available. |
| `resources.requests.cpu` | `100m` | CPU request per container. |
| `resources.requests.memory` | `128Mi` | Memory request per container. |
| `resources.limits.memory` | `512Mi` | Memory limit per container. |
| `nodeSelector` | `{}` | Required node labels. |
| `tolerations` | `[]` | Taints the pod can tolerate. |
| `affinity` | `{}` | Node and pod affinity or anti-affinity rules. |

## Image, pod and service account

| Value | Default | Description |
| --- | --- | --- |
| `image.repository` | [Seriesgate image](https://github.com/convexio/seriesgate/blob/v0.5.2/charts/seriesgate/values.yaml#L8) | Container image repository. |
| `image.tag` | `""` | Empty uses the chart app version (`0.5.2`). |
| `image.pullPolicy` | `IfNotPresent` | When to pull the image. |
| `imagePullSecrets` | `[]` | List of Secret references for image pulls, for example `[{name: pull-secret}]`. |
| `nameOverride` | `""` | Replace the chart name in generated names and selector labels. |
| `fullnameOverride` | `""` | Override the full resource name. |
| `podAnnotations` | `{}` | Extra pod annotations. |
| `podLabels` | `{}` | Extra pod labels. |
| `serviceAccount.create` | `true` | Create a ServiceAccount for the pods. |
| `serviceAccount.name` | `""` | Use this account. Empty uses the generated name when creating one, otherwise `default`. |
| `serviceAccount.annotations` | `{}` | Annotations on the created account. |
| `serviceAccount.automountServiceAccountToken` | `false` | Automatically mount API credentials for the created account when true. |
| `podSecurityContext.runAsNonRoot` | `true` | Require a non-root process. |
| `podSecurityContext.runAsUser` | `65532` | Process user ID. |
| `podSecurityContext.runAsGroup` | `65532` | Process group ID. |
| `podSecurityContext.fsGroup` | `65532` | Group for supported volumes. |
| `podSecurityContext.seccompProfile.type` | `RuntimeDefault` | Pod seccomp profile. |
| `securityContext.allowPrivilegeEscalation` | `false` | Allow processes to gain privileges. |
| `securityContext.readOnlyRootFilesystem` | `true` | Mount the container root filesystem read-only. |
| `securityContext.capabilities.drop` | `["ALL"]` | Linux capabilities to remove. |

## Networking

| Value | Default | Description |
| --- | --- | --- |
| `service.type` | `ClusterIP` | Kubernetes Service type. |
| `service.proxyPort` | `9090` | Service port for the proxy on container port `9090`. Omitted in dedicated filter mode. |
| `service.metricsPort` | `9091` | Service port for metrics and probes on container port `9091`. |
| `service.annotations` | `{}` | Additional Service annotations. |
| `networkPolicy.enabled` | `false` | Create ingress and egress rules for Seriesgate pods. |
| `networkPolicy.ingress` | `[]` | Custom rules. Empty allows TCP to the exposed proxy, metrics and gRPC ports. |
| `networkPolicy.egress` | `[]` | Custom rules. Empty allows only UDP and TCP port 53. Include DNS and the required upstream destinations when overriding. |

## Monitoring

| Value | Default | Description |
| --- | --- | --- |
| `serviceMonitor.enabled` | `false` | Create a ServiceMonitor for `/metrics` on the `metrics` port. |
| `serviceMonitor.interval` | `30s` | Time between scrapes. |
| `serviceMonitor.scrapeTimeout` | `10s` | Maximum scrape duration. |
| `serviceMonitor.additionalLabels` | `{}` | Extra labels for monitor selection. |
| `prometheusRule.enabled` | `false` | Create a PrometheusRule with five alerts. |
| `prometheusRule.namespace` | `""` | Namespace for the rule. Empty uses the release namespace. |
| `prometheusRule.additionalLabels` | `{}` | Extra labels for rule selection. |
