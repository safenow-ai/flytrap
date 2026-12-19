# Deploying on Kubernetes

The Helm chart in `deploy/helm/flytrap` installs:

- **The trap server**: a StatefulSet with one replica and a PersistentVolumeClaim for its SQLite
  database. It serves the decoy endpoints (trap listener, port 7071, and the decoy Postgres listener,
  5433), and the console, admin API and metrics (admin listener, 7070).
- **The gateway** (optional): a Deployment of `flytrap gateway` in front of your app, or the config
  for running it as a sidecar in your app's pods.
- Services, optional Ingresses for the gateway and the trap listener, an optional ServiceMonitor, and
  the config from a ConfigMap or a Secret.

Every option is documented in `values.yaml`.

## Install

```sh
helm install flytrap ./deploy/helm/flytrap -n flytrap --create-namespace \
  --set trap.publicURL=https://trap.example.com \
  --set ingress.trap.enabled=true --set 'ingress.trap.hosts[0].host=trap.example.com' \
  --set 'ingress.trap.hosts[0].paths[0].path=/'
```

`trap.publicURL` is planted in every decoy: an attacker who finds a decoy credential goes there, so it
must reach the trap Service from wherever your attackers are (usually the internet, through
`ingress.trap` or a `LoadBalancer` Service). Use your own domain. When the trap is behind an ingress,
set `trap.trustProxyHeaders=true` so events carry the client's address instead of the ingress
controller's.

Open the console through a port-forward; the admin listener is never exposed by the chart:

```sh
kubectl -n flytrap port-forward svc/flytrap-admin 7070
TOKEN=$(kubectl -n flytrap get secret flytrap-token -o jsonpath='{.data.token}' | base64 -d)
open "http://127.0.0.1:7070/login?token=$TOKEN"
```

### The admin token

The token authenticates the console, the CLI (`FLYTRAP_SERVER=http://127.0.0.1:7070
FLYTRAP_TOKEN=$TOKEN flytrap status` over the port-forward) and the gateways. By default the chart
generates one on install, stores it in the Secret `<release>-flytrap-token` (key `token`) and keeps it
on upgrades. To manage it yourself, create a Secret with a `token` key and set
`adminToken.existingSecret`.

### Configuration

The chart renders the listeners, `trap.public_url`, the Postgres listener and retention. Anything else
from [configuration.md](configuration.md) and [rules.md](rules.md) goes under `config.values`:

```yaml
config:
  values:
    alerts:
      slack: {webhook_url: https://hooks.slack.com/services/T000/B000/XXXX}
    detect:
      internal: {cidrs: [10.0.0.0/8]}
    rules:
      mode: log
```

Webhook URLs and SMTP passwords are secrets: set `config.asSecret=true` to render the config into a
Secret instead of a ConfigMap, or point `config.existingSecret` (or `config.existingConfigMap`) at your
own object with a `config.yaml` key.

### Storage

One replica only: the trap server keeps its state in one SQLite file on the PVC
(`trap.persistence.size`, default 2 GiB, `ReadWriteOnce`). Losing the volume loses the manifest of
planted decoys and the event history; back it up like any database. `trap.persistence.enabled=false`
uses an `emptyDir`, which is fine for a trial only.

## The gateway

### As a Deployment

The gateway runs as its own Deployment (2 replicas by default, with a PodDisruptionBudget) and Service.
Traffic goes ingress → gateway → your app's Service:

```yaml
gateway:
  enabled: true
  mode: deployment
  upstream: http://shop.default.svc.cluster.local:80
  trustedProxies: [10.244.0.0/16]   # your ingress controller's pod CIDR
ingress:
  gateway:
    enabled: true
    className: nginx
    hosts:
      - host: shop.example.com
        paths: [{path: /, pathType: Prefix}]
    tls:
      - hosts: [shop.example.com]
        secretName: shop-tls
```

If you already have an Ingress for your app, keep it and change its backend to the
`<release>-flytrap-gateway` Service (port 80) instead of enabling `ingress.gateway`.

Set `gateway.trustedProxies` to the addresses your ingress controller connects from. Without it the
gateway replaces `X-Forwarded-For` with the controller's address (it never believes forwarding
headers from an untrusted peer), and every session looks like it comes from the controller.

Gateway settings beyond these (see [gateway.md](gateway.md)) go under `gateway.config`, and a `rules:`
section for the gateways under `gateway.rules`. Overrides made in the console on the trap server reach
every gateway within 30 s.

The gateway pods keep nothing: events go to the trap server through the admin Service
(`http://<release>-flytrap-admin.<namespace>.svc:7070`, authenticated with the admin token). If the
trap server is down, the gateways keep proxying without decoys and queue events.

### As a sidecar

With `gateway.mode: sidecar` the chart renders only the ConfigMap `<release>-flytrap-gateway`; you add
the gateway container to your app's pods, in front of the app's own port. Set `gateway.upstream` to the
app's port on localhost:

```yaml
gateway:
  enabled: true
  mode: sidecar
  upstream: http://127.0.0.1:3000
  port: 8080
```

Then add the container (the install notes print this snippet with your names filled in) and point the
app's Service `targetPort` at the gateway's port:

```yaml
containers:
  - name: app
    # ... listens on 3000
  - name: flytrap-gateway
    image: ghcr.io/safenow-ai/flytrap:0.3.0
    args: ["gateway"]
    env:
      - {name: FLYTRAP_HOME, value: /data}
      - {name: FLYTRAP_CONFIG, value: /etc/flytrap/gateway.yaml}
      - name: FLYTRAP_TOKEN
        valueFrom: {secretKeyRef: {name: flytrap-token, key: token}}
    ports: [{name: flytrap-http, containerPort: 8080}, {name: flytrap-metrics, containerPort: 9091}]
    readinessProbe: {httpGet: {path: /readyz, port: 9091}}
    volumeMounts:
      - {name: flytrap-gateway, mountPath: /etc/flytrap, readOnly: true}
      - {name: flytrap-data, mountPath: /data}
volumes:
  - {name: flytrap-gateway, configMap: {name: flytrap-gateway}}
  - {name: flytrap-data, emptyDir: {}}
```

The ConfigMap and the token Secret must be in the app's namespace: install the chart there, or copy
them. The sidecar adds one hop inside the pod and needs no Service of its own.

## Monitoring

`serviceMonitor.enabled=true` creates a Prometheus Operator ServiceMonitor that scrapes `/metrics` on
the trap's admin Service and on every gateway pod (Services labelled `flytrap.safenow.ai/metrics:
"true"`). Add `serviceMonitor.labels` if your Prometheus selects ServiceMonitors by label. The metrics
are listed in [gateway.md](gateway.md#health-and-metrics). Sidecar gateways are not covered by it; add
a PodMonitor for port `flytrap-metrics` of your app's pods.

Probes: both components answer `/healthz` (liveness) and `/readyz` (readiness) on their admin or
metrics port.

## Security notes

- The containers run as non-root (UID 65532) with a read-only root filesystem, no capabilities and the
  default seccomp profile. No service account token is mounted: Flytrap does not talk to the Kubernetes
  API.
- Keep the admin Service internal. Everything on it except `/metrics`, `/healthz`, `/readyz` and the
  console's static files requires the admin token.
- The trap Service is meant to be reached by attackers. It holds no real data: only decoys and the
  fake services behind them.

## Values reference

See `values.yaml`; the most used ones:

| Value | Default | |
|---|---|---|
| `trap.publicURL` | `http://flytrap.example.com` | base URL planted in decoys (required) |
| `trap.postgres.enabled` | `true` | decoy Postgres listener |
| `trap.persistence.size` | `2Gi` | SQLite volume |
| `adminToken.existingSecret` | `""` | your own token Secret (key `token`) |
| `config.values` | `{}` | extra Flytrap config |
| `config.asSecret` | `false` | render the config into a Secret |
| `gateway.enabled` | `false` | deploy the gateway |
| `gateway.mode` | `deployment` | `deployment` or `sidecar` |
| `gateway.upstream` | `""` | your app's URL |
| `gateway.trustedProxies` | `[]` | ingress controller addresses |
| `gateway.replicaCount` | `2` | |
| `ingress.gateway.enabled` | `false` | public hostname → gateway |
| `ingress.trap.enabled` | `false` | trap listener at `trap.publicURL`'s host |
| `serviceMonitor.enabled` | `false` | Prometheus Operator scraping |
