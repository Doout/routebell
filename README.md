# Routebell

Routebell is a reverse proxy that wakes idle Docker Compose services on demand. A request through the proxy can start a stopped service. A TCP connection to a paused service can resume it on its existing Docker address.

## Try one service

Set `ROUTEBELL_IMAGE` to a Routebell build with the `try` command. Join an existing Docker network and point the trial at a running HTTP service on it:

```sh
docker run --rm --network myapp_default -p 127.0.0.1:18080:8080 \
  "$ROUTEBELL_IMAGE" try http://catalog:80 --listen 0.0.0.0:8080 --idle-ms 10000
```

Open `http://127.0.0.1:18080`, wait ten seconds, then reload. Routebell forwards the requests and logs `would_sleep` and `would_wake`. Only requests through this listener count. The trial needs no Docker socket, TLS setup, labels or migration. Ctrl-C ends it.

To try real sleep on a disposable Compose service, give the trial access to Docker and select the service by its Compose project, network and service name:

```sh
docker run --rm --network myapp_default -p 127.0.0.1:18080:8080 \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro "$ROUTEBELL_IMAGE" \
  try http://catalog:80 --listen 0.0.0.0:8080 --idle-ms 10000 \
  --action pause --project myapp --network myapp_default --ready-path /
```

Choose `--action stop` to release the service's memory. After the idle interval, a request through the trial resumes or starts the service and waits for the readiness path. Direct requests through another proxy cannot wake it. End the trial while the service is awake, or restore it with `docker compose unpause catalog` or `docker compose start catalog` as appropriate.

## Docker Compose

Save [compose.yaml](examples/compose.yaml) and [routebell.json](examples/routebell.json) together on a Linux amd64 host with pull access to the image. Routebell pauses `catalog` after 30 idle seconds. A request to the proxy or to `catalog:80` from the same Docker network wakes it.

```yaml
name: routebell-demo
services:
  routebell:
    image: ghcr.io/doout/routebell:sha-d0eb434565db584c3f3465d743ae21a545bbf42f
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      ROUTEBELL_HOST_PROC: /host/proc
      ROUTEBELL_DIRECT_PROJECT: routebell-demo
    group_add:
      - "${DOCKER_GID:?Set DOCKER_GID to the Docker socket group ID}"
    volumes:
      - ./routebell.json:/etc/routebell/config.json:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /proc:/host/proc:ro

  catalog:
    image: nginx:alpine
    labels:
      io.routebell.direct.port: "80"
      io.routebell.direct.idle-ms: "30000"
```

```sh
export DOCKER_GID=$(stat -c %g /var/run/docker.sock)
docker compose up -d
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8080/
```

## Docker run

To run Routebell separately, start just the example backend with Compose. Then attach Routebell to its network.

```sh
export DOCKER_GID=$(stat -c %g /var/run/docker.sock)
docker compose up -d catalog
docker run -d --name routebell --restart unless-stopped \
  --network routebell-demo_default -p 127.0.0.1:8080:8080 \
  --group-add "$DOCKER_GID" \
  -e ROUTEBELL_HOST_PROC=/host/proc -e ROUTEBELL_DIRECT_PROJECT=routebell-demo \
  -v "$PWD/routebell.json:/etc/routebell/config.json:ro" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro -v /proc:/host/proc:ro \
  ghcr.io/doout/routebell:sha-d0eb434565db584c3f3465d743ae21a545bbf42f
```

## Container labels

For calls by container name, put `io.routebell.direct.port` on the target Compose service and set it to the port the app listens on inside the container. `io.routebell.direct.idle-ms` defaults to `300000` (five minutes). The timer measures TCP traffic, including keepalives. Each target needs its own network namespace. Set `ROUTEBELL_DIRECT_PROJECT` to your Compose project, or omit it to watch labeled services across projects.

To stop a backend when its HTTP route is idle, add these labels alongside its Traefik routing labels. Set the readiness path to an endpoint your app serves.

```yaml
labels:
  io.routebell.lifecycle.group: "catalog"
  io.routebell.lifecycle.idle-action: "stop"
  io.routebell.lifecycle.idle-ms: "300000"
  io.routebell.lifecycle.ready-path: "/"
```

`routebell migrate docker` reads a Docker container snapshot and reuses your Traefik routing labels. Pass `--lifecycle-compose compose.yaml` for each stack with lifecycle labels. Run `routebell migrate docker --help` for the required TLS and provider options. Regenerate the proxy configuration and restart Routebell after changing lifecycle labels. Choose direct or lifecycle labels for each service.

| Lifecycle label suffix | What it controls |
| --- | --- |
| `group` | Required. Services with the same group wake together in Compose dependency order. |
| `idle-action` / `member-idle-action` | `stop` or `pause` for the group, with an optional override for one member. |
| `idle-ms` / `wait-ms` | Time before sleep (default 10 minutes) and maximum request wait for wake (default 2 minutes). |
| `port` | Internal port for a member without a routing label. |
| `ready-path` / `resume-ready-path` | HTTP readiness path after start and an optional path after unpause. The default readiness check uses Docker health. |
| `observe-only` | Set to `true` to count hypothetical sleeps and wakes while leaving the group running. |
| `stop-timeout-secs` | Grace period for Docker to stop the container. |

### Live discovery

Set `"docker_discovery": true` once in the Routebell server config and mount the Docker socket. The initial config may omit `groups` and `routes`. Put lifecycle labels and the usual Traefik HTTP routing labels on a service in any Compose project, then run `docker compose up -d`. For example:

```yaml
labels:
  traefik.enable: "true"
  traefik.http.routers.catalog.rule: "Host(`catalog.example.test`)"
  traefik.http.services.catalog.loadbalancer.server.port: "8080"
  io.routebell.lifecycle.group: "catalog"
  io.routebell.lifecycle.idle-ms: "30000"
  io.routebell.lifecycle.idle-action: "stop"
  io.routebell.lifecycle.ready-path: "/health"
```

Routebell must be able to reach the backend network. Use `traefik.docker.network` to select one if the service joins several. HTTPS routes use the proxy's configured TLS listener and certificates. Group names in the status and wake APIs are `PROJECT.GROUP`. Members of the same group can use Compose dependencies, per-member actions and observe-only mode. Each member needs a single container. Give members without a route a lifecycle port.

Discovery includes stopped containers, updates routes on recreation, and withdraws enrollment when you remove labels and recreate the services. Explicit lifecycle groups and TCP routes stay under their existing configuration. An untracked Compose HTTP route keeps its configured middleware when its service opts in. Route conflicts are reported in the proxy logs.

To wake a stopped service by container name, see the [managed network driver and its labels](experimental/network/README.md#compose-configuration).

See [lifecycle reports](docs/reports.md) for savings, wake reasons and observe-only results.
