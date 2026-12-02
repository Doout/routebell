# Routebell

Routebell is a Rust reverse proxy for HTTP, HTTPS and WebSocket traffic. It can stop a group of Docker Compose containers when the group goes idle. The next request starts the containers in dependency order and waits for its backend to pass its readiness check. For always-on services, Routebell can forward to a running container or a fixed upstream URL.

## Build

Install Rust with rustup, then build Routebell. Cargo fetches the pinned Wayframe dependency.

```sh
git clone https://github.com/Doout/routebell.git
cd routebell
cargo build --locked --release
```

## Run the image

GitHub Actions publishes a Linux amd64 image for each commit on `main` as
`ghcr.io/doout/routebell:sha-<full-commit-sha>`. Mount your configuration at
`/etc/routebell/config.json`. Mount any referenced certificate files and a
writable state directory. Routes to Docker containers also need access to
the Docker socket and to the upstream container networks.

## Wake on a Docker service name

On Linux, Routebell can pause a Compose service and resume it when a TCP request
arrives on its existing Docker address. Add a label to the target service:

```yaml
services:
  catalog:
    labels:
      io.routebell.direct.port: "8081"
```

Callers keep using `http://catalog:8081`. On the Routebell container, mount
the Docker socket and `/proc:/host/proc:ro`, and set
`ROUTEBELL_HOST_PROC=/host/proc`. A native installation can use `/proc`.
Set `ROUTEBELL_DIRECT_PROJECT` to limit enrollment to one Compose project.
Run one watcher per target. Use a service with its own network namespace
and keep it outside tracked lifecycle groups.

Routebell pauses after five minutes without inbound or outbound TCP traffic
in the container's namespace. Override the delay with
`io.routebell.direct.idle-ms`. While paused, the container keeps its memory,
address and listening socket. Routebell checks the port's socket queues and
resumes the process to handle the original request. Background jobs are frozen
while paused. An intentionally stopped container stays stopped.

## Try it with Docker Compose

Use a Linux host with Docker Engine API 1.44 or newer, the Compose plugin, Python 3.12+, OpenSSL and curl. Routebell needs access to the Docker socket and the containers' network.

The example puts `catalog-api` and `inventory-api` in a group called `warehouse`. It creates the containers in a stopped state and writes the proxy configuration to `fixture/.run/manual/routebell.json`.

```sh
python3 fixture/lab.py create
config=fixture/.run/manual/routebell.json
target/release/routebell check "$config"
target/release/routebell serve "$config"
```

From a second terminal in the Routebell checkout, request inventory. Routebell starts catalog first because inventory depends on it.

```sh
curl --cacert fixture/.run/manual/cert.pem https://127.0.0.1:18443/inventory/small
target/release/routebell status fixture/.run/manual/routebell.json
```

After the last request finishes, the group can stop once it has been idle for 1.1 seconds. To clean up, stop the proxy with Ctrl-C and run `python3 fixture/lab.py down`.

## Workload status and wake

`GET /status` on the admin socket lists tracked groups. Each group includes its Compose service names in `members`, its `project` when all members belong to one project, and `can_wake`. The optional UTC `slept_at` timestamp is the last time Routebell confirmed that it stopped or paused the group. It survives restarts in the configured state directory and stays visible after a wake. Stop history starts with the first confirmed transition after upgrading. External stops, already-stopped containers and failed stop attempts do not establish a sleep time.

`POST /wake/{group}` starts the group in dependency order. Concurrent wakes share the same operation. A successful response contains the group snapshot once every member is ready. Maintenance and cross-project groups return 409. Unknown or untracked groups return 404. Queue, deadline and backend failures return 429, 504 and 503 respectively.

To grant another local service access to these two endpoints, set the optional `workload_socket` configuration field to a separate Unix socket path. Routebell creates it with mode `0660`. On Linux, place it in a setgid directory owned by the Routebell user and the shared group with mode `2750`. Give the client the shared group and mount that directory read-only in its container so socket replacements remain visible. The admin socket retains mode `0600`.

```sh
curl --unix-socket /run/routebell-workloads/workloads.sock http://localhost/status
curl --unix-socket /run/routebell-workloads/workloads.sock -X POST http://localhost/wake/warehouse
```

## Managed networks

The experimental Linux network driver can wake fully stopped Compose services by name or cached IPv4 address. See the [managed network pilot](experimental/network/README.md) for its scope and end-to-end test.

## Request metrics

Set `request_metrics` to `true` to write structured JSON to stderr. Each HTTP request records the destination service, method, a redacted endpoint, status, request and response body bytes, time to response headers and elapsed time until the proxy finishes or abandons the body. The endpoint keeps common API segments and replaces other segments with `*`. Query strings and headers are omitted.

The state describes the destination at admission. `cold` means the destination had no available origin, `warm` means Docker reported it paused, and `hot` means the origin was available. `starting` means an available origin still had a readiness wait. The wake role distinguishes the caller that started the wake from callers that joined it. Admission and upstream-header times are recorded separately. A WebSocket record covers the HTTP handshake.

The proxy also emits per-route body-byte totals for each 15-second interval with traffic. These include ongoing HTTP transfers. With the Docker journald driver and log tag `routebell`, run `scripts/request_stats.py summary`, `scripts/request_stats.py calls` or `scripts/request_stats.py traffic`. Use `--since "1 hour ago"` and `--service NAME` to narrow the report. The private status socket exposes the count of dropped log records.

The read-only HTTP API reads the same system journal on the Docker host. Install it with:

```sh
sudo install -D -m 0644 scripts/metrics_api.py /usr/local/lib/routebell/metrics_api.py
sudo install -m 0644 scripts/routebell-metrics.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now routebell-metrics.service
curl 'http://127.0.0.1:9187/v1/metrics/summary?seconds=900'
```

The API binds to IPv4 loopback. `GET /v1/metrics/calls` returns recent redacted requests, `GET /v1/metrics/summary` groups latency and byte counts by service and wake state, and `GET /v1/metrics/traffic` returns bytes per second for each measurement interval. All three accept `seconds` (1–86400) and an optional `service`. Calls and traffic also accept `limit` (1–1000) and return newest first. A response with `truncated: true` reached the result limit or the 10,000-entry journal scan limit. Wire traffic appears when the host collector logs with the `routebell-wire` tag.

## License

[Apache 2.0](LICENSE).
