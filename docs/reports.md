# Lifecycle reports

With `request_metrics: true`, Routebell emits lifecycle events and samples Docker working sets in the background every 30 seconds. Send the proxy logs to journald with the tag `routebell`. The metrics reader runs on the Docker host and binds to `127.0.0.1:9187`.

## Install the reader

Copy the binary from the running Routebell container after upgrading its image to a revision with `metrics-api`. From this checkout, run:

```sh
cid=$(docker compose ps -q routebell)
tmp=$(mktemp)
docker cp "$cid:/usr/local/bin/routebell" "$tmp"
sudo install -D -m 0755 "$tmp" /usr/local/lib/routebell/routebell
rm "$tmp"
sudo install -m 0644 scripts/routebell-metrics.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now routebell-metrics.service
sudo systemctl restart routebell-metrics.service
```

The reader uses the host's `journalctl` and needs read access to the system journal. The supplied unit grants that access. The existing calls, traffic and summary endpoints keep their URLs.

## Query a group

```sh
curl -fsS 'http://127.0.0.1:9187/v1/metrics/savings?service=catalog'
curl -fsS 'http://127.0.0.1:9187/v1/metrics/explain?service=catalog&limit=20'
curl -fsS 'http://127.0.0.1:9187/v1/metrics/observe?service=catalog&seconds=604800'
```

Omit `service` for all groups. These three views default to 24 hours and accept up to seven days. The same queries are available on the host as `routebell savings`, `routebell explain` and `routebell observe`, each with an optional group and `--seconds N`.

- **Savings** reports sampled running, paused, stopped, hybrid (some paused, the rest stopped), and unknown time. Estimated GiB-hours freed uses each stopped member's last observed running working set. Paused members contribute zero. Intervals containing transitions have unknown state. Missing baselines appear in `memory_unknown_ms`. Gaps in retained logs or collector uptime have no samples. First-caller p50 and p95 measure successful admission waits for requests or API calls that initiated a group wake.
- **Explain** lists lifecycle events newest first. Reasons distinguish HTTP, WebSocket, managed TCP, pending direct TCP connections, active connections, idle timeouts and API wakes. A caller on the workload socket can send `X-Routebell-Reason` with `schedule`, `playback`, `background_job` or `activity_probe` to identify its wake request.
- **Observe** counts hypothetical sleeps and wakes for an already-running group. Add `io.routebell.lifecycle.observe-only: "true"` alongside the group and idle labels, regenerate the configuration, and restart Routebell. Open proxied connections hold the group awake in the simulation. Traffic that bypasses Routebell and background jobs inside the container are outside its view. Removing the label and regenerating the configuration enables the group's configured sleep policy.

A response with `truncated: true` covers only the newest matching rows within the reader's scan or result limit. A missing group means there were no matching records in that window.
